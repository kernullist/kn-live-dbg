"""Check CLR dispatch timing independently of live host load."""
from collections import Counter
from pathlib import Path
import random
import sys
import unittest

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from hunt_clr_dispatch import at_tick, dispatch_timing, worker_timing


EPOCH = (1 << 60) + 3


def measure(spans, step=100):
    slots = [(i * step, i * step + step // 2) for i in range(1, len(spans) + 1)]
    last = max(spans[-1][1], slots[-1][1]) + 1
    calls, rows = [], []
    for i, (begin, end) in enumerate([(0, 0), *spans, (last, last)], 1):
        calls.append(dict(serial=i, begin_qpc=str(EPOCH + begin), end_qpc=str(EPOCH + end)))
        rows.append(dict(serial=i, state="trace_coverage_incomplete", declaration=None))
    return dispatch_timing(calls, rows, slots, EPOCH, 10_000_000)


class WorkerClockTests(unittest.TestCase):
    @staticmethod
    def window(state="paired"):
        call = dict(serial=1, begin_qpc=str(EPOCH), end_qpc=str(EPOCH + 100))
        stamp = dict(serial=1, worker_received_qpc=str(EPOCH + 10), worker_ready_qpc=str(EPOCH + 80))
        event = dict(jit_start_qpc=str(EPOCH + 30), load_qpc=str(EPOCH + 50))
        row = dict(serial=1, state=state, declaration=event)
        return call, row, dict(qpc_frequency="7", samples=[stamp])

    def test_exact_nested_intervals_and_incomplete_coverage(self):
        call, row, clock = self.window()
        sample = worker_timing([call], [row], clock, 7)["samples"][0]
        self.assertEqual(sample, dict(serial=1, worker_state="confirmed", to_worker_ticks=10,
                                     worker_interval_ticks=70, to_controller_ticks=20,
                                     receive_to_jit_ticks=20, load_to_ready_ticks=30))
        row["state"] = "trace_coverage_incomplete"
        for event in (row["declaration"], None):
            row["declaration"] = event
            result = worker_timing([call], [row], clock, 7)["samples"][0]
            self.assertEqual(result, dict(sample, worker_state="unconfirmed", receive_to_jit_ticks=None,
                                          load_to_ready_ticks=None))

    def test_uncertain_boundaries_and_conflicts(self):
        for key, boundary, direction, uncertain in (("worker_received_qpc", 0, 1, "request_boundary"),
                                                     ("worker_ready_qpc", 100, -1, "request_boundary"),
                                                     ("worker_received_qpc", 30, -1, "event_boundary"),
                                                     ("worker_ready_qpc", 50, 1, "event_boundary")):
            call, row, clock = self.window()
            for delta in (-2, -1, 0, 1, 2):
                with self.subTest(key=key, boundary=boundary, delta=delta):
                    clock["samples"][0][key] = str(EPOCH + boundary + direction * delta)
                    if delta < (-1 if uncertain == "event_boundary" else 0):
                        with self.assertRaises(ValueError):
                            worker_timing([call], [row], clock, 7)
                        continue
                    sample = worker_timing([call], [row], clock, 7)["samples"][0]
                    self.assertEqual(sample["worker_state"], "confirmed" if delta >= 2 else uncertain)
                    self.assertEqual(sample["load_to_ready_ticks"] is None, delta < 2)
                    self.assertEqual(sample["to_worker_ticks"] is None, delta < 2 and uncertain == "request_boundary")

    def test_serial_clocks_and_population(self):
        for field, bad in (("worker_received_qpc", "0"), ("worker_received_qpc", "01"),
                           ("worker_received_qpc", str(EPOCH + 81)), ("worker_ready_qpc", 90),
                           ("serial", True), ("serial", 2), ("extra", 1)):
            call, row, clock = self.window()
            clock["samples"][0][field] = bad
            with self.assertRaises(ValueError):
                worker_timing([call], [row], clock, 7)
        call, row, clock = self.window()
        for bad in (None, dict(clock, samples=[]), dict(clock, qpc_frequency="8"), dict(clock, samples=None)):
            with self.assertRaises(ValueError):
                worker_timing([call], [row], bad, 7)
        clock["samples"][0]["worker_ready_qpc"] = call["end_qpc"] = str(1 << 63)
        with self.assertRaises(ValueError):
            worker_timing([call], [row], clock, 7)

    def test_point_uses_serial_of_open_request(self):
        call, row, clock = self.window()
        points = [(EPOCH, EPOCH + 100, row)]
        for tick in range(-1, 102):
            expected = None
            if 0 < tick < 100:
                expected = ("before_worker_receive" if tick < 9 else "after_worker_ready" if tick > 81 else
                            "within_worker" if tick in range(12, 79) else "worker_boundary")
            self.assertEqual(at_tick(EPOCH + tick, points, clock)["worker_phase"], expected)
        calls, rows, stamps = [], [], []
        for i, (start, stop) in enumerate([(1, 10), (100, 405), (407, 420), (421, 450), (460, 495), (500, 510)], 1):
            calls.append(dict(serial=i, begin_qpc=str(start), end_qpc=str(stop)))
            rows.append(dict(serial=i, state="declaration_missing", declaration=None))
            stamps.append(dict(serial=i, worker_received_qpc=str(start + 3), worker_ready_qpc=str(stop - 3)))
        stamps[1].update(worker_received_qpc="170", worker_ready_qpc="300")
        clock = dict(qpc_frequency="7", samples=stamps)
        worker_timing(calls, rows, clock, 7)
        slots = [(100, 150), (200, 250), (300, 350), (400, 450)]
        waits = dispatch_timing(calls, rows, slots, 0, 7, clock)["clr_dispatch_waits"]
        self.assertEqual([v["missed_at_cutoff"]["worker_phase"] for v in waits],
                         ["before_worker_receive", "within_worker", "after_worker_ready", None])
        self.assertEqual(waits[2]["prior_at_target"]["worker_phase"], "worker_boundary")
        self.assertEqual(waits[2]["missed_at_cutoff"]["serials"], [2])
        self.assertEqual(waits[2]["missed_at_cutoff"]["declaration_phase"], "unconfirmed")


class DispatchTests(unittest.TestCase):
    def test_one_response_overlaps_three_later_waits(self):
        report = measure([(100, 430), (432, 440), (445, 450), (455, 480), (500, 501)])
        self.assertEqual(report["dispatch_wait_sum_ticks"], 232 + 145 + 55)
        self.assertEqual(report["dispatch_wait_union_ticks"], 255)
        self.assertEqual(report["pending_inside_request_ticks"], 243)
        self.assertEqual(report["pending_outside_request_ticks"], 12)
        self.assertEqual(report["peak_pending_dispatches"], 3)
        self.assertEqual(report["longest_pending_span"], dict(first_serial=3, last_serial=5, ticks=255))
        row = report["clr_dispatch_waits"][3]
        self.assertEqual(row["prior_at_target"], dict(position="within_request", serials=[2], declaration_phase="unconfirmed"))
        self.assertEqual(row["missed_at_cutoff"], dict(position="request_boundary", serials=[4], declaration_phase=None))
        self.assertEqual(row["earlier_roundtrips"], [dict(serial=2, ticks=30), dict(serial=3, ticks=8), dict(serial=4, ticks=5)])
        self.assertEqual(row["prior_response_gap_ticks"], 7)
        self.assertEqual(row["after_prior_response_ticks"], 5)

    def test_no_wait_and_first_request(self):
        report = measure([(100, 140), (200, 230)])
        self.assertEqual(report["peak_pending_dispatches"], 0)
        self.assertIsNone(report["longest_pending_span"])
        self.assertEqual(report["missed_cutoff_positions"], {})
        first, second = measure([(210, 215), (225, 240)])["clr_dispatch_waits"]
        self.assertEqual(first["missed_at_cutoff"]["position"], "outside_requests")
        self.assertEqual(first["after_prior_response_ticks"], 110)
        self.assertEqual(second["prior_at_target"]["position"], "outside_requests")
        self.assertEqual(second["before_prior_response_ticks"], 15)
        self.assertEqual(second["prior_response_gap_ticks"], 10)
        self.assertIsNone(second["missed_at_cutoff"])

    def test_touching_and_disjoint_waits(self):
        report = measure([(200, 200), (300, 300), (300, 310), (600, 600)])
        self.assertEqual(report["peak_pending_dispatches"], 1)
        self.assertEqual(report["dispatch_wait_union_ticks"], 400)
        self.assertEqual(report["longest_pending_span"], dict(first_serial=2, last_serial=3, ticks=200))
        self.assertEqual(report["pending_inside_request_ticks"], 0)
        self.assertEqual(report["clr_dispatch_waits"][2]["prior_at_target"]["serials"], [3])
        ties = [(150, 150, dict(serial=i)) for i in (2, 3)]
        self.assertEqual(at_tick(150, ties)["serials"], [2, 3])

    def test_strict_declaration_brackets(self):
        evidence = dict(jit_start_qpc="150", load_qpc="170")
        seq = [(100, 200, dict(serial=2, state="paired", declaration=evidence))]
        checks = {100: None, 148: "before_jit_start", 149: "event_boundary", 150: "event_boundary",
                  151: "event_boundary", 152: "between_declarations", 168: "between_declarations",
                  169: "event_boundary", 170: "event_boundary", 171: "event_boundary", 172: "after_method_load", 200: None}
        for tick, phase in checks.items():
            with self.subTest(tick=tick):
                self.assertEqual(at_tick(tick, seq)["declaration_phase"], phase)
        seq[0][2]["state"] = "hunt_coverage_incomplete"
        self.assertEqual(at_tick(175, seq)["declaration_phase"], "unconfirmed")
        self.assertEqual(at_tick(200, seq)["position"], "request_boundary")

    def test_order_and_population(self):
        for spans in ([(99, 105)], [(100, 260), (245, 250)], [(100, 99)]):
            with self.assertRaises(ValueError):
                measure(spans)
        with self.assertRaises(ValueError):
            dispatch_timing([], [], [(1, 2)], 0, 1)

    def test_tick_by_tick_oracle(self):
        rng = random.Random(511)
        for _ in range(300):
            spans, busy, depth = [], set(), Counter()
            for i in range(1, rng.randrange(2, 12)):
                target = 10 * i
                start = max(target, spans[-1][1] if spans else 0) + rng.randrange(6)
                end = start + rng.randrange(21)
                spans.append((start, end))
                busy.update(range(start, end))
                depth.update(range(target, start))
            out = measure(spans, 10)
            self.assertEqual(out["dispatch_wait_sum_ticks"], sum(depth.values()))
            self.assertEqual(out["dispatch_wait_union_ticks"], len(depth))
            self.assertEqual(out["pending_inside_request_ticks"], len(busy.intersection(depth)))
            self.assertEqual(out["pending_outside_request_ticks"], len(set(depth) - busy))
            self.assertEqual(out["peak_pending_dispatches"], max(depth.values(), default=0))
            for i, row in enumerate(out["clr_dispatch_waits"]):
                start, end = spans[i]
                target = (i + 1) * 10
                samples = set(range(target, start))
                previous = spans[i-1][1] if i else 0
                self.assertEqual(row["dispatch_wait_ticks"], len(samples))
                before = {t for t in samples if t < previous}
                self.assertEqual(row["before_prior_response_ticks"], len(before))
                self.assertEqual(row["after_prior_response_ticks"], len(samples - before))
                self.assertEqual(row["prior_response_gap_ticks"], len(before - busy))
                self.assertEqual(sum(r["ticks"] for r in row["earlier_roundtrips"]), len(samples & busy))
                self.assertEqual(row["missed_at_cutoff"] is not None, end >= target + 5)


if __name__ == "__main__":
    unittest.main()
