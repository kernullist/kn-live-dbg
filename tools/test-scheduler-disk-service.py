"""Check whole-request queue order and service projections against independent TaskbarLatency TDH records."""
import argparse
from collections import Counter
from copy import deepcopy
from itertools import permutations
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler_disk_service as svc

PEERS = runpy.run_path(str(HERE/"test-scheduler-disk-peers.py"))
BASE = PEERS["BASE"]
invoke, pin = BASE["invoke"], BASE["pin"]


def reference(start, end, pairs):
    """Compare each interval with all others, without the production active set."""
    lo, hi = int(start["raw_timestamp"]), int(end["raw_timestamp"])
    others = [(int(a["raw_timestamp"]), int(b["raw_timestamp"]), b["record_ordinal"]) for a, b in pairs
              if b["disk"] == end["disk"] and b["record_ordinal"] != end["record_ordinal"]]
    classes = Counter((a < lo, b < hi) for a, b, _ in others if max(lo, a) < min(hi, b))
    counts = dict(queue_at_init=sum(a < lo < b for a, b, _ in others),
                  queue_at_complete=sum(a < hi < b for a, b, _ in others),
                  before_before=classes[True, True], before_after=classes[True, False],
                  after_before=classes[False, True], after_after=classes[False, False])
    previous = max(((b, record) for _, b, record in others if b < hi), default=None)
    return counts, previous


def verify(case, report, witness):
    PEERS["verify"](case, report, witness)
    z = report["scheduler_disk_service"]
    page = z["service_query"]["page"]
    rows = page["service_rows"]
    pairs = [pair for v in witness[1].values() for pair in v]
    originals = {a["record_ordinal"]: (a, b) for a, b in pairs}
    activities = page["disk_history"]["activities"]
    details = z["service_details"]
    case.assertEqual((len(activities), len(rows), len(details)), (120, 120, 120))
    ids = {r["complete_record"]: r["table_row"] for r in details}
    case.assertEqual(len(ids), 120)
    above, shorter = [], []
    origin = int(page["disk_history"]["clock"]["reference_qpc"])
    offset = int(page["disk_history"]["clock"]["reference_ns"])
    for r in details:
        a, b = originals.pop(r["init_record"])
        lo, hi = int(a["raw_timestamp"]), int(b["raw_timestamp"])
        n = r["table_row"]
        sdk, projected = rows[n-1], activities[n-1]
        case.assertEqual((r["complete_record"], sdk["table_row"], projected["table_row"]),
                         (b["record_ordinal"], n, n))
        case.assertEqual((projected["start_ns"], projected["stop_ns"], projected["disk"]),
                         (str((lo-origin)*100+offset), str((hi-origin)*100+offset), b["disk"]))
        counts, prev = reference(a, b, pairs)
        case.assertEqual(r["reconstructed_queue"], counts)
        case.assertEqual({k:sdk[k] for k in counts}, counts)
        case.assertTrue(r["queue_counts_match"] and r["io_matches_endpoints"] and r["service_matches_bound"])
        case.assertEqual(r["previous_completion_row"], ids[prev[1]] if prev else None)
        case.assertEqual(r["completion_gap_ticks"], str(hi-prev[0]) if prev else None)
        response = int(b["response_ticks"])
        expected = min(response, hi-prev[0]) if prev else response
        if expected < response:
            shorter.append(n)
        if expected > hi-lo:
            above.append(n)
        case.assertEqual(r["response_bound_ticks"], str(expected))
        case.assertEqual(r["service_minus_io_ns"], str((expected-(hi-lo))*100))
        for k, value in (("io_duration", hi-lo), ("disk_service_duration", expected), ("storport_duration", 0)):
            case.assertEqual(sdk[k], dict(nanoseconds=str(value*100), is_partial=True))
            case.assertIn(k, r["partial_duration_fields"])
    case.assertFalse(originals)
    case.assertEqual(sorted(above), [14, 20, 28, 37, 74])
    case.assertEqual(len(shorter), 14)
    case.assertEqual(z["history_totals"], dict(service_requests=120, queue_matches=120, bound_matches=120,
                     service_above_io=5, partial_service_requests=120, missing_service_requests=0))
    case.assertIsNone(z["device_service_ticks"])
    case.assertIsNone(z["device_queue_ticks"])
    case.assertFalse(z["wait_cause_established"])
    case.assertIsNone(z["hypothesis"]["attributed_delay_ticks"])


class Order(unittest.TestCase):
    def test_all_three_request_orders(self):
        tested = 0
        for times in permutations(range(1, 7)):
            if any(times[i] >= times[i+1] for i in range(0, 6, 2)):
                continue
            for numbers in ((0, 0, 0), (0, 0, 1), (1, 0, 1), (1, 2, 3)):
                pairs, rows = [], []
                for i, number in enumerate(numbers):
                    start, stop = times[2*i:2*i+2]
                    pairs.append((dict(raw_timestamp=str(start)), dict(raw_timestamp=str(stop), disk=number,
                                                                      record_ordinal=stop)))
                    rows.append(dict(table_row=i+1, disk_number=number, start_qpc=str(start), stop_qpc=str(stop),
                                     init_record=start, complete_record=stop))
                checked = svc.queues(rows)
                for i, (a, b) in enumerate(pairs, 1):
                    expected, previous = reference(a, b, pairs)
                    actual, prior = checked[i]
                    self.assertEqual(actual, expected)
                    self.assertEqual(prior["complete_record"] if prior else None, previous[1] if previous else None)
                tested += 1
        self.assertEqual(tested, 360)

    def test_touching_and_reversed(self):
        one = dict(disk_number=0, table_row=1, start_qpc="1", stop_qpc="4", init_record=1, complete_record=2)
        for start in ("4", "3"):
            other = dict(one, table_row=2, start_qpc=start, stop_qpc="7", init_record=3, complete_record=4)
            with self.assertRaises(svc.disk.Unavailable):
                svc.queues([one, other])
            self.assertIsNone(svc.queues([one, dict(other, disk_number=2)])[2][1])

    def test_rounding_and_absence(self):
        for hz in (3, 10_000_000, 1_000_000_000, 2_000_000_000):
            for count in (0, 1, 17, 1_000_000_000):
                ns, residual = divmod(count*1_000_000_000, hz)
                self.assertTrue(svc.agrees(dict(nanoseconds=str(ns)), count, hz))
                self.assertEqual(svc.agrees(dict(nanoseconds=str(ns+1)), count, hz), bool(residual))
                self.assertFalse(svc.agrees(dict(nanoseconds=str(ns+2)), count, hz))
        self.assertIsNone(svc.agrees(None, 0, 10_000_000))


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.path = Path(directory.name)/"service.json"
        cls.receipt = invoke(*cls.full, "--output", cls.path, code=1)
        cls.report = json.loads(cls.path.read_bytes())
        cls.z = cls.report["scheduler_disk_service"]
        cls.witness = BASE["observations"](cls.oracle, cls.etl)

    def test_whole_history(self):
        verify(self, self.report, self.witness)
        self.assertEqual(self.z["selected_service_rows"], [64])
        self.assertEqual(self.z["scope_gaps"], ["selected_duration_partial"])
        self.assertEqual(self.z["hypothesis"]["busy_issue_rows"], [64])
        self.assertEqual(self.z["totals"]["issue_queue_ticks"]["busy_at_issue"], "27074")
        self.assertEqual(self.report["scheduler_disk_peers"]["totals"]["peer_class_ticks"]["outside_only"], "26511")
        self.assertEqual(self.z["service_query"]["page"]["service_rows"][63]["disk_service_duration"]["nanoseconds"], "2001000")

    def test_mixed_and_no_requests(self):
        result = invoke(*self.common, "--left", 88, 8932, "--right", 88, 33228, code=1)
        z = result["scheduler_disk_service"]
        self.assertEqual(z["totals"]["issue_queue_ticks"], dict(empty_at_issue="0", busy_at_issue="2556",
                         mixed_at_issue="359", unresolved_at_issue="0"))
        self.assertEqual(z["hypothesis"]["busy_issue_rows"], [18, 19])
        self.assertEqual(z["hypothesis"]["empty_issue_rows"], [17])
        empty = invoke(*self.common, "--left", 10784, 8828, "--right", 39424, 34248)["scheduler_disk_service"]
        self.assertEqual((empty["selected_service_rows"], empty["totals"]["service_requests"]), ([], 0))
        self.assertEqual(empty["history_totals"]["partial_service_requests"], 120)

    def test_receipt_and_missing_coverage(self):
        self.assertEqual(self.report["schema"], "kn.scheduler_wait_overlap.v18")
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v18")
        self.assertEqual((self.receipt["queue_matches"], self.receipt["partial_service_requests"]), (1, 1))
        self.assertEqual(pin(self.path), self.receipt["report_sha256"])
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.path), code=1), dict(self.receipt, matched=True))
        invoke(*self.full, "--output", self.path, code=2)
        invoke(*self.base, "--disk-service", "--phases", *self.selection, code=2)
        self.assertEqual(pin(self.path), self.receipt["report_sha256"])
        z = invoke(*self.full, "--disk-limit", 1, code=1)["scheduler_disk_service"]
        self.assertIsNone(z["service_query"])
        self.assertIsNone(z["totals"])
        self.assertIn("disk_peer_coverage_unavailable", z["scope_gaps"])

    def replay(self, change):
        def inject(*args):
            q = args[-1]
            q.update(deepcopy(self.z["service_query"]))
            change(q["page"])
            return q
        with patch.object(svc.source, "read", inject):
            return svc.measure(self.report, (None, None), None, None, None)

    def test_conflicting_service_rows(self):
        self.assertEqual(self.replay(lambda page: None), self.z)
        for change in (lambda page: page["service_rows"].pop(), lambda page: page["service_rows"].reverse(),
                       lambda page: page["disk_history"].update(source_sha256="f"*64),
                       lambda page: page["disk_history"]["events"][0].update(cpu=9000),
                       lambda page: page["service_rows"][63].update(queue_at_init=True),
                       lambda page: page["service_rows"][63]["io_duration"].update(nanoseconds="-1"),
                       lambda page: page["service_rows"][63]["disk_service_duration"].update(is_partial=1)):
            with self.assertRaises(ValueError):
                self.replay(change)
        for change in (lambda page: page["disk_history"]["clock"].update(lost_events=1),
                       lambda page: page["disk_history"].update(packet_limit_hit=True)):
            limited = self.replay(change)
            self.assertEqual(limited["status"], "partial")
            self.assertIsNone(limited["totals"])

    def test_missing_zero_and_disagreement(self):
        def full(page):
            for field in ("io_duration", "disk_service_duration"):
                page["service_rows"][63][field]["is_partial"] = False

        self.assertEqual(self.replay(full)["status"], "evaluated")
        missing = self.replay(lambda page: page["service_rows"][63].update(disk_service_duration=None))
        self.assertIn("selected_service_duration_missing", missing["scope_gaps"])
        self.assertEqual(missing["totals"]["missing_service_requests"], 1)
        zero = self.replay(lambda page: page["service_rows"][63].update(
            disk_service_duration=dict(nanoseconds="0", is_partial=False)))
        self.assertEqual(zero["totals"]["missing_service_requests"], 0)
        self.assertEqual(zero["totals"]["bound_matches"], 0)
        higher = self.replay(lambda page: page["service_rows"][63]["disk_service_duration"].update(nanoseconds="2722400"))
        self.assertIn("selected_service_exceeds_io", higher["scope_gaps"])
        changed = self.replay(lambda page: page["service_rows"][63].update(after_before=1))
        self.assertEqual(changed["hypothesis"]["unconfirmed_issue_rows"], [64])
        self.assertEqual(changed["totals"]["issue_queue_ticks"]["unresolved_at_issue"], "27074")
        self.assertEqual(changed["totals"]["queue_matches"], 0)

    def test_private_fragments(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.z
        page = z["service_query"]["page"]
        for item in (self.receipt, z, page, page["service_rows"][63], page["service_rows"][63]["storport_duration"],
                     z["service_details"][1], z["service_details"][1]["reconstructed_queue"],
                     z["totals"]["issue_queue_ticks"], z["totals"], z["history_totals"], z["hypothesis"]):
            self.assertTrue(inspect("data.txt", json.dumps(item).encode()), list(item))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "oracle", "disk"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    if pin(args.etl) != BASE["TASKBAR"]:
        parser.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.oracle = args.etl.resolve(), args.oracle.resolve()
    Trace.base = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl, "--etl-sha256", BASE["TASKBAR"]]
    Trace.common = [*Trace.base, "--phases", "--disk-requests", args.disk.resolve(), pin(args.disk), "--disk-service"]
    Trace.selection = ["--left", 4556, 7988, "--right", 10784, 8828]
    Trace.full = [*Trace.common, *Trace.selection, "--at-qpc", "6024545157410"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Order, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
