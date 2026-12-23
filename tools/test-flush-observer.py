"""Check writer sample attribution and optionally verify private native recordings."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).with_name("analyze-flush-observer.py")
A = runpy.run_path(str(TOOL))


def view(at=12):
    def io(t):
        return dict(begin_us=str(t), end_us=str(t + 1), io_pending=True, io_win32="0")
    return dict(before_io=io(at), state_begin_us=str(at + 1), state_end_us=str(at + 3),
                state_win32="0", writer_state="5", after_io=io(at + 3))


def profile(*views):
    return dict(schema="kn.writer_flush_samples.v1", start_us="3", writer_enter_us="4",
                writer_leave_us="80", observer_joined_us="90", views=list(views),
                sample_count=str(len(views)), capped=len(views) == 2048)


def parse(p):
    return list(A["observations"](p, 2, 5, 78, 95))


class Samples(unittest.TestCase):
    def test_lifetime(self):
        self.assertEqual(len(parse(profile(view(3), view(77)))), 2)
        for k, v in (("start_us", "1"), ("writer_enter_us", "6"), ("writer_leave_us", "77"),
                     ("observer_joined_us", "96"), ("sample_count", "2"), ("sample_count", "01"),
                     ("capped", True), ("capped", 0), ("writer_tid", "8")):
            with self.subTest(key=k, value=v), self.assertRaises(ValueError):
                parse(dict(profile(view()), **{k: v}))
        for views in ([view(2)], [view(87)], [view(), view()], [view(30), view(24)]):
            with self.assertRaises(ValueError):
                parse(profile(*views))

    def test_stopped_before_first_or_at_cap(self):
        self.assertEqual(parse(profile()), [])
        for count in (2048, 2049):
            p = profile(*(view(12 + 6 * i) for i in range(count)))
            p["writer_leave_us"] = p["observer_joined_us"] = "13000"
            if count == 2048:
                self.assertEqual(len(list(A["observations"](p, 2, 5, 78, 13001))), count)
            else:
                with self.assertRaises(ValueError):
                    list(A["observations"](p, 2, 5, 78, 13001))

    def test_no_value_on_failure(self):
        s = view()
        s["after_io"].update(io_win32="5", io_pending=None)
        s.update(state_win32="31", writer_state=None)
        r = A["classify"](parse(profile(s)), [(10, 19)], [])
        self.assertEqual(r["observer_query_failures"], dict(after_io=1, state=1))
        self.assertEqual(r["usable_flush_views"], 0)
        self.assertEqual(r["flush_io_queries"], dict(pending=1, unavailable=1, clear=0))
        for k, v in (("writer_state", "5"), ("state_win32", "0"), ("state_win32", "4294967296"),
                     ("state_begin_us", "12"), ("state_end_us", "16")):
            with self.subTest(key=k), self.assertRaises(ValueError):
                parse(profile(dict(s, **{k: v})))
        for k, v in (("io_win32", "5"), ("io_pending", 1), ("io_pending", None), ("end_us", "11")):
            with self.subTest(key=k), self.assertRaises(ValueError):
                parse(profile(dict(s, before_io=dict(s["before_io"], **{k: v}))))

    def test_do_not_pair_across_flushes(self):
        r = A["classify"](parse(profile(view())), [(10, 14), (14, 19)], [(9, 20)])
        self.assertEqual(r["flush_views"], 0)
        self.assertEqual(r["unassigned_views"], 1)
        self.assertEqual(r["overdue_io_queries"]["pending"], 2)
        self.assertEqual(r["overdue_state_counts"], [])

    def test_ties_and_overlapping_windows(self):
        for span in [(12, 18), (10, 16), (10, 12), (16, 22), (14, 14)]:
            r = A["classify"](parse(profile(view())), [span], [])
            self.assertEqual(r["flush_views"], 0)
        with self.assertRaises(ValueError):
            A["classify"]([], [(10, 13), (12, 17)], [])
        def page(start, end):
            return dict(queued_us=str(start + 1), read_start_us=str(start), dispatched_us=str(2_000_000 + end))
        self.assertEqual(A["late_windows"]([page(10, 20), page(1, 13), page(20, 25), page(30, 30)]),
                         [(2_000_001, 2_000_025)])

    def test_repeated_views_of_one_flush(self):
        s = view(20)
        s.update(writer_state="1")
        s["after_io"]["io_pending"] = False
        r = A["classify"](parse(profile(view(), s)), [(10, 26)], [(12, 25)])
        self.assertEqual((r["observed_flushes"], r["flush_views"], r["overdue_flush_views"]), (1, 2, 1))
        self.assertEqual(r["overdue_state_counts"], [dict(state="ready", pending_io="changed", samples=1)])

    def test_ready_with_pending_io(self):
        # A ready state and two positive queries can occur together.
        s = dict(view(), writer_state="1")
        r = A["classify"](parse(profile(s)), [(10, 19)], [(11, 18)])
        self.assertEqual(r["overdue_state_counts"], [dict(state="ready", pending_io="both_pending", samples=1)])
        self.assertEqual(r["overdue_io_queries"]["pending"], 2)
        self.assertEqual(r["overdue_observed_flushes"], 1)

    def test_all_short_intervals(self):
        spans = [(2, 5), (5, 5), (5, 9), (11, 13)]
        inside = A["containing"](spans)
        for a in range(16):
            for b in range(a, 16):
                expected = next((i for i, (x, y) in enumerate(spans) if x < a and b < y), None)
                self.assertEqual(inside(a, b), expected)


class Recordings(unittest.TestCase):
    paths = []

    @staticmethod
    def run_cli(path):
        return subprocess.run([sys.executable, "-I", "-B", str(TOOL), "--input", str(path)],
                              capture_output=True, timeout=120)

    def test_native_counts_by_enumeration(self):
        for path in self.paths:
            raw = path.read_bytes()
            data = json.loads(raw)
            with self.subTest(receipt=path.name):
                proc = self.run_cli(path)
                self.assertIn(proc.returncode, (0, 2))
                result = json.loads(proc.stdout)
                self.assertEqual(result["receipt_sha256"], hashlib.sha256(raw).hexdigest())
                trial = data["runs"][1]
                pages = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
                windows = [(int(p["flush_start_us"]), int(p["flush_end_us"])) for p in pages]
                samples = trial["writer_flush_observer"]["views"]
                deadlines = [(max(int(p["read_start_us"]) + 2_000_000, int(p["queued_us"])),
                              int(p["dispatched_us"])) for p in pages]
                # Enumerate the boundaries of the covered windows directly.
                def overdue(begin, end):
                    right = begin
                    for start, finish in sorted(deadlines):
                        if start < begin or (right > begin and start <= right):
                            right = max(right, finish)
                    return right > end
                late_hits, late_counts, late_io = set(), Counter(), Counter()
                counts, individual = Counter(), Counter()
                assigned, good = set(), 0
                for s in samples:
                    first, last = s["before_io"], s["after_io"]
                    a, b = int(first["begin_us"]), int(last["end_us"])
                    values = first["io_pending"], last["io_pending"]
                    for call in (first, last):
                        if any(l < int(call["begin_us"]) and int(call["end_us"]) < h for l, h in windows):
                            individual[call["io_pending"]] += 1
                            if overdue(int(call["begin_us"]), int(call["end_us"])):
                                late_io[call["io_pending"]] += 1
                    for page, (l, h) in enumerate(windows):
                        if l < a and b < h:
                            assigned.add(page)
                            state = s["writer_state"]
                            name = {None: "unavailable", "1": "ready", "5": "waiting", "2": "running",
                                    "3": "standby"}.get(state, "other")
                            io = {(True, True): "both_pending", (False, False): "both_clear",
                                   (True, False): "changed", (False, True): "changed"}.get(values, "unavailable")
                            counts[name, io] += 1
                            if overdue(a, b):
                                late_hits.add(page)
                                late_counts[name, io] += 1
                            good += state is not None and None not in values
                self.assertEqual(result["overdue_flush_views"], sum(late_counts.values()))
                self.assertEqual(result["overdue_observed_flushes"], len(late_hits))
                self.assertEqual(result["overdue_state_counts"],
                                 [dict(state=k, pending_io=v, samples=n) for (k, v), n in sorted(late_counts.items())])
                self.assertEqual(result["overdue_io_queries"], dict(pending=late_io[True], clear=late_io[False],
                                                                   unavailable=late_io[None]))
                self.assertEqual(result["sample_count"], len(samples))
                self.assertEqual(result["observed_flushes"], len(assigned))
                self.assertEqual(result["usable_flush_views"], good)
                self.assertEqual(result["unassigned_views"], len(samples) - sum(counts.values()))
                self.assertEqual(result["flush_io_queries"], dict(pending=individual[True], clear=individual[False],
                                                                 unavailable=individual[None]))
                self.assertEqual(result["flush_state_counts"],
                                 [dict(state=k, pending_io=v, samples=n) for (k, v), n in sorted(counts.items())])
                self.assertEqual(result["late_pages"], sum(int(p["close_end_us"]) - int(p["read_start_us"]) >
                                                           2_000_000 for p in pages))
                partial = result["capped"] or result["observer_query_failures"]
                self.assertEqual(proc.returncode, 0 if good and not partial else 2)

    def test_cli_contract_on_modified_copies(self):
        data = json.loads(self.paths[0].read_bytes())
        t = data["runs"][1]
        observer = t["writer_flush_observer"]
        page = next(p for p in t["jobs"] if p["schema"] == "kn.page_io.v1" and
                    int(p["flush_end_us"]) - int(p["flush_start_us"]) >= 6)
        sample = view(int(page["flush_start_us"]) + 1)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scratch"
            def run(value, code):
                path.write_bytes(json.dumps(value, separators=(",", ":")).encode())
                proc = self.run_cli(path)
                self.assertEqual(proc.returncode, code)
                if code == 1:
                    self.assertEqual(proc.stdout, b"")
                else:
                    return json.loads(proc.stdout)["observation_status"]
            observer.update(sample_count="1", capped=False, views=[sample])
            self.assertEqual(run(data, 0), "sampled")
            observer.update(views=[sample, view(int(sample["after_io"]["end_us"]) + 1)], sample_count="2")
            observer["views"][1].update(state_win32="31", writer_state=None)
            self.assertEqual(run(data, 2), "partial")
            observer.update(sample_count="0", views=[])
            self.assertEqual(run(data, 2), "unobserved")
            run(dict(data, mode="pressure-recheck-routed"), 1)
            run(dict(data, driver_loaded=True), 1)
            run(dict(data, passed=False), 1)
            t["writer_runtime_profile"] = {}
            run(data, 1)
            del t["writer_runtime_profile"]
            t["preparation_waves"][2]["reference_recheck"]["prequeued"] = True
            run(data, 1)
            # Keep an otherwise valid recording to distinguish duplicate
            # key rejection from a schema or missing-field failure.
            original = self.paths[0].read_bytes()
            self.assertTrue(original.startswith(b"{"))
            path.write_bytes(b'{"passed":true,' + original[1:])
            proc = self.run_cli(path)
            self.assertEqual((proc.returncode, proc.stdout), (1, b""))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, nargs="+", help="private pressure-recheck-writer recordings")
    args = parser.parse_args()
    cases = unittest.defaultTestLoader.loadTestsFromTestCase(Samples)
    if args.input:
        Recordings.paths = args.input
        cases.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(Recordings))
    print(f"native recordings={len(Recordings.paths)}", flush=True)
    sys.exit(0 if unittest.TextTestRunner().run(cases).wasSuccessful() else 1)
