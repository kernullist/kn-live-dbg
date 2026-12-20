"""Controls for the owned page pacing comparison, including release and read boundaries."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


TOOL = Path(__file__).resolve().with_name("analyze-page-pacing.py")
M = runpy.run_path(str(TOOL))
C = M["C"]
SAVED = None


class PacingTests(unittest.TestCase):
    def setUp(self):
        self.pages = [dict(queued_us="10", read_start_us="10") for _ in range(1024)]
        self.rows = [dict(start_us="10", finish_us="10", pops_before="1856", pops_after="1856")
                     for _ in range(832)]

    def replay(self, paced=True):
        return M["permits"](self.pages, self.rows, [10, 10, 10], [0, 193, 194, 1856], paced)

    def test_first_and_last_permits_exactly_at_threshold(self):
        self.rows[0].update(pops_before="193", pops_after="194")
        report = self.replay()
        self.assertEqual(report["paced_waits"], 1)
        self.assertEqual(report["paced_wait_us"], 0)
        self.assertEqual(report["last_permit_pops"], 1856)
        self.assertEqual(report["permit_checks"], 832)

    def test_cannot_borrow_one_removal(self):
        self.rows[0].update(pops_before="193", pops_after="193")
        with self.assertRaises((ValueError, AssertionError)):
            self.replay()
        self.assertEqual(self.replay(False)["paced_waits"], 0)

    def test_permit_cannot_advance_under_lock(self):
        self.rows[0].update(pops_before="194")
        for paced in (False, True):
            with self.subTest(paced=paced), self.assertRaises((ValueError, AssertionError)):
                self.replay(paced)

    def test_release_must_be_observable(self):
        self.pages[191]["queued_us"] = "7"
        self.rows[0].update(start_us="8", finish_us="9")
        with self.assertRaises((ValueError, AssertionError)):
            self.replay()
        self.rows[0].update(pops_before="0", finish_us="10")
        self.assertEqual(self.replay()["longest_paced_wait_us"], 2)
        self.rows[1].update(pops_before="194", pops_after="194")
        with self.assertRaises((ValueError, AssertionError)):
            self.replay()

    def test_exact_drains_and_clock_brackets(self):
        calls = [("events", 8, 10), ("events", 15, 20), ("poll", 30, 31)]
        trial = dict(drain_batches=[dict(removals=[0] * i) for i in (0, 1999, 71)],
                     analysis_turns=[dict(end_us="22", decisions=[dict(selected="pipeline_events")] * 2)])
        release = dict(pops="1999", at_us="22")
        self.assertEqual(M["releases"](trial, [release], calls), ([22], [0, 1999]))
        for bad in ([], [release, release], [dict(release, at_us="19")], [dict(release, at_us="23")],
                    [dict(release, pops="1998")]):
            with self.assertRaises((ValueError, AssertionError)):
                M["releases"](trial, bad, calls)

    def test_pair_direction_bounds_and_absent_wait(self):
        def row(paced):
            maxima = dict(M["LIMITS"], writer_wait_us=None, shutdown_pops=97 if paced else 150)
            times = dict(page_close_p99_us=90, capture_backpressure_us=1, paced_wait_us=20 if paced else 0,
                         first_read_to_last_close_us=300)
            bounds = dict(lower=7, upper=9) if paced else dict(lower=8, upper=10)
            return dict(mode=M["PACED" if paced else "FREE"], pressure_maxima=maxima, page_pacing=times,
                        request_close_bounds_us=dict(long=bounds, short=bounds))
        rows = list(map(row, (False, True, True, False)))
        order = [(0, 1), (2, 3), (4, 5), (6, 7)]
        pairs = M["compare"](rows, order)
        self.assertEqual([v["paced_recording"] for v in pairs], [2, 3])
        for pair in pairs:
            self.assertEqual(pair["pacing_delta"]["shutdown_pops"], -53)
            self.assertEqual(pair["pacing_delta"]["paced_wait_us"], 20)
            self.assertIsNone(pair["pacing_delta"]["writer_wait_us"])
            self.assertEqual(pair["request_close_delta_us"]["short"], dict(lower=-3, upper=1))
        for group, spans in ((rows, order[::-1]), (rows, [(0, 2)] + order[1:]), (rows[:2], order[:2]),
                             (rows[1:] + rows[:1], order), (rows * 9, [(i, i) for i in range(36)])):
            with self.assertRaises((ValueError, AssertionError)):
                M["compare"](group, spans)


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SAVED:
            raise unittest.SkipTest("supply four --input recordings for the native comparison")
        if len(SAVED) != 4:
            raise ValueError("expected four recordings")
        file, digest = SAVED[1]
        raw = C["read_bytes"](Path(file), C["MAX_BYTES"])
        if C["sha"](raw) != C["pin"](digest):
            raise ValueError("wrong native digest")
        cls.data = json.loads(raw.decode("utf-8-sig"))

    def test_native_comparison(self):
        args = [sys.executable, "-I", "-B", str(TOOL)]
        for group in SAVED:
            args.extend(["--input", *group])
        result = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
        self.assertEqual(result["schema"], "kn.page_pacing.v1")
        self.assertEqual(len(result["pacing_pairs"]), 2)
        self.assertEqual(len(result["pacing_recordings"]), 4)
        for r, lead in zip(result["pacing_recordings"], (0, 96, 96, 0)):
            self.assertEqual(r["page_pacing"]["page_lead"], lead)
            if lead:
                self.assertLessEqual(r["pressure_maxima"]["shutdown_pops"], 214)
                self.assertGreaterEqual(r["page_pacing"]["last_permit_pops"], 1856)
            else:
                self.assertEqual(r["page_pacing"]["paced_waits"], 0)

    def test_reject_mixed_controls_and_false_readings(self):
        for bad in ("mode", "lead", "nested", "sampler", "missing", "extra", "control", "cursor",
                    "drain", "time", "depth", "window", "schema"):
            data = deepcopy(self.data)
            trial = data["runs"][1]
            profile = trial["page_pacing"]
            if bad == "mode":
                data["mode"] = M["FREE"]
            elif bad == "lead":
                profile["page_lead"] = 96
            elif bad == "nested":
                trial["jobs"][1]["page_lead"] = "96"
            elif bad == "sampler":
                trial["consumer_priority"] = {}
            elif bad == "missing":
                profile["read_permits"].pop()
            elif bad == "extra":
                profile["read_permits"].append({})
            elif bad == "control":
                data["runs"][0]["page_pacing"] = trial.pop("page_pacing")
            elif bad == "cursor":
                profile["read_permits"][-1]["pops_after"] = "1855"
            elif bad == "drain":
                profile["drain_releases"][0]["at_us"] = "0"
            elif bad == "time":
                profile["read_permits"][0]["start_us"] = "0"
            elif bad == "depth":
                trial["capture_queue_limit"] = "384"
            elif bad == "window":
                trial["idle_window_ms"] = "100"
            else:
                data["schema"] = "kn.idle_load_test.v11"
            with self.subTest(bad=bad), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](data), set())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    SAVED = parser.parse_args().input
    unittest.main(argv=[sys.argv[0]], verbosity=2)
