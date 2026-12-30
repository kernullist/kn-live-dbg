"""Check writer wait thresholds and the separation of delayed and ordinary pressure runs."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).with_name("analyze-writer-wait.py")
W = runpy.run_path(str(SCRIPT))
C, A, LIMITS = W["C"], W["A"], W["LIMITS"]
CONTROL = None


class BoundaryTests(unittest.TestCase):
    def test_delay(self):
        gate = dict(begin_us="10", first_wait_us="8", seen_us="12", release_us="20")
        first = dict(first_wait_us=8, wait_pops=0, first_removal_us=22, pressure_sleep_us=10)
        writer = ("writer_start", 7, 10)
        poll = ("poll", 20, 21)
        verify = W["verify_gate"]
        self.assertEqual(verify(gate, writer, poll, first),
                         dict(launch_to_poll_us=10, wait_to_observation_us=4,
                              observation_to_release_us=8, release_to_poll_us=0))
        for key in gate:
            for value in (0, True, "01", "-1", "0", str(1 << 64)):
                with self.assertRaises(ValueError):
                    verify(dict(gate, **{key: value}), writer, poll, first)
        for change in (dict(seen_us="9"), dict(begin_us="9"), dict(release_us="12"),
                       dict(release_us="21"), dict(first_wait_us="9"), dict(extra="8")):
            with self.assertRaises(ValueError):
                verify(dict(gate, **change), writer, poll, first)
        for change in (dict(wait_pops=1), dict(first_wait_us=9), dict(first_removal_us=19),
                       dict(pressure_sleep_us=0)):
            with self.assertRaises(ValueError):
                verify(gate, writer, poll, dict(first, **change))

    def test_maximum_and_sum(self):
        self.assertEqual(LIMITS["writer_wait_us"], 250000)
        self.assertEqual(LIMITS["run_wait_us"], 250000)
        for waits, expected in (([], []), ([249999], []), ([250000], []), ([125000, 125000], []),
                                ([250000, 1], ["run_wait_us"]), ([250001], ["writer_wait_us", "run_wait_us"])):
            values = {k: [n] for k, n in LIMITS.items()}
            values.update(writer_wait_us=waits, run_wait_us=[sum(waits)])
            report = W["check_limits"](values, LIMITS)
            self.assertCountEqual(report["exceeded"], expected)
            self.assertEqual(report["unmeasured"], [] if waits else ["writer_wait_us"])
            self.assertEqual(report["verdict"], ("exceeded" if expected else
                                                 "within_limits" if waits else "inconclusive"))
            self.assertEqual(report["maxima"]["writer_wait_us"], max(waits, default=None))
            self.assertEqual(report["maxima"]["run_wait_us"], sum(waits))

    def test_saved_control(self):
        if CONTROL is None:
            self.skipTest("supply --control FILE SHA256 for the delayed consumer")
        path, digest = CONTROL
        raw = W["Q"]["read"](Path(path), digest)
        data = json.loads(raw)
        report = W["inspect"](raw, "pressure-wait")
        self.assertTrue(report["controlled"])
        self.assertEqual(report["receipt_sha256"], digest)
        self.assertEqual(report["insertions"], report["removals"])
        self.assertGreaterEqual(report["peak"], report["threshold"])
        waits = report["waits"]
        self.assertGreater(waits[0]["pressure_sleep_us"], 0)
        self.assertEqual(waits[0]["wait_pops"], 0)
        for w in waits:
            self.assertEqual(w["to_first_removal_us"] + w["removal_to_relief_us"] + w["relief_to_resume_us"],
                             w["wait_to_resume_us"])
        durations = [w["wait_to_resume_us"] for w in waits]
        self.assertEqual(max(durations), report["maxima"]["writer_wait_us"])
        self.assertEqual(sum(durations), report["maxima"]["run_wait_us"])

        # Exercise the campaign's exact comparison on measured values only.
        # The delayed source must never qualify for an ordinary campaign.
        limits = {k: report["maxima"][k] for k in C["METRICS"]}
        samples = {k: [v] for k, v in limits.items()}
        samples["writer_wait_us"] = durations
        results = [dict(idle_measurements=samples)]
        for delta in (-1, 0, 1):
            bound = limits["writer_wait_us"] + delta
            evaluated = C["aggregate"](results, dict(limits, writer_wait_us=bound))
            self.assertEqual(evaluated["verdict"], "exceeded" if delta < 0 else "within_limits")
            self.assertEqual(evaluated["idle_load_metrics"]["writer_wait_us"]["over_limit"],
                             sum(d > bound for d in durations))
        with self.assertRaises(ValueError):
            C["replay"](A, raw, dict(receipt_schema="kn.idle_load_test.v11"))
        with self.assertRaises(ValueError):
            W["inspect"](raw, "pressure")
        args = [sys.executable, "-I", "-B", str(SCRIPT), "--mode", "pressure-wait", "--input", path, "--sha256"]
        cli = subprocess.run([*args, digest], capture_output=True, timeout=60)
        self.assertEqual(cli.returncode, 0 if report["verdict"] == "within_limits" else 2)
        self.assertEqual(json.loads(cli.stdout), report)
        bad = subprocess.run([*args, "0" * 64], capture_output=True, timeout=60)
        self.assertEqual((bad.returncode, bad.stdout), (1, b""))

        trial = data["runs"][1]
        gate = data["wait_gate"]
        canonical = C["encoded"](data)
        self.assertEqual(W["inspect"](canonical, "pressure-wait"),
                         dict(report, receipt_sha256=C["sha"](canonical)))
        row = next(p["reporting"] for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"
                   and p["reporting"]["consumer_wait"] is not None)
        for target, key, changed in ((gate, "first_wait_us", str(int(gate["first_wait_us"]) + 1)),
                                     (gate, "release_us", gate["seen_us"]), (row, "pressure_sleep_us", "0"),
                                     (row["consumer_wait"], "wait_pops", "1"),
                                     (row["consumer_wait"], "relief_pop", "0"),
                                     (data, "mode", "pressure"), (data, "schema", "kn.idle_load_test.v11")):
            old = target[key]
            try:
                target[key] = changed
                with self.assertRaises((ValueError, AssertionError)):
                    W["inspect"](C["encoded"](data), "pressure-wait")
            finally:
                target[key] = old


if __name__ == "__main__":
    if not C["FILES"]["safe_outputs"](sys.argv[1:]):
        sys.exit(1)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--control", nargs=2, metavar=("FILE", "SHA256"))
    options, remaining = parser.parse_known_args()
    if options.control:
        CONTROL = options.control[0], options.control[1].lower()
    unittest.main(argv=[sys.argv[0], *remaining])
