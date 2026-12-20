"""Exercise fixed-ceiling registration, recovery and replay without a driver."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


TOOL = Path(__file__).with_name("registered_page_pacing.py")
INDEX = TOOL.with_name("page_pacing_exclusions.py")
M = runpy.run_path(str(TOOL))
C, E, P = (M[k] for k in ("C", "E", "P"))
A, B = M["MODES"]
NATIVE = None


def item(n):
    return dict(receipt_sha256=f"{3*n:064x}", control_timeline_sha256=f"{3*n+1:064x}",
                mixed_timeline_sha256=f"{3*n+2:064x}")


class Campaign(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="kn-ceiling-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "campaign"
        self.exe = self.base / "fixture.exe"
        self.exe.write_bytes(b"test only")
        self.groups = [self.exclude("one", [item(1)]), self.exclude("two", [item(2)])]
        self.digest = M["register"](self.root, self.exe, 2, 1, self.groups)["plan_sha256"]

    def exclude(self, name, items):
        path = self.base / (name + ".kncampaign")
        record = dict(schema=E["SCHEMA"], controller=E["readers"](), excluded_page_recordings=items)
        return str(path), C["publish"](path, record)

    def command(self, *args, code=1):
        p = subprocess.run([sys.executable, "-I", "-B", str(TOOL), *map(str, args)], capture_output=True, timeout=90)
        self.assertEqual(p.returncode, code, p.stderr[:200])
        if code == 1:
            self.assertFalse(p.stdout)
        return p

    def runner(self, outcome):
        def child(cmd, **opts):
            opts["stdout"].write(b"raw")
            rc, err = outcome
            return subprocess.CompletedProcess(cmd, rc, stderr=err)
        return child

    def test_settings_and_controller_cannot_change(self):
        read = M["read_plan"]
        plan = read(self.root, self.digest)
        self.assertEqual(plan["command"], [["--self-test", "idle-load", mode] for mode in (A, B)])
        self.assertEqual(plan["idle_load_limits"], P["LIMITS"])
        self.assertEqual(plan["attempts"], 8)
        for changes in (dict(command=plan["command"][::-1]), dict(pair_order="ABAB"), dict(blocks_per_series=True),
                        dict(attempts=4), dict(series_ids=[plan["series_ids"][0]] * 2), dict(controller={}),
                        dict(receipt_schema="kn.page_pacing_test.v9"), dict(idle_load_limits=dict(P["LIMITS"], shutdown_pops=257))):
            data = C["encoded"](dict(plan, **changes))
            (self.root / M["PLAN"]).write_bytes(data)
            with self.subTest(key=list(changes)), self.assertRaises(ValueError):
                read(self.root, self.digest)
            with self.assertRaises(ValueError):
                read(self.root, C["sha"](data))
        for count, blocks in ((1, 1), (2, 0), (3, 6), (2, 9)):
            with self.assertRaises(ValueError):
                M["register"](self.base / "invalid", self.exe, count, blocks, self.groups)
            self.assertFalse((self.base / "invalid").exists())

    def test_exclusions_share_one_set_across_roles(self):
        prior, seen = E["exclusions"](self.groups)
        self.assertEqual(prior["excluded_runs"], 2)
        self.assertEqual(len(seen), 6)
        for key in item(1):
            fake = dict(item(3), **{key: item(1)["mixed_timeline_sha256"]})
            with self.assertRaisesRegex(ValueError, "reused"):
                E["exclusions"]([*self.groups, self.exclude(key, [fake])])
        with self.assertRaises(ValueError):
            E["exclusions"]([self.groups[0]] * 2)
        with self.assertRaises(ValueError):
            E["exclusions"]([])
        Path(self.groups[0][0]).write_bytes(Path(self.groups[1][0]).read_bytes())
        with self.assertRaises(ValueError):
            E["exclusions"](self.groups)

    def test_recovery_and_wrong_roles(self):
        snap = M["freeze"](self.root, self.digest)["snapshot_sha256"]
        report = M["evaluate"](self.root, self.digest, snap, self.groups[::-1])
        self.assertEqual(report["planned_pairs"], 4)
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertFalse(report["sealed_by_recorder"])
        self.assertFalse(any(s["pacing_pairs"] for s in report["repeat_series"]))
        other = self.exclude("three", [item(3)])
        for groups in (self.groups[:1], [self.groups[0], other], self.groups + [other]):
            with self.assertRaisesRegex(ValueError, "different development"):
                M["evaluate"](self.root, self.digest, snap, groups)
        flags = [v for pair in self.groups for v in ("--development", *pair)]
        args = ["evaluate", "--directory", self.root, "--plan-sha256", self.digest, "--snapshot-sha256"]
        self.command(*args, "0" * 64, *flags)
        self.assertEqual(json.loads(self.command(*args, snap, *flags, code=2).stdout), report)
        with self.assertRaises(FileExistsError):
            M["freeze"](self.root, self.digest)
        with self.assertRaises(ValueError):
            M["acquire"](self.root, self.digest, self.exe)

    def test_concurrent_claim_prevents_run_and_freeze(self):
        with M["exclusive"](self.root):
            for name in ("run", "snapshot"):
                extra = ("--exe", self.exe) if name == "run" else ()
                self.command(name, "--directory", self.root, "--plan-sha256", self.digest, *extra)
        self.assertFalse((self.root / M["START"]).exists())
        self.assertFalse((self.root / M["SNAPSHOT"]).exists())
        self.assertIn("snapshot_sha256", M["freeze"](self.root, self.digest))

    def test_modified_or_wrong_build_and_start_collision(self):
        self.exe.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "wrong executable"):
            M["acquire"](self.root, self.digest, self.exe)
        self.assertFalse((self.root / M["START"]).exists())
        self.exe.write_bytes(b"test only")
        stale = C["raw_path"](self.root, 5)
        stale.write_bytes(b"preserve")
        with self.assertRaisesRegex(ValueError, "not fresh"):
            M["acquire"](self.root, self.digest, self.exe)
        self.assertEqual(stale.read_bytes(), b"preserve")
        with self.assertRaisesRegex(ValueError, "without start"):
            M["freeze"](self.root, self.digest)

    def test_binary_change_stops_acquisition(self):
        def alter(cmd, **kwargs):
            self.exe.write_bytes(b"changed")
            return self.runner((0, b""))(cmd, **kwargs)
        with patch.object(subprocess, "run", side_effect=alter) as child:
            result = M["acquire"](self.root, self.digest, self.exe)
        self.assertEqual(child.call_count, 1)
        r = M["evaluate"](self.root, self.digest, result["snapshot_sha256"], self.groups)
        self.assertEqual(r["repeat_series"][0]["pacing_recordings"][0]["outcome"], "binary_mismatch")
        self.assertFalse(r["complete"])

    def test_refusals_and_untouched_positions(self):
        with patch.object(subprocess, "run", side_effect=self.runner((1, b"[publication.load] FAIL short-request-refused\r\n"))) as child:
            result = M["acquire"](self.root, self.digest, self.exe)
        self.assertEqual([a.args[0][1:] for a in child.call_args_list],
                         [["--self-test", "idle-load", mode] for mode in (A, B, B, A) * 2])
        self.assertEqual(result["recorded"], 0)
        report = M["evaluate"](self.root, self.digest, result["snapshot_sha256"], self.groups)
        for s in report["repeat_series"]:
            for arm in s["pressure_arms"]:
                self.assertEqual(arm["request_coverage"], dict(planned=4, completed=0, refused=2, unobserved=2))
        C["outcome_path"](self.root, 2).unlink()
        with self.assertRaisesRegex(ValueError, "snapshot drift"):
            M["evaluate"](self.root, self.digest, result["snapshot_sha256"], self.groups)

    def test_partial_acquisition_and_unfinished_raw(self):
        with patch.object(subprocess, "run", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            M["acquire"](self.root, self.digest, self.exe)
        self.assertTrue(C["raw_path"](self.root, 1).exists())
        with self.assertRaises(ValueError):
            M["acquire"](self.root, self.digest, self.exe)
        snap = M["freeze"](self.root, self.digest)["snapshot_sha256"]
        result = M["evaluate"](self.root, self.digest, snap, self.groups)
        self.assertFalse(result["sealed_by_recorder"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["repeat_series"][0]["pacing_recordings"][0]["outcome"], "missing")

    def test_outcomes_match_the_recorder_before_seal(self):
        modes = []

        def swap(cmd, **kwargs):
            if modes:
                name = C["outcome_path"](self.root, 1)
                row = C["document"](name)
                name.write_bytes(C["encoded"](dict(row, outcome="failed", receipt_sha256=None)))
            modes.append(cmd[-1])
            return self.runner((0, b""))(cmd, **kwargs)

        with patch.object(subprocess, "run", side_effect=swap), self.assertRaisesRegex(ValueError, "before sealing"):
            M["acquire"](self.root, self.digest, self.exe)
        self.assertFalse((self.root / M["SNAPSHOT"]).exists())

    def test_timed_out_and_bad_bytes(self):
        path = C["raw_path"](self.root, 1)
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("test", 1)):
            self.assertEqual(M["capture"](path, self.exe, C["binary"](self.exe), A), ("timed_out", None))
        with patch.object(subprocess, "run", side_effect=self.runner((0, b""))):
            with self.assertRaises(FileExistsError):
                M["capture"](path, self.exe, C["binary"](self.exe), A)
            path.unlink()
            result = M["acquire"](self.root, self.digest, self.exe)
        path.write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "recording changed"):
            M["evaluate"](self.root, self.digest, result["snapshot_sha256"], self.groups)

    def test_verdict_requires_observations_and_intact_pairs(self):
        def row(n):
            cap = M["CAPS"][M["arm"](n)]
            metrics = dict.fromkeys((*P["ORDINARY_TIMES"], "first_read_to_last_close_us", "paced_wait_us",
                                     "page_close_p99_us", "capture_backpressure_us"), 1)
            bounds = dict(lower=n, upper=n+1)
            return dict(slot=n, ceiling=cap, outcome="recorded", pressure_maxima=dict.fromkeys(P["LIMITS"], 1),
                        exceeded=[], page_pacing=metrics, request_close_bounds_us=dict(short=bounds, long=bounds))
        rows = list(map(row, range(1, 5)))
        qualified = M["summarize"](rows)
        self.assertTrue(qualified["complete"])
        self.assertEqual(qualified["verdict"], "within_limits")
        self.assertEqual([p["request_close_delta_us"]["short"] for p in qualified["pacing_pairs"]],
                         [dict(lower=0, upper=2), dict(lower=-2, upper=0)])
        for r in rows:
            r["pressure_maxima"]["writer_wait_us"] = None
        empty = M["summarize"](rows)
        self.assertEqual(empty["verdict"], "inconclusive")
        self.assertEqual(empty["pressure_arms"][0]["unmeasured_metrics"], ["writer_wait_us"])
        self.assertIsNone(empty["pacing_pairs"][0]["pacing_delta"]["writer_wait_us"])
        rows[0] = dict(slot=1, ceiling=112, outcome="missing")
        rows[1]["exceeded"] = ["poll_gap_us"]
        report = M["summarize"](rows)
        self.assertEqual(report["verdict"], "exceeded")
        self.assertFalse(report["complete"])
        self.assertEqual((len(report["pacing_pairs"]), report["intact_blocks"]), (1, 0))
        self.assertEqual(report["pacing_pairs"][0]["limit_112_recording"], 4)


class Recordings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not NATIVE:
            raise unittest.SkipTest("supply four pinned fixed-ceiling recordings in ABBA order")
        if len(NATIVE) != 4:
            raise ValueError("expected one block")
        cls.raw = []
        for path, digest in NATIVE:
            data = C["read_bytes"](Path(path), C["MAX_BYTES"])
            C["check"](C["sha"](data) == C["pin"](digest), "wrong native recording")
            cls.raw.append(data)

    def test_two_independent_timeline_identities(self):
        first = E["identity"](self.raw[0])
        valid, last = M["replay"](self.raw[0], 1, set(), None)
        self.assertEqual(valid["receipt_sha256"], first["receipt_sha256"])
        self.assertIn("overdue_pages", valid["control_late_closure"])
        for key in first:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "reused"):
                M["replay"](self.raw[0], 1, {first[key]}, None)
        with self.assertRaisesRegex(ValueError, "nonchronological"):
            M["replay"](self.raw[0], 1, set(), last)
        with self.assertRaisesRegex(ValueError, "wrong arm"):
            M["replay"](self.raw[0], 2, set(), None)
        seen = set()
        M["replay"](self.raw[0], 1, seen, None)
        with self.assertRaisesRegex(ValueError, "reused"):
            M["replay"](self.raw[0] + b" ", 1, seen, None)

    def test_index_cli_checks_every_input_and_does_not_replace(self):
        with tempfile.TemporaryDirectory(prefix="kn-ceiling-") as temp:
            target = Path(temp) / "group.kncampaign"
            prefix = [sys.executable, "-I", "-B", str(INDEX), "--output", str(target)]

            def issue(items, expected):
                flags = [value for pair in items for value in ("--input", *pair)]
                result = subprocess.run([*prefix, *flags], capture_output=True, timeout=240)
                self.assertEqual(result.returncode, expected)
                if expected:
                    self.assertFalse(result.stdout)
                return result.stdout

            issue([(NATIVE[0][0], "0"*64)], 1)
            issue([NATIVE[0], NATIVE[0]], 1)
            self.assertFalse(target.exists())
            result = json.loads(issue(NATIVE, 0))
            prior, seen = E["exclusions"]([(target, result["exclusion_sha256"])])
            self.assertEqual((prior["excluded_runs"], len(seen)), (4, 12))
            issue([NATIVE[0]], 1)
            self.assertEqual(C["sha"](target.read_bytes()), result["exclusion_sha256"])

    def test_matching_block_and_broken_second_series(self):
        # The child is replaced by saved bytes. These are reader controls,
        # never new measurements or an independent performance comparison.
        with tempfile.TemporaryDirectory(prefix="kn-ceiling-") as temp:
            root = Path(temp) / "test"
            exe = Path(temp) / "control.exe"
            exe.write_bytes(b"test fixture")
            group = Path(temp) / "index.kncampaign"
            saved = dict(schema=E["SCHEMA"], controller=E["readers"](), excluded_page_recordings=[item(0)])
            indexes = [(group, C["publish"](group, saved))]
            digest = M["register"](root, exe, 2, 1, indexes)["plan_sha256"]
            samples = iter(self.raw + [None] * 4)

            def record(cmd, **options):
                data = next(samples)
                if data:
                    options["stdout"].write(data)
                return subprocess.CompletedProcess(cmd, 0 if data else 1, stderr=b"")

            with patch.object(subprocess, "run", side_effect=record):
                receipt = M["acquire"](root, digest, exe)
            args = [sys.executable, "-I", "-B", str(TOOL), "evaluate", "--directory", str(root),
                    "--plan-sha256", digest, "--snapshot-sha256", receipt["snapshot_sha256"],
                    "--development", str(group), indexes[0][1]]
            proc = subprocess.run(args, timeout=240, capture_output=True)
            self.assertEqual(proc.returncode, 2, proc.stderr[:100])
            report = json.loads(proc.stdout)
            first, second = report["repeat_series"]
            self.assertEqual((len(first["pacing_pairs"]), len(second["pacing_pairs"])), (2, 0))
            self.assertFalse(report["complete"])
            self.assertTrue(report["sealed_by_recorder"])
            self.assertEqual([x["slot"] for x in second["pacing_recordings"]], [5, 6, 7, 8])
            self.assertEqual(first["pacing_pairs"][1]["limit_32_recording"], 3)
            C["raw_path"](root, 3).write_bytes(self.raw[1])
            proc = subprocess.run(args, timeout=90, capture_output=True)
            self.assertEqual((proc.returncode, proc.stdout), (1, b""))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    NATIVE = parser.parse_args().input
    unittest.main(argv=[sys.argv[0]], verbosity=2)
