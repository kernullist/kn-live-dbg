"""Check counterbalanced registration, protected acquisition and private replay."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


TOOL = Path(__file__).with_name("balanced_page_pacing.py")
M = runpy.run_path(str(TOOL))
C, R, E, P = (M[k] for k in ("C", "R", "E", "P"))
NATIVE = None


class Comparison(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="kn-balanced-")
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name)
        self.exe = self.home / "control.exe"
        self.exe.write_bytes(b"no process launch")
        self.root = self.home / "trial"
        self.groups = []
        for i in (1, 4):
            record = dict(receipt_sha256=f"{i:064x}", control_timeline_sha256=f"{i+1:064x}",
                          mixed_timeline_sha256=f"{i+2:064x}")
            index = dict(schema=E["SCHEMA"], controller=E["readers"](), excluded_page_recordings=[record])
            path = self.home / f"prior-{i}.kncampaign"
            self.groups.append((path, C["publish"](path, index)))
        self.digest = M["register"](self.root, self.exe, 2, self.groups, 2)["plan_sha256"]

    def command(self, action, *args, status=1):
        prefix = [sys.executable, "-B", "-I", str(TOOL), action, "--directory", self.root]
        child = subprocess.run([*prefix, *args], timeout=360, capture_output=True)
        self.assertEqual(child.returncode, status, child.stderr[:96])
        if status == 1:
            self.assertFalse(child.stdout)
        else:
            self.assertFalse(child.stderr)
            return json.loads(child.stdout)

    def flags(self, groups=None):
        groups = self.groups if groups is None else groups
        return [x for pair in groups for x in ("--development", *pair)]

    def test_all_orders_and_positions(self):
        for size in (2, 4, 6, 8):
            root = self.home / str(size)
            saved = M["register"](root, self.exe, size, self.groups[::-1], 2)
            plan = M["read_plan"](root, saved["plan_sha256"])
            schedule = list(M["schedule"](plan))
            self.assertEqual(saved["attempts"], 8 * size)
            self.assertEqual([s[1] for s in schedule], list(range(1, 8 * size + 1)))
            for i, block in enumerate(("ABBABAAB", "BAABABBA")):
                slots = [s for s in schedule if s[0] == i]
                self.assertEqual("".join("AB"[s[4]] for s in slots), block * (size // 2))
                for position in range(1, 5):
                    pair = [s[4] for s in slots if s[3] == position]
                    self.assertEqual([pair.count(k) for k in (0, 1)], [size // 2] * 2)
                self.assertEqual([s[2] for s in slots], [n for n in range(1, size + 1) for _ in range(4)])

    def test_register_rejects_missing_and_unbalanced(self):
        root = self.home / "invalid"
        for blocks in (False, True, 0, 1, 3, 5, 7, 9, 10):
            with self.subTest(blocks=blocks), self.assertRaises(ValueError):
                M["register"](root, self.exe, blocks, self.groups, 2)
            self.assertFalse(root.exists())
        for groups in (self.groups[:1], self.groups * 2):
            with self.assertRaises(ValueError):
                M["register"](root, self.exe, 2, groups, 2)
            self.assertFalse(root.exists())

    def test_rehashed_plan_cannot_change_schedule_or_reader(self):
        plan = M["read_plan"](self.root, self.digest)
        for key, value in (("pair_order", [["ABBA", "ABBA"], ["BAAB", "BAAB"]]),
                           ("pair_order", plan["pair_order"][::-1]), ("pair_order", "ABBA"),
                           ("position_pairing", "pooled"), ("controller", R["SOURCES"]),
                           ("idle_load_limits", dict(plan["idle_load_limits"], poll_gap_us=999999)),
                           ("command", plan["command"][::-1]), ("attempts", 8)):
            data = C["encoded"](dict(plan, **{key: value}))
            (self.root / R["PLAN"]).write_bytes(data)
            with self.subTest(key=key), self.assertRaises(ValueError):
                M["read_plan"](self.root, C["sha"](data))

    def test_old_and_balanced_readers_are_distinct(self):
        with self.assertRaises(ValueError):
            R["read_plan"](self.root, self.digest)
        other = self.home / "original"
        digest = R["register"](other, self.exe, 2, 2, self.groups)["plan_sha256"]
        self.assertEqual(R["read_plan"](other, digest)["pair_order"], "ABBA")
        with self.assertRaises(ValueError):
            M["read_plan"](other, digest)

    def test_reject_changed_inputs_before_claim(self):
        with patch.dict(R, capture=Mock(side_effect=AssertionError)):
            with self.assertRaisesRegex(ValueError, "different development"):
                M["acquire"](self.root, self.digest, self.exe, self.groups[:1])
            self.exe.write_bytes(b"different")
            with self.assertRaisesRegex(ValueError, "wrong executable"):
                M["acquire"](self.root, self.digest, self.exe, self.groups)
        self.assertFalse((self.root / R["START"]).exists())

    def test_guard_claim_and_empty_recovery(self):
        args = ["--plan-sha256", self.digest]
        with R["exclusive"](self.root):
            self.command("run", *args, "--exe", self.exe, *self.flags())
            self.command("snapshot", *args)
        snap = self.command("snapshot", *args, status=0)["snapshot_sha256"]
        self.command("snapshot", *args)
        self.command("run", *args, "--exe", self.exe, *self.flags())
        self.command("evaluate", *args, "--snapshot-sha256", snap, *self.flags(self.groups[:1]))
        report = self.command("evaluate", *args, "--snapshot-sha256", snap, *self.flags(self.groups[::-1]), status=2)
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertFalse(report["sealed_by_recorder"] or report["complete"])
        self.assertEqual([len(s["position_pairs"]) for s in report["repeat_series"]], [0, 0])
        for cell in report["position_cells"]:
            self.assertEqual((cell["observed"], len(cell["unobserved_slots"])), (0, 2))
            self.assertIsNone(cell["poll_gap_summary"]["maximum"])
            self.assertFalse(cell["complete"])

    def test_assigned_commands_and_refusals(self):
        seen = []

        def refuse(args, **kwargs):
            seen.append(args)
            return subprocess.CompletedProcess(args, 1, stderr=b"[publication.load] FAIL short-request-refused\r\n")

        with patch.object(subprocess, "run", side_effect=refuse):
            outcome = M["acquire"](self.root, self.digest, self.exe, self.groups)
        self.assertEqual(outcome["recorded"], 0)
        self.assertEqual([v[1:] for v in seen],
                         [["--self-test", "idle-load", "pressure-short-writing-limit-" + ("112" if k == "A" else "32")]
                          for k in "ABBABAABBAABABBA"])
        report = M["evaluate"](self.root, self.digest, outcome["snapshot_sha256"], self.groups)
        self.assertTrue(report["sealed_by_recorder"])
        for cell in report["position_cells"]:
            self.assertEqual(cell["request_coverage"], dict(planned=4, completed=0, refused=2, unobserved=2))
        with self.assertRaisesRegex(ValueError, "not fresh"):
            M["acquire"](self.root, self.digest, self.exe, self.groups)

    def test_index_change_before_seal_is_detected(self):
        def change(*args):
            self.groups[0][0].write_bytes(b"changed")
            return "binary_mismatch", None

        with patch.dict(R, capture=change), self.assertRaisesRegex(ValueError, "digest mismatch"):
            M["acquire"](self.root, self.digest, self.exe, self.groups)
        self.assertFalse((self.root / R["SNAPSHOT"]).exists())

    def test_saved_outcome_must_match_the_recorder(self):
        def change(path, *args):
            if path == C["raw_path"](self.root, 2):
                previous = C["outcome_path"](self.root, 1)
                previous.write_bytes(C["encoded"](dict(C["document"](previous), outcome="timed_out")))
                return "binary_mismatch", None
            return "failed", None

        with patch.dict(R, capture=change), self.assertRaisesRegex(ValueError, "before sealing"):
            M["acquire"](self.root, self.digest, self.exe, self.groups)
        self.assertFalse((self.root / R["SNAPSHOT"]).exists())
        snap = M["recover"](self.root, self.digest)["snapshot_sha256"]
        result = M["evaluate"](self.root, self.digest, snap, self.groups)
        self.assertFalse(result["sealed_by_recorder"] or result["complete"])
        self.assertEqual([r["outcome"] for r in result["repeat_series"][0]["pacing_recordings"]],
                         ["timed_out", "binary_mismatch"] + ["missing"] * 6)

    def test_interruption_does_not_reassign_positions(self):
        outcomes = iter([("timed_out", None), ("failed", None), KeyboardInterrupt()])
        with patch.dict(R, capture=Mock(side_effect=outcomes)), self.assertRaises(KeyboardInterrupt):
            M["acquire"](self.root, self.digest, self.exe, self.groups)
        pin = M["recover"](self.root, self.digest)["snapshot_sha256"]
        result = M["evaluate"](self.root, self.digest, pin, self.groups)
        self.assertFalse(result["complete"] or result["sealed_by_recorder"])
        first = result["position_cells"][:2]
        self.assertEqual([r["unobserved_slots"] for r in first], [[1, 13], [5, 9]])
        C["outcome_path"](self.root, 2).unlink()
        with self.assertRaisesRegex(ValueError, "snapshot"):
            M["evaluate"](self.root, self.digest, pin, self.groups)

    def test_position_pair_signs_and_holes(self):
        rows = []
        for slot, side in enumerate("ABBABAAB", 1):
            metrics = dict.fromkeys((*P["ORDINARY_TIMES"], "first_read_to_last_close_us", "paced_wait_us",
                                     "page_close_p99_us", "capture_backpressure_us"), slot)
            bounds = dict(lower=slot * 10, upper=slot * 10 + 1)
            rows.append(dict(slot=slot, block_position=(slot - 1) % 4 + 1, outcome="recorded",
                             ceiling=112 if side == "A" else 32, pressure_maxima=dict.fromkeys(P["LIMITS"], slot),
                             exceeded=[], page_pacing=metrics, request_close_bounds_us=dict(short=bounds, long=bounds)))
        full = M["position_pairs"](rows)
        self.assertEqual([(r["limit_112_recording"], r["limit_32_recording"]) for r in full],
                         [(1, 5), (6, 2), (7, 3), (4, 8)])
        self.assertEqual([p["pacing_delta"]["poll_gap_us"] for p in full], [4, -4, -4, 4])
        self.assertEqual(full[1]["request_close_delta_us"]["long"], dict(lower=-41, upper=-39))
        broken = deepcopy(rows)
        broken[5]["outcome"] = "missing"
        broken[6]["pressure_maxima"]["writer_wait_us"] = None
        partial = M["position_pairs"](broken)
        self.assertEqual([p["block_position"] for p in partial], [1, 3, 4])
        self.assertIsNone(partial[1]["pacing_delta"]["writer_wait_us"])
        broken[6]["ceiling"] = 32
        with self.assertRaisesRegex(ValueError, "position pair"):
            M["position_pairs"](broken)

    def test_private_replay_and_wrong_arms(self):
        if not NATIVE:
            self.skipTest("supply 16 pinned originals in ABBABAAB BAABABBA order")
        samples = []
        for file, digest in NATIVE:
            data = C["read_bytes"](Path(file), C["MAX_BYTES"])
            self.assertEqual(C["sha"](data), C["pin"](digest))
            samples.append(data)
        self.assertEqual(len(samples), 16)
        work = iter(samples)

        def child(args, **opts):
            opts["stdout"].write(next(work))
            return subprocess.CompletedProcess(args, 0, stderr=b"")

        with patch.object(subprocess, "run", side_effect=child):
            receipt = M["acquire"](self.root, self.digest, self.exe, self.groups)
        self.assertEqual(receipt["planned"], receipt["recorded"])
        args = ["--plan-sha256", self.digest, "--snapshot-sha256", receipt["snapshot_sha256"], *self.flags()]
        # Derive the expected coverage from the supplied controls. Different
        # valid blocks need not exceed the same limits in the same slots.
        reference = [P["analyze"](raw, set())[0] for raw in samples]
        complete = True
        for series in (reference[:8], reference[8:]):
            for mode in M["MODES"]:
                arm = [r for r in series if r["mode"] == mode]
                self.assertEqual(len(arm), 4)
                complete &= all(any(r["pressure_maxima"][k] is not None for r in arm) for k in P["LIMITS"])
        exceeded = [i for i, r in enumerate(reference, 1) if r["exceeded"]]
        verdict = "exceeded" if exceeded else "within_limits" if complete else "inconclusive"
        report = self.command("evaluate", *args, status=0 if verdict == "within_limits" else 2)
        self.assertEqual(report["schema"], "kn.balanced_ceiling_evaluation.v1")
        self.assertEqual(report["planned_pairs"], 8)
        self.assertEqual(report["planned_position_pairs"], 8)
        self.assertEqual(report["verdict"], verdict)
        self.assertEqual(report["complete"], complete)
        self.assertEqual(report["poll_gap_summary"]["samples"],
                         sum(len(json.loads(data)["runs"][1]["idle_windows"]) for data in samples))
        for s in report["repeat_series"]:
            self.assertEqual((len(s["pacing_pairs"]), len(s["position_pairs"])), (4, 4))
            self.assertTrue(all(c["observed"] == 1 for c in s["position_cells"]))
        self.assertTrue(all(c["observed"] == 2 for c in report["position_cells"]))
        self.assertEqual(report["poll_gap_summary"]["exceeded_slots"],
                         [i for i, r in enumerate(reference, 1) if "poll_gap_us" in r["exceeded"]])
        for cell in report["position_cells"]:
            slots = [i for i in exceeded if (i - 1) % 4 + 1 == cell["block_position"] and
                     reference[i - 1]["mode"] == f"pressure-short-writing-limit-{cell['ceiling']}"]
            self.assertEqual(cell["exceeded_slots"], slots)
        row = dict(slot=1, receipt_sha256=C["sha"](samples[0]))
        with self.assertRaisesRegex(ValueError, "wrong balanced arm"):
            M["replay"](self.root, row, 1, set(), None)
        with self.assertRaisesRegex(ValueError, "reused"):
            M["replay"](self.root, row, 0, set(E["identity"](samples[0]).values()), None)
        with self.assertRaisesRegex(ValueError, "nonchronological"):
            M["replay"](self.root, row, 0, set(), (1 << 64) - 1)
        C["raw_path"](self.root, 1).write_bytes(samples[1])
        self.command("evaluate", *args)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    NATIVE = parser.parse_args().input
    unittest.main(argv=[sys.argv[0]], verbosity=2)
