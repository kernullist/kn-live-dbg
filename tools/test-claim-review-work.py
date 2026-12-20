"""Exercise the Windows review CLI using owned mixed claim observations and a separate signing key."""
import argparse
import copy
import json
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
REFS = runpy.run_path(str(HERE / "test-claim-references.py"))
EXEC = runpy.run_path(str(HERE / "test-claim-execution.py"))
PY, pin, sha, encoded, inspect = (REFS[k] for k in ("PY", "pin", "sha", "encoded", "inspect"))
CLI = HERE / "review-claim-evidence.py"
ANSWERS = b"A N\nA F\nA M\nB R\nB N\nB N\n"

# Keep the first published answer, then lose the reader during the next display.
INTERRUPT = """
import os, runpy, sys
sys.argv = sys.argv[1:]
app = runpy.run_path(sys.argv[0])
def show(data):
    if b'"case":2,' in data:
        os._exit(86)
app['capture'].__globals__['show'] = show
raise SystemExit(app['model'].main(app['work'].FAMILY, app['execute']))
"""
CLOCK = """
import runpy, sys
from types import SimpleNamespace
sys.argv = sys.argv[1:]
app = runpy.run_path(sys.argv[0])
ticks = iter([100, 110, 120, 170, 200, 255, 300, 301, 305])
app['capture'].__globals__['time'] = SimpleNamespace(perf_counter_ns=lambda: next(ticks))
raise SystemExit(app['model'].main(app['work'].FAMILY, app['execute']))
"""


def change(options, name, value):
    result = list(options)
    result[result.index("--" + name)+1] = value
    return result


class Work(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cases = REFS["References"]
        cases.args = cls.args
        cases.setUpClass()
        r = cases()
        cls.addClassCleanup(r.doCleanups)
        r.setUp()
        r.mixed(("A", "B"))
        r.freeze()
        r.s.screen(grouped=True)
        cls.joined = r.join()
        cls.base = r.check[1:]
        cls.package = json.loads(r.f.package.read_bytes())

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.out = self.root / "검토"
        self.secret = self.root / "review.pem"
        self.key = EXEC["generate"](self.secret)
        self.public = self.key.public_key()
        self.session = secrets.token_hex(32)
        self.scope = ["--review-session", self.session, "--review-mode", "scripted", "--view", "unaided",
                      "--reviewer-sha256", sha(self.public.public_bytes_raw())]
        self.common = [*self.base, *self.scope]
        self.output = ["--out", self.out, "--signing-key", self.secret]

    def call(self, *options, code=0, text=b"", script=None):
        extra = ["-c", script] if script else []
        p = subprocess.run([*PY, *extra, CLI, *options], input=text, capture_output=True, timeout=90)
        self.assertEqual(p.returncode, code, (p.returncode, p.stdout[:78], p.stderr[-100:]))
        if code == 86:
            self.assertEqual((p.stdout, p.stderr), (b"", b""))
            return
        result = json.loads(p.stdout)
        self.assertEqual(encoded(result), p.stdout)
        if code == 2:
            self.assertEqual(result, dict(schema="kn.claim_review_error.v1", outcome="unavailable"))
        else:
            self.assertTrue(inspect("renamed.txt", p.stdout))
        if options[0] == "replay" or code == 2:
            self.assertEqual(p.stderr, b"")
        return result, p.stderr

    def replay(self, path, common=None, code=0):
        return self.call("replay", *(common or self.common), "--receipt", path, "--receipt-sha256", pin(path),
                         code=code)[0]

    def test_complete_and_advice(self):
        for view, advice in (("unaided", None), ("arm-1", "A"), ("arm-2", "B")):
            common = change(self.common, "view", view)
            common = change(common, "review-session", secrets.token_hex(32))
            out = self.root / view
            report, display = self.call("capture", *common, *change(self.output, "out", out), text=ANSWERS)
            self.assertTrue(report["complete"])
            self.assertEqual(report["claim_report_sha256"], sha(encoded(self.joined)))
            self.assertEqual(report["correct_over_known"], dict(numerator=6, denominator=6, value=1))
            self.assertEqual(report["correct_and_native_agreement"], report["correct_over_registered"])
            self.assertEqual(report["states"], dict(reviewed=6))
            self.assertEqual(report["next_steps"], dict(none=3, recheck_facts=1, more_observations=1,
                                                       seek_counterevidence=1))
            self.assertTrue(inspect("renamed.txt", display))
            self.assertEqual(display.count(b"Recorded choices"), 6 if advice else 0)
            for secret in (b"reference", b"basis", b"verdict\":", b"controller", b"process_times",
                           b"registration_sha256", b"independent_evidence_id", b"worker_sha256"):
                self.assertNotIn(secret, display)
            total = 0
            for i, row in enumerate(report["questions"]):
                request = self.package["body"]["trials"][2*i]["admission"]["body"]["offer"]["review"]["request"]
                prompt = request["prompt"].replace("Answer with one letter.\n", "")
                self.assertIn(prompt.encode("ascii"), display)
                self.assertEqual(row["evidence_ids"], request["choices"]["A"]["claims"][0]["evidence_ids"])
                self.assertEqual(row["advice"], [advice] if advice else None)
                total += int(row["review_finished_ns"]) - int(row["review_started_ns"])
            self.assertEqual(report["review_elapsed_ns"], str(total))
            markers = [json.loads(line) for line in display.splitlines() if line.startswith(b'{"schema":"kn.claim_review_checkpoint')]
            self.assertEqual(len(markers), 7)
            for i, marker in enumerate(markers):
                path = out / f"review-{i:02d}.knclaims"
                self.assertEqual((marker["file"], marker["review_receipt_sha256"]), (path.name, pin(path)))
                envelope = json.loads(path.read_bytes())
                self.public.verify(bytes.fromhex(envelope["signature"]), EXEC["signature_input"](envelope))
                self.assertEqual(len(envelope["body"]["events"]), i)
                self.assertTrue(inspect("renamed.txt", path.read_bytes()))
                lab = REFS["WAIT"]["LAB"]
                lab["PRIVACY"]["acl"](path, lab["owner_sid"]())
            self.assertEqual(self.replay(path, common), report)
            self.assertEqual(self.replay(out / "review-00.knclaims", common, 1)["states"], dict(pending=6))

    def test_work_and_prefix(self):
        report, _ = self.call("capture", *self.common, *self.output, text=b"b r\r\nC M\nS\nQ\nA N\n",
                              code=1, script=CLOCK)
        self.assertEqual(report["review_elapsed_ns"], "89")
        self.assertEqual([q["review_elapsed_ns"] for q in report["questions"]], ["10", "30", "45", "4", None, None])
        self.assertEqual(report["states"], dict(reviewed=2, skipped=1, quit=1, pending=2))
        self.assertEqual((report["timed"], report["abstained"], report["answered"]), (4, 1, 1))
        self.assertEqual(report["correct_over_known"], dict(numerator=0, denominator=6, value=0))
        self.assertEqual(self.replay(self.out / "review-04.knclaims", code=1), report)
        earlier = self.replay(self.out / "review-02.knclaims", code=1)
        self.assertEqual(earlier["review_elapsed_ns"], "40")
        self.assertEqual(earlier["states"], dict(reviewed=2, pending=4))

    def test_end_of_input(self):
        for i, (line, reason) in enumerate(((b"", "eof"), (b"A N", "invalid_input"),
                                            (b"A X\n", "invalid_input"), (b"sensitive"*100, "invalid_input"))):
            out = self.root / str(i)
            result, _ = self.call("capture", *self.common, *change(self.output, "out", out), text=line, code=1)
            self.assertEqual(result["states"], {reason: 1, "pending": 5})
            path = out / "review-01.knclaims"
            self.assertNotIn(b"sensitive", path.read_bytes())
            self.assertEqual(self.replay(path, code=1), result)

    def test_interrupted_publication(self):
        self.call("capture", *self.common, *self.output, text=ANSWERS, code=86, script=INTERRUPT)
        files = sorted(self.out.iterdir())
        self.assertEqual([p.name for p in files], ["review-00.knclaims", "review-01.knclaims"])
        before = [pin(p) for p in files]
        self.call("capture", *self.common, *self.output, text=ANSWERS, code=2)
        self.assertEqual([pin(p) for p in files], before)
        self.assertEqual(self.replay(files[1], code=1)["states"], dict(reviewed=1, pending=5))

    def test_changed_receipt(self):
        self.call("capture", *self.common, *self.output, text=b"A N\nQ\n", code=1)
        original = self.out / "review-02.knclaims"
        envelope = json.loads(original.read_bytes())
        path = self.root / "different.knclaims"
        path.write_bytes(original.read_bytes().replace(b'"review_choice":"A"', b'"review_choice":"B"'))
        self.replay(path, code=2)
        self.call("replay", *self.common, "--receipt", path, "--receipt-sha256", pin(original), code=2)
        for mutation in (
            lambda rows: rows[0].update(case=True),
            lambda rows: rows[0].update(case=2),
            lambda rows: rows[0].update(review_started_ns="-1"),
            lambda rows: rows[0].update(review_finished_ns="01"),
            lambda rows: rows[0].update(review_finished_ns="18446744073709551616"),
            lambda rows: rows[0].update(review_finished_ns=4),
            lambda rows: rows[0].update(review_started_ns="5", review_finished_ns="4"),
            lambda rows: rows[1].update(review_started_ns="0"),
            lambda rows: rows[1].update(review_choice="B"),
            lambda rows: rows[0].update(review_followup="unsupported"),
            lambda rows: rows[0].update(review_choice=None),
            lambda rows: rows[0].update(state="skipped"),
            lambda rows: rows.append(dict(rows[0], case=3, review_started_ns=rows[1]["review_finished_ns"],
                                          review_finished_ns=rows[1]["review_finished_ns"])),
            lambda rows: rows[0].update(other=1),
        ):
            value = copy.deepcopy(envelope)
            mutation(value["body"]["events"])
            EXEC["sign"](self.key, value)
            path.write_bytes(encoded(value))
            self.replay(path, code=2)
        for name in ("review_displays_sha256", "claim_report_sha256", "package_sha256", "archive_sha256"):
            value = copy.deepcopy(envelope)
            value["body"]["binding"][name] = "a"*64
            EXEC["sign"](self.key, value)
            path.write_bytes(encoded(value))
            self.replay(path, code=2)
        self.replay(original, code=1)

    def test_scope_and_channels(self):
        controller = self.common[self.common.index("--controller-sha256")+1]
        for options in (
            change(self.common, "reviewer-sha256", controller), change(self.common, "reviewer-sha256", "1"*64),
            change(self.common, "challenge", "1"*64), change(self.common, "split-sha256", "2"*64),
            change(self.common, "review-session", "0"*64), change(self.common, "review-mode", "console"),
            [*self.common, "--view", "arm-1"],
        ):
            self.call("capture", *options, *self.output, text=ANSWERS, code=2)
            self.assertFalse(self.out.exists())
        for stream in ("stdout", "stderr"):
            with tempfile.TemporaryFile() as sink:
                output = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                output[stream] = sink
                p = subprocess.run([*PY, CLI, "capture", *self.common, *self.output], **output, input=ANSWERS, timeout=30)
                self.assertEqual((p.returncode, sink.tell()), (3, 0))
                self.assertFalse(self.out.exists())
        self.call("capture", *self.common, *self.output, text=ANSWERS)
        for key, value in (("review-session", "3"*64), ("reviewer-sha256", "4"*64), ("view", "arm-1"),
                           ("review-mode", "console"), ("archive-sha256", "5"*64), ("package-sha256", "6"*64)):
            self.replay(self.out / "review-06.knclaims", change(self.common, key, value), 2)

    def test_missing_original_and_unknown(self):
        r = REFS["References"]()
        self.addCleanup(r.doCleanups)
        r.setUp()
        r.io(r.journal)
        r.io(r.event, claim=REFS["IO"]["ABORT"])
        r.wct()
        r.add("--source", r.event)
        r.options()
        r.freeze(1)
        (r.out / (sha(r.journal) + ".source")).write_bytes(r.journal)
        r.join(code=1, registration=1, trials=[])
        common = [*r.check[1:], *self.scope]
        self.call("capture", *change(common, "view", "arm-2"), *self.output, code=2)
        self.assertFalse(self.out.exists())
        report, _ = self.call("capture", *common, *self.output, text=b"A F\n", code=1)
        self.assertEqual([q["state"] for q in report["questions"]], ["unavailable", "reviewed", "unavailable"])
        self.assertEqual((report["eligible"], report["registered"], report["known"]), (1, 3, 0))
        self.assertEqual(report["correct_over_known"], dict(numerator=0, denominator=0, value=None))
        self.assertEqual(report["correct_over_registered"], dict(numerator=0, denominator=3, value=0))
        self.assertEqual(self.replay(self.out / "review-01.knclaims", common, 1), report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "probe"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.exe, args.probe = args.exe.resolve(strict=True), args.probe.resolve(strict=True)
    Work.args = args
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Work)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
