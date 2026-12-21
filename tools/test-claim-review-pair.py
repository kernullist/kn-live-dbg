"""Check assigned claim reviews against owned observations and separately signed responses."""

import argparse
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
WORK = runpy.run_path(str(HERE / "test-claim-review-work.py"))
PY, CLI, pin, sha, encoded, inspect, change, EXEC, REFS = (
    WORK[k] for k in ("PY", "CLI", "pin", "sha", "encoded", "inspect", "change", "EXEC", "REFS"))
ROLES = ("unaided", "assisted")
CLOCK = WORK["CLOCK"].replace("[100, 110, 120, 170, 200, 255, 300, 301, 305]",
                              "[0] + [t for i in range(1, 7) for t in (1000*i, 1000*i + i*UNIT)]")


class Pair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = WORK["Work"]
        cls.addClassCleanup(fixture.doClassCleanups)
        fixture.args = cls.args
        fixture.setUpClass()
        cls.base = fixture.base

    def setUp(self):
        WORK["Work"].setUp(self)
        self.other = self.root / "second.pem"
        self.second = EXEC["generate"](self.other)
        self.assignment = self.root / "배정" / "assignment.knclaims"
        self.flags = ["--view", "arm-2", "--review-mode", "scripted",
                      "--unaided-reviewer-sha256", sha(self.public.public_bytes_raw()),
                      "--assisted-reviewer-sha256", sha(self.second.public_key().public_bytes_raw())]

    call = WORK["Work"].call

    def assign(self, code=0):
        result, err = self.call("assign", *self.base, *self.flags, "--out", self.assignment.parent, code=code)
        self.assertEqual(err, b"")
        if code == 2:
            return
        self.assertEqual(encoded(result["assignment"]), self.assignment.read_bytes())
        self.assertTrue(inspect("renamed.txt", self.assignment.read_bytes()))
        self.assertEqual(result["review_assignment_sha256"], pin(self.assignment))
        self.plan = result["assignment"]
        self.bound = ["--assignment", self.assignment, pin(self.assignment)]
        self.assertNotEqual(self.plan["unaided"]["review_session"], self.plan["assisted"]["review_session"])

    def participant(self, role):
        slot = self.plan[role]
        return [*self.base, *self.bound, "--view", slot["view"], "--review-mode", slot["review_mode"],
                "--reviewer-sha256", slot["reviewer_sha256"], "--review-session", slot["review_session"]]

    def collect(self, role, text, code=0, script=None):
        opts = self.participant(role)
        secret = self.secret if role == "unaided" else self.other
        folder = self.root / role
        unit = "100" if role == "unaided" else "50"
        capture = self.call("capture", *opts, "--signing-key", secret, "--out", folder,
                            text=text, code=code, script=script or CLOCK.replace("UNIT", unit))
        if code == 86:
            self.assertIsNone(capture)
            return
        result, display = capture
        self.assertEqual(display.count(b"Recorded choices"), 0 if role == "unaided" else result["timed"])
        self.assertEqual(result["schema"], "kn.claim_review_report.v2")
        self.assertEqual(result["review_assignment_sha256"], pin(self.assignment))
        receipt = folder / ("review-%02d.knclaims" % result["timed"])
        self.assertEqual(json.loads(receipt.read_bytes())["schema"], "kn.claim_review_receipt.v2")
        replayed, _ = self.call("replay", *opts, "--receipt", receipt, "--receipt-sha256", pin(receipt), code=code)
        self.assertEqual(result, replayed)
        return receipt

    def compare(self, left, right, code=0):
        args = []
        for role, receipt in zip(ROLES, (left, right)):
            args.extend(["--missing-" + role] if receipt is None else ["--" + role + "-receipt", receipt, pin(receipt)])
        result, err = self.call("compare", *self.base, *self.bound, *args, code=code)
        self.assertEqual(err, b"")
        return result

    def test_paired_decisions(self):
        self.assign()
        left = self.collect("unaided", b"A N\nB F\nC M\nA F\nB R\nA N\n")
        right = self.collect("assisted", b"B N\nA R\nA M\nB F\nB F\nA N\n")
        result = self.compare(left, right)
        self.assertTrue(result["complete"])
        self.assertEqual(result["schema"], "kn.claim_review_comparison.v1")
        self.assertEqual(result["review_assignment_sha256"], pin(self.assignment))
        self.assertEqual(result["paired_reviews"], dict(numerator=6, denominator=6, value=1))
        self.assertEqual(result["paired_answers"], dict(numerator=5, denominator=6, value=5/6))
        self.assertEqual(result["paired_followup_changes"], dict(numerator=2, denominator=6, value=2/6))
        self.assertEqual(result["paired_known_answers"], dict(pairs=5, both_correct=1, neither_correct=1,
                                                            unaided_only_correct=1, assisted_only_correct=2))
        times = result["paired_review_times"]
        self.assertEqual(times["reviewed"], dict(pairs=6, unaided_ns="2100", assisted_ns="1050",
                                                 assisted_minus_unaided_ns="-1050"))
        self.assertEqual(times["both_correct"], dict(pairs=1, unaided_ns="500", assisted_ns="250",
                                                     assisted_minus_unaided_ns="-250"))
        self.assertEqual(times["both_correct_with_advice"], times["both_correct"])
        self.assertTrue(result["adjudication_complete"])
        for role in ROLES:
            self.assertNotIn("schema", result["reviews"][role])
        self.assertEqual(result["reviews"]["unaided"]["abstained"], 1)
        self.assertEqual(result["reviews"]["assisted"]["correct_over_known"]["numerator"], 4)
        self.assertEqual(self.compare(left, right), result)

    def test_partial_and_missing(self):
        self.assign()
        left = self.collect("unaided", WORK["ANSWERS"])
        right = self.collect("assisted", b"A N\nS\nC M\nQ\n", code=1)
        result = self.compare(left, right, 1)
        self.assertEqual(result["reviews"]["assisted"]["review_elapsed_ns"], "500")
        self.assertEqual(result["paired_review_times"]["reviewed"], dict(
            pairs=2, unaided_ns="400", assisted_ns="200", assisted_minus_unaided_ns="-200"))
        self.assertEqual(result["paired_answers"]["numerator"], 1)
        self.assertEqual(result["reviews"]["assisted"]["states"], dict(reviewed=2, skipped=1, quit=1, pending=2))
        initial = self.compare(left, right.with_name("review-00.knclaims"), 1)
        self.assertEqual(initial["reviews"]["assisted"]["states"], dict(pending=6))
        for a, b in ((left, None), (None, right), (None, None)):
            missing = self.compare(a, b, 1)
            self.assertEqual(missing["paired_reviews"], dict(numerator=0, denominator=6, value=0))
            self.assertIsNone(missing["paired_followup_changes"]["value"])
            self.assertEqual(missing["known"], 6)
            self.assertTrue(missing["adjudication_complete"])
            self.assertIsNone(missing["paired_review_times"]["reviewed"]["assisted_minus_unaided_ns"])
            absent = "unaided" if a is None else "assisted"
            self.assertIsNone(missing["reviews"][absent])
            self.assertEqual([q[absent]["state"] for q in missing["questions"]], ["missing_receipt"]*6)

    def test_interruption(self):
        self.assign()
        self.collect("unaided", WORK["ANSWERS"], code=86, script=WORK["INTERRUPT"])
        right = self.collect("assisted", WORK["ANSWERS"])
        left = self.root / "unaided" / "review-01.knclaims"
        self.assertEqual(sorted(p.name for p in left.parent.iterdir()), ["review-00.knclaims", left.name])
        result = self.compare(left, right, 1)
        self.assertEqual(result["paired_reviews"]["numerator"], 1)
        self.assertEqual(result["reviews"]["unaided"]["states"], dict(reviewed=1, pending=5))
        self.assertIsNone(result["questions"][1]["unaided"]["review_elapsed_ns"])
        self.compare(right, left, 2)
        self.compare(left, left, 2)
        self.call("compare", *self.base, *self.bound, "--unaided-receipt", left, pin(right),
                  "--assisted-receipt", right, pin(right), code=2)

    def test_bound_scope_and_legacy(self):
        self.assign()
        self.call("capture", *self.common, *self.output, text=WORK["ANSWERS"])
        unpaired = self.out / "review-06.knclaims"
        self.compare(unpaired, None, 2)
        left = self.collect("unaided", WORK["ANSWERS"])
        opts = self.participant("unaided")
        self.call("replay", *self.base, *opts[len(self.base)+len(self.bound):],
                  "--receipt", left, "--receipt-sha256", pin(left), code=2)
        # Even a new valid signature from this reviewer must commit to the original pair.
        envelope = json.loads(left.read_bytes())
        fake = self.root / "other.knclaims"
        for action in (lambda v: v["binding"].update(review_assignment_sha256="e"*64),
                       lambda v: v["events"][1].update(review_started_ns="0")):
            record = copy.deepcopy(envelope)
            action(record["body"])
            EXEC["sign"](self.key, record)
            fake.write_bytes(encoded(record))
            self.compare(fake, None, 2)
        # The same unaided scope cannot be moved to a different valid partner assignment.
        saved = self.bound
        other = copy.deepcopy(self.plan)
        other["assisted"]["review_session"] = "c"*64
        fake.write_bytes(encoded(other))
        self.bound = ["--assignment", fake, pin(fake)]
        self.compare(None, None, 1)
        self.compare(left, None, 2)
        self.bound = saved
        self.compare(left, None, 1)

    def test_assignment_validation(self):
        for invalid in (change(self.flags, "assisted-reviewer-sha256", sha(self.public.public_bytes_raw())),
                        change(self.flags, "unaided-reviewer-sha256", "0"*64),
                        change(self.flags, "unaided-reviewer-sha256", self.base[self.base.index("--controller-sha256")+1]),
                        change(self.flags, "view", "unaided"), [*self.flags, "--view", "arm-1"]):
            self.call("assign", *self.base, *invalid, "--out", self.assignment.parent, code=2)
            self.assertFalse(self.assignment.parent.exists())
        self.assign()
        self.assign(2)
        self.assertEqual(self.assignment.read_bytes(), encoded(self.plan))
        for name, value in (("view", "arm-1"), ("review-mode", "console"), ("review-session", "f"*64),
                            ("reviewer-sha256", self.plan["unaided"]["reviewer_sha256"])):
            self.call("capture", *change(self.participant("assisted"), name, value), *self.output, code=2)
            self.assertFalse(self.out.exists())
        self.call("capture", *self.participant("assisted"), *self.output, code=2)  # Wrong signing key.
        self.assertFalse(self.out.exists())
        altered = self.root / "changed"
        for raw in (self.assignment.read_bytes() + b" ", b"[" * 4097,
                    b'{"schema":"bad",' + self.assignment.read_bytes()[1:]):
            altered.write_bytes(raw)
            self.bound = ["--assignment", altered, pin(altered)]
            self.compare(None, None, 2)
        for key, value in (("review_session", self.plan["unaided"]["review_session"]),
                           ("review_mode", "console"), ("view", "unaided"), ("review_session", "0"*64),
                           ("review_displays_sha256", "e"*64), ("package_sha256", "2"*64), ("unexpected", True)):
            bad = copy.deepcopy(self.plan)
            bad["assisted"][key] = value
            altered.write_bytes(encoded(bad))
            self.bound = ["--assignment", altered, pin(altered)]
            self.compare(None, None, 2)

    def test_zero_and_maximum_elapsed(self):
        self.assign()
        left = self.collect("unaided", WORK["ANSWERS"])
        right = self.collect("assisted", WORK["ANSWERS"])
        maximum = (1 << 64) - 1
        for path, key, value in ((left, self.key, 0), (right, self.second, maximum)):
            obj = json.loads(path.read_bytes())
            for index, e in enumerate(obj["body"]["events"]):
                e.update(review_started_ns=str(value if index else 0), review_finished_ns=str(value))
            EXEC["sign"](key, obj)
            replacement = self.root / (path.parent.name + ".knclaims")
            replacement.write_bytes(encoded(obj))
        fixed = self.root / "unaided.knclaims", self.root / "assisted.knclaims"
        self.assertEqual(self.compare(*fixed)["paired_review_times"]["both_correct"],
                         dict(pairs=6, unaided_ns="0", assisted_ns=str(maximum), assisted_minus_unaided_ns=str(maximum)))
        obj["body"]["events"][-1]["review_finished_ns"] = str(maximum + 1)
        EXEC["sign"](self.second, obj)
        fixed[1].write_bytes(encoded(obj))
        self.compare(*fixed, code=2)

    def test_required_inputs_and_output_channels(self):
        self.assign()
        args = ["compare", *self.base, *self.bound]
        missing = ["--missing-unaided", "--missing-assisted"]
        for flags in ([], missing[1:], missing+missing, [*missing, *self.bound],
                      [*missing, "--unaided-receipt", self.assignment, pin(self.assignment)]):
            self.call(*args, *flags, code=2)
        self.call(*args[:-1], "f"*64, *missing, code=2)
        for stream in ("stdout", "stderr"):
            with tempfile.TemporaryFile() as sink:
                output = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                output[stream] = sink
                p = subprocess.run([*PY, CLI, *args, *missing], **output, input=b"", timeout=30)
                self.assertEqual((p.returncode, sink.tell()), (3, 0))

    def test_unavailable_originals_and_unknown_answers(self):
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
        self.base = r.check[1:]
        self.assign(2)  # No second arm in this registration.
        self.flags = change(self.flags, "view", "arm-1")
        self.assign(1)
        left = self.collect("unaided", b"A F\n", 1)
        right = self.collect("assisted", b"A M\n", 1)
        result = self.compare(left, right, 1)
        self.assertFalse(result["adjudication_complete"])
        self.assertEqual((result["eligible"], result["registered"], result["known"]), (1, 3, 0))
        self.assertEqual(result["paired_answers"], dict(numerator=1, denominator=3, value=1/3))
        self.assertEqual(result["paired_known_answers"]["pairs"], 0)
        self.assertEqual(result["paired_review_times"]["with_advice"]["pairs"], 0)
        self.assertIsNone(result["paired_review_times"]["both_correct"]["unaided_ns"])
        self.assertEqual(result["reviews"]["assisted"]["states"], dict(reviewed=1, unavailable=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("exe", "probe"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    args.exe, args.probe = args.exe.resolve(strict=True), args.probe.resolve(strict=True)
    Pair.args = args
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Pair)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
