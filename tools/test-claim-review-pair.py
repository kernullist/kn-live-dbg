"""Check assigned claim reviews against owned observations and separately signed responses."""

import argparse
import base64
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


# Only the child of hidden_console uses the native input API. Give each test
# its own hidden console and check its membership before posting any test line.
CONSOLE_FIXTURE = r"""
import ctypes as ct
from ctypes import wintypes as wt
import msvcrt
import os
import runpy
import sys

scenario = sys.argv[1]
sys.argv = sys.argv[2:]
kernel = ct.WinDLL("kernel32", use_last_error=True)
kernel.GetConsoleWindow.restype = wt.HWND
windows = ct.WinDLL("user32")
members = (wt.DWORD * 8)()


def private_console():
    # A venv can have a separate launcher process in the same console.
    count = kernel.GetConsoleProcessList(members, len(members))
    if not (0 < count <= 2 and os.getpid() in members[:count] and
            set(members[:count]) <= {os.getpid(), os.getppid()} and
            not windows.IsWindowVisible(kernel.GetConsoleWindow())):
        raise RuntimeError("expected a dedicated hidden test console")


private_console()
sys.stdin = open("CONIN$", "r")
sys.stderr = open("CONOUT$", "w")
handle = wt.HANDLE(msvcrt.get_osfhandle(sys.stdin.fileno()))


class Key(ct.Structure):
    _fields_ = [("kind", wt.WORD), ("down", wt.BOOL), ("count", wt.WORD), ("code", wt.WORD),
                ("scan", wt.WORD), ("ch", wt.WCHAR), ("mods", wt.DWORD)]


def submit(line):
    private_console()
    # Letter virtual keys are uppercase. Lowercase codes can invoke console editing keys.
    records = (Key * len(line))(*(Key(1, 1, 1, ord(c.upper()), 0, c, 0) for c in line))
    size = wt.DWORD()
    if not kernel.WriteConsoleInputW(handle, records, len(line), ct.byref(size)) or size.value != len(line):
        raise RuntimeError("test input failed")


app = runpy.run_path(sys.argv[0])
if scenario == "early":
    submit("A N\rQ\r")
else:
    import claim_review_console as console

    class OwnedConsole(console.Console):
        count = 0

        def present(self, text, show):
            self.count += 1
            if scenario == "changed" and self.count == 2:
                return super().present(text, lambda data: show(data.replace(b"Choose a next", b"CHOOSE A NEXT", 1)))
            if scenario == "queued" and self.count == 2:
                def early(data):
                    show(data)
                    submit("B M\r")
                return super().present(text, early)
            return super().present(text, show)

        def answer(self, limit=9):
            # Only submit after the actual readback and queue check.
            value = "A N" if scenario in ("changed", "queued") else scenario.split(",")[self.count-1]
            submit(value + "\r")
            return super().answer(limit)

    console.Console = OwnedConsole
raise SystemExit(app["model"].main(app["work"].FAMILY, app["execute"]))
"""


def hidden_console(scenario, args):
    start = subprocess.STARTUPINFO()
    start.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    start.wShowWindow = subprocess.SW_HIDE
    return subprocess.run([*PY, "-c", CONSOLE_FIXTURE, scenario, CLI, *args],
                          creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=start,
                          capture_output=True, timeout=60)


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
        version = "v2" if "followup_rubric_sha256" in self.plan else "v1"
        self.assertEqual(result["schema"], "kn.claim_review_assigned." + version)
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
        for marker in (b"acceptable_followups", b"followup_nonce", b"followup_rubric_sha256", b"d"*64):
            self.assertNotIn(marker, display + encoded(result))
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

    def rubric(self, allowed=None):
        # These synthetic labels are independent of the answers recorded below.
        if allowed is None:
            allowed = [["none", "recheck_facts"], ["seek_counterevidence"], ["more_observations"],
                       ["none"], None, ["recheck_facts"]]
        return dict(schema="kn.claim_review_followups.v1", archive_sha256=self.base[self.base.index("--archive-sha256")+1],
                    followup_nonce="d"*64, questions=[dict(case=i, acceptable_followups=a)
                                                      for i, a in enumerate(allowed, 1)])

    def write_rubric(self, value):
        path = self.root / "기준.knclaims"
        path.write_bytes(encoded(value))
        return ["--followup-rubric", path, pin(path)]

    def issue(self, code=0):
        self.flags.append("--isolated")
        result, err = self.call("assign", *self.base, *self.flags, "--out", self.assignment.parent, code=code)
        self.assertEqual(err, b"")
        self.assertEqual(result["schema"], "kn.claim_review_assigned.v3")
        self.plan = result["assignment"]
        self.assertEqual(self.plan["schema"], "kn.claim_review_assignment.v3")
        self.assertEqual(self.assignment.read_bytes(), encoded(self.plan))
        self.assertEqual(result["review_assignment_sha256"], pin(self.assignment))
        self.bound = ["--assignment", self.assignment, pin(self.assignment)]
        self.packets = {}
        for role in ROLES:
            path = self.assignment.parent / (role + ".knclaims")
            self.assertEqual(result["review_packets"][role], pin(path))
            self.assertTrue(inspect("renamed.txt", path.read_bytes()))
            self.packets[role] = path

    def isolated_options(self, role):
        slot = self.plan[role]
        return ["--packet", self.packets[role], pin(self.packets[role]),
                "--reviewer-sha256", slot["reviewer_sha256"], "--review-session", slot["review_session"],
                "--view", slot["view"], "--review-mode", slot["review_mode"],
                "--signing-key", self.secret if role == "unaided" else self.other, "--out", self.root / role]

    def prepare_decision(self, allowed=None):
        self.evaluator_secret = self.root / "evaluator.pem"
        self.evaluator = EXEC["generate"](self.evaluator_secret)
        self.evaluator_pin = sha(self.evaluator.public_key().public_bytes_raw())
        frozen = []
        for flag in ("--controller-sha256", "--plan-sha256", "--archive", "--archive-sha256", "--challenge"):
            frozen.extend([flag, self.base[self.base.index(flag)+1]])
        self.seal_args = [*frozen, "--evaluator-sha256", self.evaluator_pin, "--signing-key", self.evaluator_secret]
        self.draft_path = self.root / "판단.knclaims"
        self.decision = self.rubric(allowed)
        del self.decision["followup_nonce"]
        self.decision.update(schema="kn.claim_review_followup_draft.v1", challenge=frozen[-1],
                             followup_decided_utc="2026-01-02T03:04:05Z")
        for q in self.decision["questions"]:
            q["followup_rationale"] = "private-evaluator-note 근거 %s" % q["case"]
        self.draft_path.write_bytes(encoded(self.decision))
        self.assertTrue(inspect("renamed.txt", self.draft_path.read_bytes()))

    def seal_decision(self, name="sealed", code=0):
        output = self.root / name
        args = [*self.seal_args, "--followup-draft", self.draft_path, pin(self.draft_path), "--out", output]
        result, err = self.call("seal-followups", *args, code=code)
        self.assertEqual(err, b"")
        path = output / "followups.knclaims"
        raw = path.read_bytes()
        self.assertTrue(inspect("renamed.txt", raw))
        self.assertEqual(result["schema"], "kn.claim_review_followup_recorded.v1")
        self.assertEqual(result["followup_rubric_sha256"], pin(path))
        self.assertEqual(result["registered"], len(self.decision["questions"]))
        self.assertEqual(result["reference_complete"], code == 0)
        seal = json.loads(raw)
        self.assertEqual(seal["schema"], "kn.claim_review_followup_seal.v1")
        body = seal["body"]
        self.assertEqual(base64.b64decode(body["followup_draft_base64"]), self.draft_path.read_bytes())
        self.assertEqual(result["followup_attestation"], dict(evaluator_sha256=self.evaluator_pin,
                         followup_draft_sha256=pin(self.draft_path), followup_sealed_utc=body["followup_sealed_utc"],
                         followup_decided_utc=self.decision["followup_decided_utc"]))
        self.assertNotIn(b"private-evaluator-note", encoded(result))
        return ["--followup-rubric", path, pin(path), "--evaluator-sha256", self.evaluator_pin], result

    def test_signed_followup_isolation(self):
        self.prepare_decision()
        grade, recorded = self.seal_decision()
        other, _ = self.seal_decision("second")
        self.assertNotEqual(grade[2], other[2])
        self.flags.extend(grade)
        self.issue()
        self.assertEqual(self.plan["followup_rubric_sha256"], grade[2])
        # Neither the evaluator key nor any answer file needs to be on a review host.
        private = grade[1].read_bytes()
        for path in (self.evaluator_secret, self.draft_path, grade[1], other[1]):
            path.unlink()
        receipts = []
        for role in ROLES:
            opts = self.isolated_options(role)
            self.call("respond", *opts, *grade[3:], code=2)
            summary, display = self.call("respond", *opts, text=WORK["ANSWERS"])
            receipt = self.root / role / "review-06.knclaims"
            receipts.append(receipt)
            visible = self.packets[role].read_bytes() + encoded(summary) + display + receipt.read_bytes()
            for value in (*recorded["followup_attestation"].values(), grade[2], "followup_rationale",
                          "private-evaluator-note", "acceptable_followups", "followup_draft_base64",
                          json.loads(private)["body"]["followup_draft_base64"]):
                self.assertNotIn(value.encode(), visible)
        grade[1].write_bytes(private)
        self.bound.extend(grade)
        result = self.compare(*receipts)
        self.assertEqual(self.compare(*receipts), result)
        self.assertEqual(result["schema"], "kn.claim_review_comparison.v5")
        self.assertEqual(result["followup_attestation"], recorded["followup_attestation"])
        self.assertEqual(result["followup_rubric_sha256"], grade[2])
        scores = result["followup_agreement"]
        self.assertEqual((scores["known"], scores["unknown"]), (5, 1))
        self.assertEqual(scores["paired"], dict(pairs=5, both=2, unaided_only=0, assisted_only=0, neither=3))
        self.assertNotIn(b"private-evaluator-note", encoded(result))
        self.assertNotIn(b"followup_draft_base64", encoded(result))

    def test_signed_followup_replay_requirements(self):
        self.prepare_decision()
        grade, recorded = self.seal_decision()
        other, _ = self.seal_decision("second")
        self.flags.extend(grade)
        self.assign()
        bound = self.bound
        for opts in ([], grade[:3], grade[3:], [*grade[:-1], "f"*64], other, self.write_rubric(self.rubric())):
            with self.subTest(options=len(opts)):
                self.bound = [*bound, *opts]
                self.compare(None, None, 2)
        self.bound = [*bound, *grade]
        # Replay must check the recorded time even when the file digest still matches.
        earlier = """
import runpy, sys
sys.argv = sys.argv[1:]
app = runpy.run_path(sys.argv[0])
app["rubrics"].utc_now = lambda: "2026-01-02T03:04:04Z"
raise SystemExit(app["model"].main(app["work"].FAMILY, app["execute"]))
"""
        self.call("compare", *self.base, *self.bound, "--missing-unaided", "--missing-assisted",
                  script=earlier, code=2)
        result = self.compare(None, None, 1)
        self.assertEqual(result["followup_attestation"], recorded["followup_attestation"])
        self.assertEqual(result["followup_agreement"]["paired"]["pairs"], 0)

    def test_signed_followup_invalid_drafts(self):
        self.prepare_decision()
        out = self.root / "invalid"

        def reject(raw, args=None, digest=None):
            self.draft_path.write_bytes(raw)
            self.call("seal-followups", *(args or self.seal_args), "--followup-draft", self.draft_path,
                      digest or pin(self.draft_path), "--out", out, code=2)
            self.assertFalse(out.exists())

        raw = self.draft_path.read_bytes()
        for field, value in (("challenge", "f"*64), ("archive_sha256", "e"*64),
                             ("questions", self.decision["questions"][:-1]), ("extra", 1)):
            reject(encoded({**self.decision, field: value}))
        for value in ("2026-02-29T00:00:00Z", "2026-01-02 03:04:05Z", "9999-01-01T00:00:00Z", None):
            reject(encoded(dict(self.decision, followup_decided_utc=value)))
        for reason in ("", "  ", "\n", "a\u200bb", "a"*513, None):
            data = copy.deepcopy(self.decision)
            data["questions"][4]["followup_rationale"] = reason  # Even an unknown needs its basis.
            reject(encoded(data))
        reject(b'{"challenge":"x",' + raw[1:])
        reject(raw, digest="e"*64)
        reject(raw.ljust((128 << 10)+1))
        reject(raw, change(self.seal_args, "evaluator-sha256", "d"*64))
        reject(raw, change(self.seal_args, "challenge", "c"*64))
        reject(raw, [*self.seal_args, "--evaluator-sha256", self.evaluator_pin])
        reject(raw, [*self.seal_args, "--package", "extra"])
        self.draft_path.write_bytes(raw.ljust(128 << 10))
        grade, _ = self.seal_decision()
        self.call("seal-followups", *self.seal_args, "--followup-draft", self.draft_path, pin(self.draft_path),
                  "--out", grade[1].parent, code=2)
        self.assertEqual(pin(grade[1]), grade[2])

    def test_signed_followup_invalid_seals(self):
        self.prepare_decision()
        grade, _ = self.seal_decision()
        original = json.loads(grade[1].read_bytes())
        flags = self.flags

        def reject(opts, base=flags):
            self.flags = [*base, *opts]
            self.assign(2)
            self.assertFalse(self.assignment.parent.exists())

        for role in ROLES:
            reject(grade, change(flags, role + "-reviewer-sha256", self.evaluator_pin))
        reject(grade[:3])
        reject(grade[3:])
        reject([*grade[:-1], self.seal_args[1]])
        reject([*self.write_rubric(self.rubric()), *grade[3:]])
        damaged = dict(original, signature="0"*128)
        reject([*self.write_rubric(damaged), *grade[3:]])
        # Even if signed by the accepted evaluator, a different scope, time or draft is invalid.
        modified = copy.deepcopy(self.decision)
        modified["questions"][0].pop("followup_rationale")
        for field, value in (("challenge", "1"*64), ("controller_sha256", "2"*64), ("plan_sha256", "3"*64),
                             ("archive_sha256", "4"*64), ("followup_nonce", "0"*64),
                             ("followup_sealed_utc", "2026-01-02T03:04:04Z"),
                             ("followup_sealed_utc", "9999-01-01T00:00:00Z"),
                             ("followup_draft_base64", base64.b64encode(encoded(modified)).decode("ascii"))):
            with self.subTest(field=field):
                changed = copy.deepcopy(original)
                changed["body"][field] = value
                EXEC["sign"](self.evaluator, changed)
                reject([*self.write_rubric(changed), *grade[3:]])
        self.flags = [*flags, *grade]
        self.assign()

    def investigation_args(self, role, receipt, folder):
        opts = change(self.isolated_options(role), "out", self.root / folder)
        return ["investigate", *opts, "--receipt", receipt, "--receipt-sha256", pin(receipt)]

    def investigation_pair(self, left, right):
        args = []
        for role, path in zip(ROLES, (left, right)):
            if path is None:
                args.append("--missing-" + role + "-investigation")
            else:
                args.extend(["--" + role + "-investigation", path, pin(path)])
        return args

    def test_investigation_outcomes(self):
        self.prepare_decision()
        grade, recorded = self.seal_decision()
        self.flags.extend(grade)
        self.issue()
        self.bound.extend(grade)
        answers = (b"A N\nB F\nA M\nB R\nS\nC N\n", b"A N\nC F\nB M\nA R\nB N\nB N\n")
        notes = ("A 근거 재확인\nB private-note-2\nU unavailable source\n", "A one\nA two\nB three\n")
        reviews, investigations = [], []
        for i, role in enumerate(ROLES):
            code = int(i == 0)
            self.call("respond", *self.isolated_options(role), text=answers[i], code=code)
            receipt = self.root / role / "review-06.knclaims"
            reviews.append(receipt)
            output = role + "-follow"
            args = self.investigation_args(role, receipt, output)
            report, screens = self.call(*args, text=notes[i].encode(), code=code,
                                        script=CLOCK.replace("UNIT", "50" if i else "100"))
            self.assertEqual(report["schema"], "kn.claim_review_investigation_report.v1")
            self.assertEqual(report["requested"], 3)
            self.assertEqual(report["review_receipt_sha256"], pin(receipt))
            self.assertEqual(report["investigation_elapsed_ns"], "300" if i else "600")
            self.assertEqual(screens.count(b"Follow up now"), 3)
            self.assertEqual(screens.count(b"Recorded choices"), 3 if i else 0)
            path = self.root / output / "investigation-03.knclaims"
            self.assertEqual(report["investigation_sha256"], pin(path))
            self.assertTrue(inspect("renamed.txt", path.read_bytes()))
            events = json.loads(path.read_bytes())["body"]["events"]
            self.assertEqual([e["case"] for e in events], [2, 3, 4])
            self.assertEqual([e["investigation_note"] for e in events], [s[2:] for s in notes[i].splitlines()])
            for marker in (b"private-note-2", b"unavailable source", b"followup_match",
                           b"private-evaluator-note", self.evaluator_pin.encode(), grade[2].encode()):
                self.assertNotIn(marker, screens + encoded(report))
            investigations.append(path)

        legacy = self.compare(*reviews, 1)
        self.assertEqual(legacy["schema"], "kn.claim_review_comparison.v5")
        self.assertNotIn("investigation_outcomes", legacy)
        self.bound.extend(self.investigation_pair(*investigations))
        result = self.compare(*reviews, 1)
        self.assertEqual(result, self.compare(*reviews, 1))
        self.assertEqual(result["schema"], "kn.claim_review_comparison.v6")
        self.assertEqual(result["followup_attestation"], recorded["followup_attestation"])
        self.assertEqual(result["followup_agreement"], legacy["followup_agreement"])
        self.assertNotIn(b"private-note-2", encoded(result))
        self.assertNotIn(b"unavailable source", encoded(result))
        self.assertFalse(result["review_pair_complete"])
        scores = result["investigation_outcomes"]
        self.assertFalse(scores["complete"])
        self.assertEqual(scores["unaided"]["known_transitions"], dict(pairs=2, gained=1, lost=1,
                                                                       correct_both=0, correct_neither=0))
        self.assertEqual(scores["assisted"]["known_transitions"]["gained"], 3)
        self.assertEqual(scores["unaided"]["correct_over_known_requested"],
                         dict(numerator=1, denominator=3, value=1/3))
        self.assertEqual(scores["unaided"]["correct_over_registered"]["denominator"], 6)
        self.assertEqual(scores["unaided"]["attempted_ns"], "600")
        self.assertEqual(scores["unaided"]["states"], dict(no_action=2, no_review=1, reassessed=2, failed=1))
        self.assertEqual(result["questions"][1]["unaided"]["investigation_note_sha256"], sha("근거 재확인".encode()))
        self.assertEqual(scores["paired_times"]["attempted"]["pairs"], 3)
        self.assertEqual(scores["paired_times"]["reassessed"]["assisted_minus_unaided_ns"], "-150")
        self.assertEqual(scores["paired_times"]["both_correct"]["pairs"], 1)
        self.assertEqual(scores["paired_combined_times"]["final"]["pairs"], 4)
        self.assertEqual(scores["paired_combined_times"]["both_correct"]["pairs"], 2)
        self.assertEqual(scores["unaided"]["final_correct_over_registered"]["numerator"], 2)
        self.assertIsNone(result["questions"][3]["unaided"]["investigation_final_choice"])

    def test_investigation_one_sided_work(self):
        self.issue()
        reviews, records = [], []
        for role in ROLES:
            one = role == "unaided"
            script = CLOCK.replace("UNIT", "100" if one else "50")
            answers = (b"B R\n" if one else b"A N\n") + b"A N\n"*2 + b"B N\n"*3
            self.call("respond", *self.isolated_options(role), text=answers, script=script)
            receipt = self.root / role / "review-06.knclaims"
            reviews.append(receipt)
            folder = role + "-follow"
            self.call(*self.investigation_args(role, receipt, folder), text=b"A revised\n" if one else b"",
                      script=script)
            records.append(self.root / folder / ("investigation-%02d.knclaims" % int(one)))
        self.bound.extend(self.investigation_pair(*records))
        result = self.compare(*reviews)
        scores = result["investigation_outcomes"]
        self.assertEqual(scores["paired_times"]["attempted"]["pairs"], 0)
        combined = dict(pairs=6, unaided_ns="2200", assisted_ns="1050", assisted_minus_unaided_ns="-1150")
        self.assertEqual(scores["paired_combined_times"], dict(final=combined, both_correct=combined))
        self.assertEqual(result["paired_known_answers"]["both_correct"], 5)
        self.assertEqual(scores["assisted"]["states"], dict(no_action=6))
        self.assertIsNone(result["questions"][0]["assisted"]["investigation_elapsed_ns"])
        self.assertEqual(result["questions"][0]["assisted"]["investigation_combined_ns"], "50")

    def test_investigation_checkpoints(self):
        self.issue()
        role = "unaided"
        self.call("respond", *self.isolated_options(role), text=WORK["ANSWERS"])
        receipt = self.root / role / "review-06.knclaims"
        args = self.investigation_args(role, receipt, "follow")
        report, _ = self.call(*args, text=b"C no finding\nS\nQ\n", code=1)
        self.assertEqual(report["states"], dict(reassessed=1, skipped=1, quit=1, pending=0))
        self.call(*args, code=2)
        bound = self.bound
        for count in range(4):
            path = self.root / "follow" / ("investigation-%02d.knclaims" % count)
            self.bound = [*bound, *self.investigation_pair(path, None)]
            result = self.compare(receipt, None, 1)
            scores = result["investigation_outcomes"]
            self.assertIsNone(scores["paired_times"]["attempted"]["unaided_ns"])
            self.assertEqual(scores[role]["checkpoint"]["states"]["pending"], 3-count)
            self.assertIsNone(scores["assisted"]["checkpoint"])
            self.assertIsNone(scores["assisted"]["attempted_over_requested"]["value"])
            if count:
                self.assertEqual(result["questions"][1][role]["investigation_choice"], "C")
                self.assertEqual(scores[role]["known_transitions"]["lost"], 1)
        self.bound = [*bound, *self.investigation_pair(None, None)]
        result = self.compare(receipt, None, 1)
        self.assertEqual(result["investigation_outcomes"][role]["states"]["missing_receipt"], 3)
        self.assertIsNone(result["questions"][1][role]["investigation_elapsed_ns"])
        for i, line in enumerate((b"", b"A \n", b"Q unexpected\n", b"A \xff\n", b"U a\tb\n",
                                  b"A "+b"x"*513+b"\n", b"A "+b"z"*4096)):
            bad = self.root / ("bad%d" % i)
            report, _ = self.call(*change(args, "out", bad), text=line, code=1)
            self.assertEqual(report["states"]["invalid_input" if line else "eof"], 1)
            first = json.loads((bad / "investigation-01.knclaims").read_bytes())["body"]["events"][0]
            self.assertIsNone(first["investigation_note"])
        # A signed decision to do nothing creates no artificial timed event.
        self.call("respond", *self.isolated_options("assisted"), text=b"A N\n"*6)
        second = self.root / "assisted" / "review-06.knclaims"
        empty, display = self.call(*self.investigation_args("assisted", second, "empty"))
        self.assertEqual((empty["requested"], empty["timed"]), (0, 0))
        self.assertNotIn(b"Follow up now", display)
        self.bound = [*bound, *self.investigation_pair(None, self.root / "empty" / "investigation-00.knclaims")]
        result = self.compare(receipt, second, 1)
        self.assertTrue(result["review_pair_complete"])
        self.assertFalse(result["complete"])

    def test_investigation_binding(self):
        self.issue()
        self.call("respond", *self.isolated_options("unaided"), text=WORK["ANSWERS"])
        receipt = self.root / "unaided" / "review-06.knclaims"
        prefix = receipt.parent / "review-05.knclaims"
        args = self.investigation_args("unaided", receipt, "follow")
        self.call(*change(args, "receipt-sha256", "f"*64), code=2)
        self.call(*change(args, "signing-key", self.other), code=2)
        self.call(*self.investigation_args("assisted", receipt, "unexpected"), code=2)
        self.assertFalse((self.root / "follow").exists())
        self.assertFalse((self.root / "unexpected").exists())
        self.call(*args, text=b"A observed\nB observed\nC uncertain\n", script=CLOCK.replace("UNIT", "1"))
        path = self.root / "follow" / "investigation-03.knclaims"
        bound = self.bound
        options = self.investigation_pair(path, None)
        for flags in (options[:-1], options*2, self.investigation_pair(None, path),
                      [options[0], path, "0"*64, options[3]], self.investigation_pair(receipt, None)):
            self.bound = [*bound, *flags]
            self.compare(receipt, None, 2)
        self.bound = [*bound, *options]
        self.compare(None, None, 2)
        self.compare(prefix, None, 2)
        original = json.loads(path.read_bytes())
        self.compare(receipt, None, 1)
        for mutate in (lambda e: e[0].update(case=1), lambda e: e.reverse(),
                       lambda e: e[0].update(investigation_note="   "),
                       lambda e: e[0].update(investigation_note="a"*513),
                       lambda e: e[0].update(investigation_choice="D"),
                       lambda e: e[0].update(state="failed"),
                       lambda e: e[0].update(review_ready_ns="1001"),
                       lambda e: e[0].update(review_finished_ns="999"),
                       lambda e: e[1].update(review_started_ns="1000"),
                       lambda e: e[0].update(state="quit", investigation_note=None, investigation_choice=None)):
            data = copy.deepcopy(original)
            mutate(data["body"]["events"])
            EXEC["sign"](self.key, data)
            path.write_bytes(encoded(data))
            self.bound = [*bound, *self.investigation_pair(path, None)]
            self.compare(receipt, None, 2)
        original["body"]["events"][0]["investigation_note"] = "changed"
        path.write_bytes(encoded(original))
        self.bound = [*bound, *self.investigation_pair(path, None)]
        self.compare(receipt, None, 2)

    def test_investigation_readback(self):
        self.flags = change(self.flags, "review-mode", "console-readback")
        self.issue()
        reviews, records = [], []
        for role in ROLES:
            first = hidden_console("A N,A F,A M,B R,B N,B N", ["respond", *self.isolated_options(role)])
            self.assertEqual(first.returncode, 0)
            receipt = self.root / role / "review-06.knclaims"
            reviews.append(receipt)
            args = self.investigation_args(role, receipt, role + "-actions")
            self.call(*args, text=b"A note\n", code=2)
            second = hidden_console("A observed event,B rechecked facts,C inconclusive", args)
            self.assertEqual(second.returncode, 0, (second.stdout[:80], second.stderr[-100:]))
            record = self.root / (role + "-actions") / "investigation-03.knclaims"
            self.assertEqual(json.loads(second.stdout)["investigation_sha256"], pin(record))
            events = json.loads(record.read_bytes())["body"]["events"]
            self.assertEqual([e["investigation_note"] for e in events],
                             ["observed event", "rechecked facts", "inconclusive"])
            records.append(record)
        self.bound.extend(self.investigation_pair(*records))
        result = self.compare(*reviews)
        self.assertTrue(result["complete"])
        summaries = result["investigation_outcomes"]
        self.assertTrue(summaries["complete"])
        self.assertEqual(summaries["paired_times"]["both_correct"]["pairs"], 1)
        for role in ROLES:
            data = summaries[role]["checkpoint"]
            self.assertEqual(int(data["investigation_elapsed_ns"]),
                             int(data["investigation_setup_ns"]) + int(data["investigation_response_ns"]))
            for bucket in ("attempted", "reassessed", "both_correct"):
                total, setup, response = [summaries[key][bucket][role + "_ns"] for key in (
                    "paired_times", "paired_setup_times", "paired_response_times")]
                self.assertEqual(int(total), int(setup) + int(response))

    def assign_contrast(self, grading=(), *, joint=False):
        self.contrast_keys = {}
        self.assignment = self.root / "pairs" / "assignment.knclaims"
        self.contrast_args = ["assign-contrast", *self.base, "--view", "arm-2", "--review-mode", "scripted",
                              *grading, "--out", self.assignment.parent]
        for group in ("standard", "observed"):
            for role in ROLES:
                name = group + "-" + role
                path = self.root / (name + ".pem")
                key = EXEC["generate"](path)
                self.contrast_keys[name] = path
                self.contrast_args.extend(["--" + name + "-reviewer-sha256", sha(key.public_key().public_bytes_raw())])
        if joint:
            self.contrast_args.append("--joint-release")
        result, err = self.call(*self.contrast_args)
        self.assertEqual(err, b"")
        self.assertEqual(result["schema"], "kn.claim_review_assigned.v5" if joint else "kn.claim_review_assigned.v4")
        self.assertEqual(result["review_assignment_sha256"], pin(self.assignment))
        self.assertEqual(self.assignment.read_bytes(), encoded(result["assignment"]))
        self.assertTrue(inspect("renamed.txt", self.assignment.read_bytes()))
        self.assertEqual(result["assignment"]["schema"],
                         "kn.claim_review_assignment.v5" if joint else "kn.claim_review_assignment.v4")
        self.contrast_plan = result["assignment"]
        self.bound = ["--assignment", self.assignment, pin(self.assignment)]
        self.contrast_flags = ["contrast", *self.base, *self.bound, *grading]
        for name in self.contrast_keys:
            path = self.assignment.parent / (name + ".knclaims")
            self.assertEqual(result["review_packets"][name], pin(path))
            packet = json.loads(path.read_bytes())
            self.assertEqual(packet["review_assignment_sha256"], pin(self.assignment))
            self.assertNotIn(b"review_isolation_nonce", path.read_bytes())
            self.assertNotIn(b"followup_rubric_sha256", path.read_bytes())
        for role in ROLES:
            packets = [self.assignment.parent / (group + "-" + role + ".knclaims")
                       for group in ("standard", "observed")]
            a, b = [json.loads(p.read_bytes()) for p in packets]
            self.assertEqual(a["review_displays"], b["review_displays"])
            self.assertNotEqual(a["review_session"], b["review_session"])

    def contrast_options(self, group, role):
        name = group + "-" + role
        slot = self.contrast_plan[group][role]
        path = self.assignment.parent / (name + ".knclaims")
        return ["--packet", path, pin(path), "--reviewer-sha256", slot["reviewer_sha256"],
                "--review-session", slot["review_session"], "--view", slot["view"],
                "--review-mode", slot["review_mode"], "--signing-key", self.contrast_keys[name],
                "--out", self.root / name]

    def test_joint_release(self):
        self.prepare_decision()
        grading, _ = self.seal_decision()
        self.assign_contrast(grading, joint=True)
        first = {}
        base = ["release-observations", *self.base, *self.bound, *grading]

        def receipts(files):
            return [item for name, path in files.items() for item in ("--" + name + "-receipt", path, pin(path))]

        def reject(options):
            folder = self.root / "unissued"
            self.call(*options, "--out", folder, code=2)
            self.assertFalse(folder.exists())

        plain = b"A N\nA N\nA N\nB N\nB N\nB N\n"
        for name in self.contrast_keys:
            options = self.contrast_options(*name.split("-"))
            body = b"A F\n" + plain[4:] if name == "observed-unaided" else plain
            self.call("respond", *options, text=body, script=CLOCK.replace("UNIT", "10"))
            path = first[name] = self.root / name / "review-06.knclaims"
            if name == "observed-unaided":
                selector = [*self.base, *self.bound, *options[3:-4], "--receipt", path, "--receipt-sha256", pin(path)]
                self.call("replay", *selector)
                reject(["observations", *selector])
                reject([*base, *receipts(first)])

        # Even the fourth reviewer's valid prefix cannot release the first observer's measurements.
        partial = dict(first)
        partial["observed-assisted"] = first["observed-assisted"].with_name("review-05.knclaims")
        reject([*base, *receipts(partial)])
        reject([*base, *receipts(first), "--missing-observed-assisted"])
        reject([*change(base, "evaluator-sha256", "1"*64), *receipts(first)])
        wrong = dict(first)
        wrong["standard-unaided"], wrong["standard-assisted"] = first["standard-assisted"], first["standard-unaided"]
        reject([*base, *receipts(wrong)])
        stopped = self.root / "skipped"
        options = change(self.contrast_options("standard", "unaided"), "out", stopped)
        self.call("respond", *options, text=plain[:20]+b"S\n", code=1)
        skipped = dict(first)
        skipped["standard-unaided"] = stopped / "review-06.knclaims"
        reject([*base, *receipts(skipped)])
        absent = ["--missing-" + name + "-investigation" for name in first]
        summary, _ = self.call(*self.contrast_flags, *receipts(skipped), *absent, code=1)
        self.assertIsNone(summary["review_set_sha256"])
        self.assertEqual(summary["verified_observation_roles"], [])
        self.assertEqual(summary["registered"], 6)

        folder = self.root / "release"
        released, err = self.call(*base, *receipts(first), "--out", folder)
        self.assertEqual(err, b"")
        self.assertEqual(released["schema"], "kn.claim_review_observation_release.v1")
        expected = sha(encoded(dict(schema="kn.claim_review_first_pass_set.v1",
                                    review_assignment_sha256=pin(self.assignment),
                                    first_checkpoints={name: pin(path) for name, path in first.items()})))
        self.assertEqual(released["review_set_sha256"], expected)
        self.assertEqual({f.name for f in folder.iterdir()}, {role+"-observations.knclaims" for role in ROLES})
        waiting, _ = self.call(*self.contrast_flags, *receipts(first), *absent, code=1)
        self.assertEqual(waiting["review_set_sha256"], expected)
        self.assertEqual(waiting["verified_observation_roles"], [])

        def follow(name, output):
            opts = change(self.contrast_options(*name.split("-")), "out", self.root / output)
            return ["investigate", *opts, "--receipt", first[name], "--receipt-sha256", pin(first[name])]

        records = {}
        for name in first:
            group, role = name.split("-")
            command = follow(name, name+"-work")
            count = int(name == "observed-unaided")
            if group == "observed":
                supplement = folder / (role + "-observations.knclaims")
                metadata = released["observation_packets"][role]
                self.assertEqual(metadata, dict(review_observations_sha256=pin(supplement),
                                                requested=count, available=count))
                raw = supplement.read_bytes()
                self.assertTrue(inspect("renamed.txt", raw))
                self.assertEqual(json.loads(raw)["schema"], "kn.claim_review_observations.v2")
                self.assertEqual(json.loads(raw)["review_set_sha256"], expected)
                for other, path in first.items():
                    if other != name:
                        self.assertNotIn(pin(path).encode(), raw)
                        self.assertNotIn(self.contrast_plan[other.split("-")[0]][other.split("-")[1]]
                                         ["reviewer_sha256"].encode(), raw)
                command.extend(["--observations", supplement, pin(supplement)])
                self.call(*command, code=2)
                self.call(*command, "--review-set-sha256", "1"*64, code=2)
                self.assertFalse((self.root / (name+"-work")).exists())
                command.extend(["--review-set-sha256", expected])
            self.call(*command, text=b"A 0 observed\n" if count else b"")
            records[name] = self.root / (name+"-work") / ("investigation-%02d.knclaims" % count)

        def actions(files):
            flags = []
            for name in first:
                if name not in files:
                    flags.append("--missing-" + name + "-investigation")
                else:
                    flags.extend(["--"+name+"-investigation", files[name], pin(files[name])])
            return flags

        result, _ = self.call(*self.contrast_flags, *receipts(first), *actions(records))
        self.assertEqual(result["schema"], "kn.claim_review_contrast.v2")
        self.assertEqual(result["review_set_sha256"], expected)
        self.assertEqual(result["verified_observation_roles"], list(ROLES))
        self.assertEqual(result["four_reviewer_times"]["all_correct"]["cases"], 6)
        # Keep only one signed follow-up. Replacing an unrelated first receipt
        # must still fail even when every supplied signature is valid.
        one = actions({"observed-unaided": records["observed-unaided"]})
        reduced, _ = self.call(*self.contrast_flags, *receipts(first), *one, code=1)
        self.assertEqual(reduced["verified_observation_roles"], ["unaided"])
        self.call(*self.contrast_flags, *receipts(skipped), *one, code=2)
        replacement = self.root / "alternate"
        options = change(self.contrast_options("standard", "assisted"), "out", replacement)
        self.call("respond", *options, text=plain, script=CLOCK.replace("UNIT", "11"))
        alternate = dict(first)
        alternate["standard-assisted"] = replacement / "review-06.knclaims"
        alone, _ = self.call(*self.contrast_flags, *receipts(alternate), *absent, code=1)
        self.assertNotEqual(alone["review_set_sha256"], expected)
        self.call(*self.contrast_flags, *receipts(alternate), *one, code=2)
        # A locally re-approved replacement must not override the evaluator's reconstruction.
        packet = json.loads((folder / "unaided-observations.knclaims").read_bytes())
        packet["review_set_sha256"] = "2"*64
        changed = self.root / "replacement.knclaims"
        changed.write_bytes(encoded(packet))
        self.call(*follow("observed-unaided", "changed"), "--observations", changed, pin(changed),
                  "--review-set-sha256", "2"*64, text=b"A 0 reported\n")
        wrong = actions({"observed-unaided": self.root / "changed" / "investigation-01.knclaims"})
        self.call(*self.contrast_flags, *receipts(first), *wrong, code=2)
        packet.pop("review_set_sha256")
        packet["schema"] = "kn.claim_review_observations.v1"
        changed.write_bytes(encoded(packet))
        self.call(*follow("observed-unaided", "legacy"), "--observations", changed, pin(changed),
                  text=b"A 0 reported\n")
        legacy = actions({"observed-unaided": self.root / "legacy" / "investigation-01.knclaims"})
        self.call(*self.contrast_flags, *receipts(first), *legacy, code=2)

    def test_contrast_results(self):
        self.prepare_decision()
        grade, seal = self.seal_decision()
        self.assign_contrast(grade)
        reviews, actions = {}, {}
        for index, (name, unit) in enumerate(zip(self.contrast_keys, (10, 20, 30, 40)), 1):
            group, role = name.split("-")
            options = self.contrast_options(group, role)
            answers = (b"A N\n" if index == 2 else b"B F\n") + b"A N\nA N\nB N\nB N\nB N\n"
            self.call("respond", *options, text=answers, script=CLOCK.replace("UNIT", str(unit)))
            review = reviews[name] = self.root / name / "review-06.knclaims"
            selector = [*self.base, *self.bound, *options[3:-4], "--receipt", review, "--receipt-sha256", pin(review)]
            replay, _ = self.call("replay", *selector)
            self.assertEqual(replay["review_assignment_sha256"], pin(self.assignment))
            follow = ["investigate", *change(options, "out", self.root / (name + "-work")),
                      "--receipt", review, "--receipt-sha256", pin(review)]
            out = self.root / (name + "-measures")
            if group == "observed":
                report, _ = self.call("observations", *selector, "--out", out)
                self.assertEqual(report["requested"], 1)
                measurement = out / "observations.knclaims"
                follow.extend(["--observations", measurement, pin(measurement)])
                answer = b"B 0 private\n" if role == "unaided" else b"A 0 private\n"
            else:
                self.call("observations", *selector, "--out", out, code=2)
                self.assertFalse(out.exists())
                answer = b"A private\n" if index == 1 else b""
            self.call(*follow, text=answer, script=CLOCK.replace("UNIT", str(unit * 10)))
            record = actions[name] = self.root / (name + "-work") / ("investigation-%02d.knclaims" % bool(answer))
            self.contrast_flags.extend(["--" + name + "-receipt", review, pin(review),
                                        "--" + name + "-investigation", record, pin(record)])

        result, err = self.call(*self.contrast_flags)
        self.assertEqual(err, b"")
        self.assertEqual(result["schema"], "kn.claim_review_contrast.v1")
        self.assertEqual(result["registered"], 6)
        self.assertTrue(result["complete"])
        self.assertNotIn(b'"observation_value"', encoded(result))
        self.assertNotIn(b'"investigation_note"', encoded(result))
        for group, version in (("standard", 6), ("observed", 7)):
            report = result["review_conditions"][group]
            self.assertEqual(report["followup_attestation"], seal["followup_attestation"])
            self.assertEqual(report["schema"], f"kn.claim_review_comparison.v{version}")
            self.assertEqual(report["review_assignment_sha256"], pin(self.assignment))
        left = result["material_by_role"]["unaided"]
        self.assertEqual(left["known_final_pairs"], dict(pairs=6, both_correct=5, standard_only_correct=1,
                                                        observed_only_correct=0, neither_correct=0))
        self.assertEqual(left["attempt_times"], dict(pairs=1, standard_ns="100", observed_ns="300",
                                                     observed_minus_standard_ns="200"))
        self.assertEqual(left["correct_final_times"]["observed_minus_standard_ns"], "400")
        right = result["material_by_role"]["assisted"]
        self.assertEqual(right["both_requested_over_registered"]["numerator"], 0)
        self.assertIsNone(right["attempt_times"]["standard_ns"])
        self.assertEqual(right["final_times"]["observed_minus_standard_ns"], "820")
        four = result["four_reviewer_times"]
        self.assertEqual(four["final"]["cases"], 6)
        self.assertEqual(four["final"]["observed_minus_standard_gap_ns"], "200")
        self.assertEqual(four["all_correct"]["cases"], 5)
        self.assertEqual(four["all_correct"]["observed_minus_standard_gap_ns"], "0")

        # The second pass must use the assigned material even with an authentic reviewer signature.
        name = "observed-unaided"
        opts = change(self.contrast_options(*name.split("-")), "out", self.root / "wrong")
        self.call("investigate", *opts, "--receipt", reviews[name], "--receipt-sha256", pin(reviews[name]),
                  text=b"A private\n")
        i = self.contrast_flags.index("--" + name + "-investigation")
        path = self.root / "wrong" / "investigation-01.knclaims"
        for bad in (path, actions["observed-assisted"], actions["standard-unaided"]):
            self.call(*self.contrast_flags[:i+1], bad, pin(bad), *self.contrast_flags[i+3:], code=2)
        missing = [*self.contrast_flags[:i], "--missing-" + name + "-investigation", *self.contrast_flags[i+3:]]
        partial, _ = self.call(*missing, code=1)
        self.assertEqual(partial["registered"], 6)
        self.assertEqual(partial["four_reviewer_times"]["final"]["cases"], 5)
        self.assertEqual(partial["material_by_role"]["unaided"]["both_final_over_registered"]["numerator"], 5)
        self.assertIsNone(partial["material_by_role"]["unaided"]["attempt_times"]["observed_ns"])
        self.assertEqual(partial["material_by_role"]["assisted"], right)
        self.call(*self.contrast_flags[:i], *self.contrast_flags[i+3:], code=2)
        # Skipping or quitting has timing data but supplies no completed first review.
        opts = change(self.contrast_options("observed", "assisted"), "out", self.root / "partial")
        self.call("respond", *opts, text=b"C N\nS\nQ\n", code=1)
        stopped = self.root / "partial" / "review-03.knclaims"
        start = self.contrast_flags.index("--observed-assisted-receipt")
        partial, _ = self.call(*self.contrast_flags[:start], "--observed-assisted-receipt", stopped, pin(stopped),
                               "--missing-observed-assisted-investigation", code=1)
        scores = partial["material_by_role"]["assisted"]
        self.assertEqual(scores["first_times"]["pairs"], 1)
        self.assertEqual(scores["final_times"]["pairs"], 1)
        self.assertEqual(scores["known_final_pairs"]["pairs"], 0)
        self.assertEqual(scores["final_abstentions"], dict(standard=0, observed=1))
        self.assertEqual(partial["four_reviewer_times"]["final"]["cases"], 1)
        self.assertIsNone(partial["four_reviewer_times"]["all_correct"]["observed_minus_standard_gap_ns"])

        # Even with an accepted new roster digest, swapping the groups invalidates all four first receipts.
        exchanged = dict(self.contrast_plan, standard=self.contrast_plan["observed"],
                         observed=self.contrast_plan["standard"])
        self.assignment.write_bytes(encoded(exchanged))
        self.call(*self.contrast_flags[:self.contrast_flags.index("--assignment")+2], pin(self.assignment),
                  *self.contrast_flags[self.contrast_flags.index("--assignment")+3:], code=2)

    def test_contrast_assignment(self):
        self.assign_contrast()
        args = list(self.contrast_flags)
        for name in self.contrast_keys:
            args.extend(["--missing-" + name, "--missing-" + name + "-investigation"])
        empty, _ = self.call(*args, code=1)
        self.assertEqual(empty["registered"], 6)
        self.assertIsNone(empty["four_reviewer_times"]["final"]["observed_minus_standard_gap_ns"])
        for scores in empty["material_by_role"].values():
            self.assertEqual(scores["both_final_over_registered"]["denominator"], 6)
            self.assertIsNone(scores["final_times"]["standard_ns"])
        self.call(*args, "--missing-standard-assisted", code=2)
        self.call(*change(change(self.contrast_args, "out", self.root / "shared"),
                          "observed-assisted-reviewer-sha256",
                          self.contrast_plan["standard"]["unaided"]["reviewer_sha256"]), code=2)
        self.assertFalse((self.root / "shared").exists())
        for field in ("reviewer_sha256", "review_session", "review_isolation_nonce", "review_mode", "view"):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.contrast_plan)
                observed, standard = changed["observed"], changed["standard"]
                if field == "review_isolation_nonce":
                    observed[field] = standard[field]
                elif field == "review_mode":
                    for role in ROLES:
                        observed[role][field] = "console"
                elif field == "view":
                    observed["assisted"][field] = "arm-1"
                else:
                    observed["assisted"][field] = standard["unaided"][field]
                self.assignment.write_bytes(encoded(changed))
                self.call(*args[:args.index("--assignment")+2], pin(self.assignment),
                          *args[args.index("--assignment")+3:], code=2)

    def issue_observations(self, role, review, code=0):
        out = self.root / (role + "-observations")
        command = ["observations", *self.participant(role), "--receipt", review, "--receipt-sha256", pin(review),
                   "--out", out]
        report, err = self.call(*command, code=code)
        self.assertEqual(err, b"")
        packet = out / "observations.knclaims"
        if code == 2:
            self.assertFalse(packet.exists())
            return
        self.assertEqual(report["schema"], "kn.claim_review_observations_issued.v1")
        self.assertEqual(report["review_observations_sha256"], pin(packet))
        self.assertEqual(report["review_receipt_sha256"], pin(review))
        data = packet.read_bytes()
        self.assertTrue(inspect("renamed.txt", data))
        for private in (b"independent_reference", b"submitted_reference", b"independent_evidence_id",
                        b"followup_rationale", b"followup_match", b"actor_transcripts", b"source_sha256",
                        b"collector_sha256", b"review_choice", b"terminal_outcome", b"policy_verdict"):
            self.assertNotIn(private, data + encoded(report))
        observations = json.loads(data)["review_observations"]
        self.assertEqual(report["requested"], len(observations))
        self.assertEqual(report["available"], sum(item["review_measurement"] is not None for item in observations))
        return ["--observations", packet, pin(packet)], observations

    def test_observation_measurements(self):
        # Check the projection separately from the signature and CLI round trips.
        from types import SimpleNamespace

        previous = sys.path[:]
        try:
            observed = runpy.run_path(str(CLI))["observations"]
        finally:
            sys.path[:] = previous
        wait = dict(state="observed_decrement", probes=dict(probe_results=[[0]*16 + [258]]))
        request = dict(generation=1, terminal_outcome=observed.directory.OUTCOMES[0], block_status=0,
                       block_information="4", packet=dict(status=0, information="4"))
        rounds = [dict(directions=[dict(state="direct"), dict(state="query_unavailable")])]
        sources = SimpleNamespace(wait={"w": wait}, io={"i": dict(requests=[request])},
                                  studies={"a": dict(scope_gaps=[], rounds=rounds)})
        for family, pin, claim, selection, expected in (
                ("wait", "w", observed.owner.EFFECTS[0], dict(slot=0), "16"),
                ("io", "i", request["terminal_outcome"], dict(generation=1, completion_port=False), "00000000:4"),
                ("wct", "a", observed.actors.PRIMARY, dict(policy=observed.actors.POLICY), "1")):
            row = dict(family=family, claim=claim, source_sha256=pin, selection=selection)
            self.assertEqual(observed.screen(observed.project(row, sources))[1], expected)
            self.assertIsNone(observed.project(dict(row, claim="unrelated"), sources))
        self.assertIsNone(observed.project(dict(row, selection=dict(policy="other")), sources))
        sources.studies["a"]["scope_gaps"].append("gap")
        self.assertIsNone(observed.project(row, sources))
        for value in (dict(kind="io", generation=1, block=[0, "4"], packet=[0, "3"]),
                      dict(kind="io", generation=2, block=[True, "0"], packet=[True, "0"]),
                      dict(kind="wct", rounds=["??"]), dict(kind="wct", rounds=["DD"]*65),
                      dict(kind="wait", slot=0, probes=[0]*17+[258])):
            with self.assertRaises(ValueError):
                observed.screen(value)
        self.assertTrue(observed.valid("c0000120:18446744073709551615", "00000000:0"))
        for value in ("c0000120:18446744073709551616", "C0000120:0", "00000000:00", "00000000:0 "):
            self.assertFalse(observed.valid(value, "00000000:0"))

    def test_observation_results(self):
        self.prepare_decision()
        grading, recorded = self.seal_decision()
        self.flags.extend(grading)
        self.issue()
        answers = b"A F\nA R\nA M\nB R\nB F\nB M\n"
        reviews, records = [], []
        for role in ROLES:
            self.call("respond", *self.isolated_options(role), text=answers)
            review = self.root / role / "review-06.knclaims"
            reviews.append(review)
            opts, observations = self.issue_observations(role, review)
            self.assertEqual([r["case"] for r in observations], list(range(1, 7)))
            values = [r["review_measurement"] for r in observations]
            self.assertEqual([v["kind"] for v in values], ["wait", "io", "wct", "io", "wait", "io"])
            self.assertEqual(values[0], dict(kind="wait", slot=0, probes=[258]))
            self.assertEqual(values[4], dict(kind="wait", slot=1, probes=[0, 0, 258]))
            self.assertEqual(values[1], values[3])
            self.assertEqual(values[1]["generation"], 1)
            self.assertEqual(values[5]["generation"], 2)
            self.assertEqual(values[1]["packet"], values[1]["block"])
            self.assertEqual(values[1]["block"][0], 0)
            self.assertEqual(values[5]["block"][0], 0xc0000120)
            direct = sum(row.startswith("D") for row in values[2]["rounds"])
            self.assertGreater(direct, 0)
            good = "00000000:" + values[1]["block"][1]
            cancelled = "c0000120:" + values[5]["packet"][1]
            # A correct reading can accompany a wrong verdict, and vice versa.
            entries = ["A 0", "A " + good, "A " + str(direct), "B " + good, "B 2", "B " + cancelled]
            if role == "unaided":
                entries[1] = "B " + good
                entries[4] = "B 1"
            submitted = "".join(entry + " 비공개 기록\n" for entry in entries)
            folder = role + "-actions"
            args = self.investigation_args(role, review, folder)
            result, display = self.call(*args, *opts, text=submitted.encode())
            self.assertEqual(result["schema"], "kn.claim_review_investigation_report.v2")
            self.assertEqual(result["review_observations_sha256"], opts[-1])
            self.assertEqual(display.count(b"parent probes"), 2)
            self.assertEqual(display.count(b"Generation "), 3)
            self.assertEqual(display.count(b"Rounds (forward, reverse)"), 1)
            self.assertNotIn(b"observation_check", display + encoded(result))
            record = self.root / folder / "investigation-06.knclaims"
            signed = json.loads(record.read_bytes())
            self.assertEqual(signed["schema"], "kn.claim_review_investigation.v2")
            self.assertEqual([e["observation_value"] for e in signed["body"]["events"]],
                             [entry.split()[1] for entry in entries])
            self.assertTrue(inspect("renamed.txt", record.read_bytes()))
            records.append(record)
            opts[1].unlink()  # Evaluation reconstructs both supplements from the retained archive.

        self.bound.extend([*grading, *self.investigation_pair(*records)])
        self.compare(*reviews, 2)  # A v2 investigation must never downgrade to unchecked comparison.
        self.bound.append("--check-observations")
        result = self.compare(*reviews)
        self.assertEqual(result, self.compare(*reviews))
        self.assertEqual(result["schema"], "kn.claim_review_comparison.v7")
        self.assertEqual(result["followup_attestation"], recorded["followup_attestation"])
        self.assertNotIn(b'"observation_value"', encoded(result))
        scores = result["investigation_outcomes"]
        self.assertEqual(scores["unaided"]["observation_checks"]["states"], dict(matched=5, mismatch=1))
        self.assertEqual(scores["assisted"]["observation_checks"]["states"], dict(matched=6))
        self.assertEqual(scores["paired_observations"]["matched"], 5)
        self.assertEqual(scores["paired_observations"]["matched_and_correct"], 4)
        self.assertEqual(scores["paired_observations"]["paired_times"]["pairs"], 4)
        self.assertEqual(scores["unaided"]["observation_checks"]["matched_and_correct_over_registered"],
                         dict(numerator=4, denominator=6, value=4/6))
        self.assertEqual(scores["paired_times"]["both_correct"]["pairs"], 5)
        self.assertEqual(result["questions"][4]["unaided"]["observation_check"], "mismatch")

    def test_observation_scope(self):
        self.issue()
        answers = b"A F\nA N\nA N\nB N\nB N\nB N\n"
        for role in ROLES:
            self.call("respond", *self.isolated_options(role), text=answers)
        review, other = (self.root / role / "review-06.knclaims" for role in ROLES)
        self.issue_observations("assisted", review, 2)
        opts, rows = self.issue_observations("unaided", review)
        self.assertEqual([r["case"] for r in rows], [1])
        args = self.investigation_args("unaided", review, "altered")
        self.call(*args, *opts, *opts, code=2)
        self.call(*args, *opts[:2], "f"*64, code=2)
        self.call(*self.investigation_args("assisted", other, "altered"), *opts, code=2)
        self.call(*self.investigation_args("unaided", review.parent / "review-05.knclaims", "altered"), *opts, code=2)
        self.assertFalse((self.root / "altered").exists())
        original = json.loads(opts[1].read_bytes())
        for mutate in (lambda r: r.update(case=2), lambda r: r.update(case=True),
                       lambda r: r.update(extra="label"), lambda r: r["review_measurement"].update(slot=True),
                       lambda r: r["review_measurement"].update(probes=[0, 258, 0]),
                       lambda r: r["review_measurement"].update(probes=["unexpected"])):
            data = copy.deepcopy(original)
            mutate(data["review_observations"][0])
            opts[1].write_bytes(encoded(data))
            self.call(*args, *opts[:2], pin(opts[1]), code=2)
            self.assertFalse((self.root / "altered").exists())
        # Replacing the approved observations locally can fool a reviewer,
        # but a genuine signature over that replacement must fail evaluator replay.
        changed = copy.deepcopy(original)
        changed["review_observations"][0]["review_measurement"]["probes"] = [0, 258]
        opts[1].write_bytes(encoded(changed))
        self.call(*args, *opts[:2], pin(opts[1]), text=b"A 1 changed\n")
        altered = self.root / "altered" / "investigation-01.knclaims"
        opts[1].write_bytes(encoded(original))
        bound = self.bound
        self.bound = [*bound, "--check-observations"]
        self.compare(review, other, 2)
        self.bound.extend(self.investigation_pair(altered, None))
        self.compare(review, other, 2)
        self.call(*change(args, "out", self.root / "legacy"), text=b"A first\n")
        self.bound = [*bound, "--check-observations",
                      *self.investigation_pair(self.root / "legacy" / "investigation-01.knclaims", None)]
        self.compare(review, other, 2)
        for i, text in enumerate((b"A 00 invalid\n", b"A 0\n", b"A 0 \n", b"A 00000000:0 wrong kind\n")):
            folder = self.root / ("bad%d" % i)
            self.call(*change(args, "out", folder), *opts, text=text, code=1)
            event = json.loads((folder / "investigation-01.knclaims").read_bytes())["body"]["events"][0]
            self.assertEqual(event["state"], "invalid_input")
            self.assertIsNone(event["observation_value"])
            self.assertIsNone(event["investigation_note"])
        self.call(*change(args, "out", self.root / "omitted"), *opts, text=b"C ? no measurement\n")
        record = self.root / "omitted" / "investigation-01.knclaims"
        self.bound = [*bound, "--check-observations", *self.investigation_pair(record, None)]
        result = self.compare(review, other, 1)
        left, right = (result["investigation_outcomes"][role]["observation_checks"] for role in ROLES)
        self.assertEqual(left["states"], dict(omitted=1, no_action=5))
        self.assertEqual(right["states"], dict(missing_receipt=1, no_action=5))
        self.assertEqual(right["matched_over_available"]["denominator"], 1)
        original = json.loads(record.read_bytes())
        for value in ("01", 1, None, "1\n", "1"*512):
            data = copy.deepcopy(original)
            data["body"]["events"][0]["observation_value"] = value
            EXEC["sign"](self.key, data)
            record.write_bytes(encoded(data))
            self.bound = [*bound, "--check-observations", *self.investigation_pair(record, None)]
            self.compare(review, other, 2)

    def test_observation_readback(self):
        self.flags = change(self.flags, "review-mode", "console-readback")
        self.issue()
        reviews, records = [], []
        for role in ROLES:
            first_response = hidden_console("A F,A N,A N,B N,B R,B N", ["respond", *self.isolated_options(role)])
            self.assertEqual(first_response.returncode, 0, first_response.stdout[:70])
            review = self.root / role / "review-06.knclaims"
            reviews.append(review)
            opts, _ = self.issue_observations(role, review)
            args = self.investigation_args(role, review, role + "-work")
            second = hidden_console("A 0 first,B 2 next", [*args, *opts])
            self.assertEqual(second.returncode, 0, second.stdout[:70])
            records.append(self.root / (role + "-work") / "investigation-02.knclaims")
        self.bound.extend(["--check-observations", *self.investigation_pair(*records)])
        result = self.compare(*reviews)
        scores = result["investigation_outcomes"]
        self.assertEqual(scores["paired_observations"]["matched_and_correct"], 2)
        for role in ROLES:
            data = scores[role]["checkpoint"]
            self.assertEqual(int(data["investigation_elapsed_ns"]),
                             int(data["investigation_setup_ns"]) + int(data["investigation_response_ns"]))

    def test_isolated_review(self):
        options = self.write_rubric(self.rubric())
        self.flags.extend(options)
        self.issue()
        rubric = options[1].read_bytes()
        options[1].unlink()
        assignment = self.assignment.read_bytes()
        self.assignment.unlink()
        checkpoints = []
        for role in ROLES:
            # Reject any attempt to open adjudication inputs on the reviewer host.
            guard = """
read = app['cohort'].read_file
def only_packet(inputs, path, limit):
    if path.name not in ('assisted.knclaims', 'unaided.knclaims'):
        raise AssertionError('unexpected adjudication input')
    return read(inputs, path, limit)
app['cohort'].read_file = only_packet
"""
            script = CLOCK.replace("UNIT", "100").replace("ticks = ", guard + "\nticks = ")
            report, screen = self.call("respond", *self.isolated_options(role), text=WORK["ANSWERS"], script=script)
            self.assertEqual(report["schema"], "kn.claim_review_response.v1")
            self.assertEqual(report["review_packet_sha256"], pin(self.packets[role]))
            self.assertEqual((report["complete"], report["timed"], report["review_elapsed_ns"]), (True, 6, "2100"))
            self.assertEqual(screen.count(b"Recorded choices"), 6 if role == "assisted" else 0)
            retained = self.root / role / "review-06.knclaims"
            checkpoints.append(retained)
            self.assertEqual(report["review_receipt_sha256"], pin(retained))
            envelope = json.loads(retained.read_bytes())
            self.assertEqual(envelope["schema"], "kn.claim_review_receipt.v3")
            self.assertEqual(set(envelope["body"]["binding"]), {
                "reviewer_sha256", "review_session", "view", "review_mode",
                "review_assignment_sha256", "review_packet_sha256"})
            other = self.plan["assisted" if role == "unaided" else "unaided"]
            private = (other["review_session"], other["reviewer_sha256"], self.plan["review_isolation_nonce"],
                       options[-1], "d"*64, "independent_reference", "policy_verdict", "correct_over", "basis",
                       "claim_report_sha256", "review_displays_sha256", "archive_sha256", "package_sha256",
                       "followup_rubric_sha256", "acceptable_followups", "followup_nonce")
            visible = self.packets[role].read_bytes() + screen + encoded(report) + b"".join(
                f.read_bytes() for f in (self.root / role).glob("*.knclaims"))
            for secret in private:
                self.assertNotIn(secret.encode(), visible)
            self.packets[role].unlink()  # Replay must derive the same packet independently.
        self.assignment.write_bytes(assignment)
        for role, receipt in zip(ROLES, checkpoints):
            result, _ = self.call("replay", *self.participant(role), "--receipt", receipt,
                                  "--receipt-sha256", pin(receipt))
            self.assertEqual(result["schema"], "kn.claim_review_report.v3")
            self.assertEqual(result["correct_over_known"]["numerator"], 6)
        options[1].write_bytes(rubric)
        self.bound.extend(options)
        paired = self.compare(*checkpoints)
        self.assertEqual(paired["schema"], "kn.claim_review_comparison.v3")
        self.assertEqual(paired["paired_known_answers"]["both_correct"], 6)
        self.assertEqual(paired["followup_agreement"]["known"], 5)

    def test_console_readback(self):
        result = self.readback_pair(self.write_rubric(self.rubric()))
        self.assertEqual(result["schema"], "kn.claim_review_comparison.v4")
        self.assertNotIn("followup_attestation", result)

    def test_signed_followup_readback(self):
        self.prepare_decision()
        grade, recorded = self.seal_decision()
        result = self.readback_pair(grade)
        self.assertEqual(result["schema"], "kn.claim_review_comparison.v5")
        self.assertEqual(result["followup_attestation"], recorded["followup_attestation"])

    def readback_pair(self, rubric):
        self.flags = change(self.flags, "review-mode", "console-readback")
        self.flags.extend(rubric)
        self.issue()
        receipts = []
        for role, answers in zip(ROLES, ("A N,A F,A M,B R,B N,B N", "A F,B F,A M,B R,B N,B N")):
            opts = self.isolated_options(role)
            self.call("respond", *opts, text=WORK["ANSWERS"], code=2)
            self.assertFalse((self.root / role).exists())
            p = hidden_console(answers, ["respond", *opts])
            self.assertEqual(p.returncode, 0, (p.stdout[:80], p.stderr[-150:]))
            summary = json.loads(p.stdout)
            self.assertTrue(inspect("renamed.txt", p.stdout))
            self.assertEqual(summary["schema"], "kn.claim_review_response.v2")
            self.assertNotIn("questions", summary)
            self.assertEqual(summary["reviewed"], 6)
            receipt = self.root / role / "review-06.knclaims"
            receipts.append(receipt)
            self.assertEqual(summary["review_receipt_sha256"], pin(receipt))
            record = json.loads(receipt.read_bytes())
            self.assertEqual(record["schema"], "kn.claim_review_receipt.v4")
            events = record["body"]["events"]
            replay, _ = self.call("replay", *self.participant(role), "--receipt", receipt,
                                  "--receipt-sha256", pin(receipt))
            self.assertEqual(replay["schema"], "kn.claim_review_report.v4")
            setup = response = 0
            for q, e in zip(replay["questions"], events, strict=True):
                start, ready, end = (int(e[k]) for k in ("review_started_ns", "review_ready_ns", "review_finished_ns"))
                self.assertLessEqual(start, ready)
                self.assertLessEqual(ready, end)
                self.assertEqual(q["review_setup_ns"], str(ready - start))
                self.assertEqual(q["review_response_ns"], str(end - ready))
                setup += ready - start
                response += end - ready
            self.assertGreater(setup, 0)
            self.assertGreater(response, 0)
            for result in (summary, replay):
                self.assertEqual((result["review_setup_ns"], result["review_response_ns"],
                                  result["review_elapsed_ns"]), (str(setup), str(response), str(setup+response)))
        self.bound.extend(rubric)
        result = self.compare(*receipts)
        for bucket in ("reviewed", "with_advice", "both_correct", "both_correct_with_advice"):
            total, setup, response = (result[name][bucket] for name in (
                "paired_review_times", "paired_setup_times", "paired_response_times"))
            self.assertEqual(total["pairs"], 5 if bucket.startswith("both_correct") else 6)
            for name in ("unaided_ns", "assisted_ns", "assisted_minus_unaided_ns"):
                self.assertEqual(int(total[name]), int(setup[name]) + int(response[name]))
        self.assertEqual(result["followup_agreement"]["paired_response_times"]["pairs"], 2)
        missing = self.compare(receipts[0], None, 1)
        self.assertIsNone(missing["questions"][0]["assisted"]["review_response_ns"])
        self.assertIsNone(missing["paired_setup_times"]["reviewed"]["assisted_ns"])
        return result

    def test_console_readback_failures(self):
        self.flags = change(self.flags, "review-mode", "console-readback")
        self.call("assign", *self.base, *self.flags, "--out", self.root / "plain", code=2)
        self.issue()
        opts = self.isolated_options("unaided")
        self.call("respond", *change(opts, "review-mode", "console"), code=2)
        for scenario, count in (("early", 0), ("queued", 1), ("changed", 1)):
            folder = self.root / scenario
            p = hidden_console(scenario, ["respond", *change(opts, "out", folder)])
            self.assertEqual(p.returncode, 2, (scenario, p.stdout[:64], p.stderr[-80:]))
            self.assertEqual(json.loads(p.stdout), dict(schema="kn.claim_review_error.v1", outcome="unavailable"))
            self.assertEqual(sorted(f.name for f in folder.iterdir()),
                             ["review-%02d.knclaims" % i for i in range(count+1)])
            path = folder / ("review-%02d.knclaims" % count)
            result = self.compare(path, None, 1)
            self.assertEqual(result["reviews"]["unaided"]["timed"], count)
            self.assertEqual(result["questions"][count]["unaided"]["state"], "pending")
            self.assertIsNone(result["questions"][count]["unaided"]["review_setup_ns"])
        # A valid reviewer signature cannot legitimize inconsistent intervals.
        for mutate in (lambda e: e.pop("review_ready_ns"), lambda e: e.update(review_ready_ns=12),
                       lambda e: e.update(review_ready_ns="012"), lambda e: e.update(review_ready_ns="9"),
                       lambda e: e.update(review_ready_ns="21")):
            record = json.loads(path.read_bytes())
            event = record["body"]["events"][0]
            event.update(review_started_ns="10", review_ready_ns="12", review_finished_ns="20")
            mutate(event)
            EXEC["sign"](self.key, record)
            altered = self.root / "altered.knclaims"
            altered.write_bytes(encoded(record))
            self.compare(altered, None, 2)

    def test_console_readback_partial(self):
        self.flags = change(self.flags, "review-mode", "console-readback")
        self.issue()
        for role in ROLES:
            p = hidden_console("A N,S,Q", ["respond", *self.isolated_options(role)])
            self.assertEqual(p.returncode, 1)
            report = json.loads(p.stdout)
            self.assertEqual((report["reviewed"], report["timed"]), (1, 3))
        paired = self.compare(*(self.root / r / "review-03.knclaims" for r in ROLES), code=1)
        for metric in ("paired_setup_times", "paired_response_times"):
            self.assertEqual(paired[metric]["reviewed"]["pairs"], 1)
        for role in ROLES:
            report = paired["reviews"][role]
            rows = [q[role] for q in paired["questions"]]
            self.assertEqual([r["state"] for r in rows[:4]], ["reviewed", "skipped", "quit", "pending"])
            for field in ("review_setup_ns", "review_response_ns"):
                self.assertEqual(sum(int(q[field]) for q in rows[:3]), int(report[field]))
                self.assertIsNone(rows[3][field])

    def test_isolated_rejects_changes(self):
        self.issue()
        opts = self.isolated_options("unaided")
        path = self.packets["unaided"]
        original = path.read_bytes()
        for flags in (opts + opts[:3], opts + self.bound, opts + self.base,
                      change(opts, "review-session", self.plan["assisted"]["review_session"]),
                      change(opts, "view", "arm-2"), change(opts, "signing-key", self.other),
                      change(opts, "review-mode", "console"), [*opts[:2], "0"*64, *opts[3:]],
                      [*self.isolated_options("assisted")[:3], *opts[3:]]):
            self.call("respond", *flags, code=2)
        self.call("capture", *self.participant("unaided"), *opts[-4:], code=2)
        self.call("assign", *self.base, *self.flags, "--isolated", "--out", self.root / "dup", code=2)
        for mutate in (lambda p: p.update(registered=True), lambda p: p.update(registered=65),
                       lambda p: p.update(independent_reference="supported"),
                       lambda p: p["review_displays"].reverse(),
                       lambda p: p["review_displays"][0].update(case=True),
                       lambda p: p["review_displays"][1].update(text=p["review_displays"][0]["text"]),
                       lambda p: p["review_displays"][0].update(
                           text=p["review_displays"][0]["text"].replace("\n", "\n\x1b[0m", 1)),
                       lambda p: p["review_displays"][0].update(
                           text=p["review_displays"][0]["text"].replace("\n", "\nRecorded choices in round order = B\n", 1))):
            data = json.loads(original)
            mutate(data)
            path.write_bytes(encoded(data))
            self.call("respond", *self.isolated_options("unaided"), code=2)
        for raw in (original + b"\n", original.replace(b'"registered":6', b'"registered":6,"registered":6'),
                    b" " * ((2 << 20) + 1)):
            self.assertNotEqual(raw, original)
            path.write_bytes(raw)
            self.call("respond", *self.isolated_options("unaided"), code=2)
        self.assertFalse((self.root / "unaided").exists())

        # An altered but well-formed question with a newly approved local pin
        # can be signed locally. It must never score against the frozen pair.
        data = json.loads(original)
        first = data["review_displays"][0]
        first["text"] = first["text"].replace("\n", "\nExtra line\n", 1)
        path.write_bytes(encoded(data))
        self.call("respond", *opts, code=2)
        self.call("respond", *self.isolated_options("unaided"), text=WORK["ANSWERS"])
        receipt = self.root / "unaided" / "review-06.knclaims"
        self.call("replay", *self.participant("unaided"), "--receipt", receipt,
                  "--receipt-sha256", pin(receipt), code=2)
        self.compare(receipt, None, 2)

    def test_isolated_interrupted_and_reassigned(self):
        self.issue()
        self.call("respond", *self.isolated_options("unaided"), text=WORK["ANSWERS"],
                  code=86, script=WORK["INTERRUPT"])
        left = self.root / "unaided" / "review-01.knclaims"
        self.assertEqual(sorted(p.name for p in left.parent.iterdir()), ["review-00.knclaims", left.name])
        report, _ = self.call("respond", *self.isolated_options("assisted"), text=b"B F\nS\nQ\n", code=1)
        self.assertEqual((report["timed"], report["reviewed"], report["complete"]), (3, 1, False))
        right = self.root / "assisted" / "review-03.knclaims"
        result = self.compare(left, right, 1)
        self.assertEqual(result["schema"], "kn.claim_review_comparison.v3")
        self.assertNotIn("followup_agreement", result)
        self.assertEqual(result["paired_reviews"], dict(numerator=1, denominator=6, value=1/6))
        self.assertEqual(result["reviews"]["unaided"]["states"], dict(reviewed=1, pending=5))
        self.assertEqual(result["reviews"]["assisted"]["states"], dict(reviewed=1, skipped=1, quit=1, pending=3))
        self.compare(right, left, 2)
        self.assertIsNone(self.compare(None, right, 1)["reviews"]["unaided"])
        for nonce in ("0"*64, self.plan["unaided"]["review_session"], self.plan["assisted"]["reviewer_sha256"]):
            self.assignment.write_bytes(encoded(dict(self.plan, review_isolation_nonce=nonce)))
            self.bound[-1] = pin(self.assignment)
            self.compare(None, None, 2)
        for replacement in (dict(self.plan, review_isolation_nonce="e"*64),
                            dict(schema="kn.claim_review_assignment.v1",
                                 unaided=self.plan["unaided"], assisted=self.plan["assisted"])):
            self.assignment.write_bytes(encoded(replacement))
            self.bound[-1] = pin(self.assignment)
            self.compare(None, None, 1)
            self.compare(left, right, 2)

    def test_isolated_partial_publication(self):
        # An interrupted evaluator must not give out a roster with just one packet.
        script = """
import runpy, sys
sys.argv = sys.argv[1:]
app = runpy.run_path(sys.argv[0])
publish = app['cohort'].publish_file
def interrupt(inputs, path, policy, raw):
    if path.name == 'assisted.knclaims':
        raise OSError('interrupted')
    publish(inputs, path, policy, raw)
app['cohort'].publish_file = interrupt
raise SystemExit(app['model'].main(app['work'].FAMILY, app['execute']))
"""
        opts = ["assign", *self.base, *self.flags, "--isolated", "--out", self.assignment.parent]
        self.call(*opts, code=2, script=script)
        self.assertEqual([p.name for p in self.assignment.parent.iterdir()], ["unaided.knclaims"])
        one = self.assignment.parent / "unaided.knclaims"
        digest = pin(one)
        self.call(*opts, code=2)
        self.assertEqual(pin(one), digest)
        self.assertFalse(self.assignment.exists())

    def test_preregistered_followups(self):
        options = self.write_rubric(self.rubric())
        self.flags.extend(options)
        self.assign()
        self.assertEqual(self.plan["schema"], "kn.claim_review_assignment.v2")
        self.assertEqual(self.plan["followup_rubric_sha256"], options[2])
        self.assertTrue(inspect("renamed.txt", options[1].read_bytes()))
        for marker in (b"acceptable_followups", b"followup_nonce", b"d"*64):
            self.assertNotIn(marker, self.assignment.read_bytes())
        # Neither reviewer needs access to the answer file.
        private = options[1].read_bytes()
        options[1].unlink()
        left = self.collect("unaided", b"A N\nB F\nC M\nA F\nB R\nA N\n")
        right = self.collect("assisted", b"B F\nA R\nA M\nB F\nB F\nA N\n")
        self.compare(left, right, 2)
        options[1].write_bytes(private)
        self.bound.extend(options)
        result = self.compare(left, right)
        self.assertEqual(result["schema"], "kn.claim_review_comparison.v2")
        self.assertEqual(result["followup_rubric_sha256"], options[2])
        self.assertEqual(self.compare(left, right), result)
        self.assertNotIn(b"acceptable_followups", encoded(result))
        self.assertNotIn(b"d"*64, encoded(result))
        scores = result["followup_agreement"]
        self.assertEqual((scores["known"], scores["unknown"]), (5, 1))
        self.assertEqual(scores["paired"], dict(pairs=5, both=2, unaided_only=0, assisted_only=1, neither=2))
        for role, correct, joint in (("unaided", 2, 1), ("assisted", 3, 2)):
            self.assertEqual(scores[role]["over_known"], dict(numerator=correct, denominator=5, value=correct/5))
            self.assertEqual(scores[role]["over_registered"], dict(numerator=correct, denominator=6, value=correct/6))
            self.assertEqual(scores[role]["with_correct_verdict"], dict(numerator=joint, denominator=5, value=joint/5))
        self.assertEqual([q["unaided"]["followup_match"] for q in result["questions"]],
                         [True, False, True, False, None, False])
        self.assertEqual([q["assisted"]["followup_match"] for q in result["questions"]],
                         [True, True, True, False, None, False])
        self.assertEqual(scores["paired_times"]["pairs"], 2)
        self.assertEqual(scores["paired_times"]["assisted_minus_unaided_ns"], "-200")

        # Preserving both reviewer identities and sessions is insufficient
        # if the evaluator substitutes another answer file after the fact.
        revised = self.rubric()
        revised["questions"][0]["acceptable_followups"] = ["more_observations"]
        replacement = self.write_rubric(revised)
        self.compare(left, right, 2)  # New file, old external digest.
        self.bound[-1] = replacement[-1]
        self.compare(left, right, 2)  # Correct digest, different assignment.
        other = dict(self.plan, followup_rubric_sha256=replacement[-1])
        self.assignment.write_bytes(encoded(other))
        self.bound[2] = pin(self.assignment)
        self.compare(left, right, 2)  # Valid new assignment, old signatures.
        self.compare(None, None, 1)
        self.assignment.write_bytes(encoded(dict(schema="kn.claim_review_assignment.v1",
                                                 unaided=self.plan["unaided"], assisted=self.plan["assisted"])))
        self.bound = ["--assignment", self.assignment, pin(self.assignment)]
        self.compare(left, right, 2)
        self.bound.extend(replacement)
        self.compare(None, None, 2)  # Cannot add a rubric to a legacy assignment.

    def test_followup_missing_reviews(self):
        options = self.write_rubric(self.rubric())
        self.flags.extend(options)
        self.assign()
        left = self.collect("unaided", b"C F\nS\nA M\nQ\n", 1)
        right = self.collect("assisted", b"A N\nA R\nA N\nB N\nB F\nB F\n")
        self.bound.extend(options)
        report = self.compare(left, right, 1)
        grades = report["followup_agreement"]
        self.assertEqual(grades["paired"], dict(pairs=2, both=1, unaided_only=1, assisted_only=0, neither=0))
        self.assertEqual(grades["unaided"]["over_known"], dict(numerator=2, denominator=5, value=2/5))
        self.assertEqual(grades["unaided"]["with_correct_verdict"]["numerator"], 1)
        self.assertEqual(grades["assisted"]["over_known"]["numerator"], 4)
        self.assertEqual(grades["paired_times"]["assisted_minus_unaided_ns"], "-50")
        self.assertEqual([q["unaided"]["followup_match"] for q in report["questions"]],
                         [True, None, True, None, None, None])
        missing = self.compare(None, right, 1)["followup_agreement"]
        self.assertEqual(missing["paired"]["pairs"], 0)
        self.assertEqual(missing["unaided"]["over_known"], dict(numerator=0, denominator=5, value=0))
        self.assertEqual(missing["assisted"]["over_registered"]["numerator"], 4)
        self.assertIsNone(missing["paired_times"]["assisted_minus_unaided_ns"])

    def test_followup_unknown(self):
        options = self.write_rubric(self.rubric([None]*6))
        self.flags.extend(options)
        self.assign()
        self.bound.extend(options)
        report = self.compare(None, None, 1)
        scores = report["followup_agreement"]
        self.assertEqual((scores["known"], scores["unknown"], scores["known_with_verdict"]), (0, 6, 0))
        for role in ROLES:
            for metric in ("over_known", "with_correct_verdict"):
                self.assertEqual(scores[role][metric], dict(numerator=0, denominator=0, value=None))
            self.assertEqual(scores[role]["over_registered"], dict(numerator=0, denominator=6, value=0))

    def test_invalid_followup_rubrics(self):
        def reject(flags):
            self.call("assign", *self.base, *self.flags, *flags, "--out", self.assignment.parent, code=2)
            self.assertFalse(self.assignment.parent.exists())

        for mutation in (lambda r: r.update(schema="other"), lambda r: r.update(archive_sha256="0"*64),
                         lambda r: r.update(followup_nonce="0"*64), lambda r: r.pop("followup_nonce"),
                         lambda r: r["questions"].pop(), lambda r: r["questions"].reverse(),
                         lambda r: r["questions"][0].update(case=True),
                         lambda r: r["questions"][0].update(note="private"),
                         lambda r: r["questions"][1].update(case=1)):
            data = self.rubric()
            mutation(data)
            reject(self.write_rubric(data))
        for invalid in ([], "none", ["none", "none"], ["N"], [False], [["none"]], ["seek_counterevidence\n"]):
            data = self.rubric()
            data["questions"][0]["acceptable_followups"] = invalid
            reject(self.write_rubric(data))
        opts = self.write_rubric(self.rubric())
        reject(opts*2)
        reject([*opts[:2], "0"*64])
        raw = opts[1].read_bytes()
        for malformed in (raw.replace(b'"case":1', b'"case":1,"case":1'), raw + b" "*(32 << 10)):
            opts[1].write_bytes(malformed)
            reject([*opts[:2], pin(opts[1])])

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
        self.prepare_decision([None, ["more_observations"], None])
        self.seal_decision(code=1)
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

        # A follow-up can have a reference even if the initial claim does not.
        self.root = self.root / "followup"
        self.root.mkdir()
        self.assignment = self.root / "pair" / "assignment.knclaims"
        # Only the second registered question has an available original.
        options = self.write_rubric(self.rubric([["none"], ["more_observations"], ["none"]]))
        self.flags.extend(options)
        self.assign(1)
        left = self.collect("unaided", b"C M\n", 1)
        right = self.collect("assisted", b"A M\n", 1)
        self.bound.extend(options)
        result = self.compare(left, right, 1)
        scores = result["followup_agreement"]
        for role in ("unaided", "assisted"):
            self.assertEqual([q[role]["followup_match"] for q in result["questions"]], [None, True, None])
        self.assertEqual(scores["paired"]["both"], 1)
        self.assertEqual(scores["known_with_verdict"], 0)
        self.assertEqual(scores["assisted"]["over_known"], dict(numerator=1, denominator=3, value=1/3))
        self.assertIsNone(scores["assisted"]["with_correct_verdict"]["value"])

        self.root = self.root / "isolated"
        self.root.mkdir()
        self.assignment = self.root / "pair" / "assignment.knclaims"
        self.issue(1)
        self.bound.extend(options)
        packet = json.loads(self.packets["unaided"].read_bytes())
        self.assertEqual([s["case"] for s in packet["review_displays"]], [2])
        report, _ = self.call("respond", *self.isolated_options("unaided"), text=b"C M\n", code=1)
        self.assertEqual((report["registered"], report["eligible"], report["timed"]), (3, 1, 1))
        result = self.compare(self.root / "unaided" / "review-01.knclaims", None, 1)
        self.assertEqual(result["followup_agreement"]["unaided"]["over_registered"]["numerator"], 1)
        review = self.root / "unaided" / "review-01.knclaims"
        self.call(*self.investigation_args("unaided", review, "follow"), text=b"A observed\n")
        action = self.root / "follow" / "investigation-01.knclaims"
        self.bound.extend(self.investigation_pair(action, None))
        result = self.compare(review, None, 1)
        score = result["investigation_outcomes"]["unaided"]
        self.assertIsNone(score["correct_over_known_requested"]["value"])
        self.assertEqual(score["final_correct_over_registered"], dict(numerator=0, denominator=3, value=0))
        self.assertEqual(score["states"], dict(no_review=2, reassessed=1))
        self.bound = self.bound[:3]  # The evaluator issues a supplement without grading inputs.
        opts, rows = self.issue_observations("unaided", review, 1)
        self.assertEqual(rows, [dict(case=2, review_measurement=None)])
        args = self.investigation_args("unaided", review, "unavailable")
        report, display = self.call(*args, *opts, text=b"C ? no second observer\n")
        self.assertIn(b"No qualified measurement", display)
        record = self.root / "unavailable" / "investigation-01.knclaims"
        self.assertEqual(report["investigation_sha256"], pin(record))
        self.bound.extend([*options, "--check-observations", *self.investigation_pair(record, None)])
        result = self.compare(review, None, 1)
        checks = result["investigation_outcomes"]["unaided"]["observation_checks"]
        self.assertEqual(checks["states"], dict(no_review=2, unavailable=1))
        self.assertIsNone(checks["matched_over_available"]["value"])
        self.assertEqual(checks["matched_over_requested"]["denominator"], 1)
        self.assertEqual(checks["matched_and_correct_over_registered"]["denominator"], 3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("exe", "probe"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    args.exe, args.probe = args.exe.resolve(strict=True), args.probe.resolve(strict=True)
    Pair.args = args
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Pair)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
