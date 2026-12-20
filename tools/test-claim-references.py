"""Test frozen mixed references on owned Windows waits, I/O, mutex captures and local signed trials."""
import argparse
import base64
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
CLI = HERE / "compare-claim-references.py"
WAIT = runpy.run_path(str(HERE / "test-wait-claim-references.py"))
IO = runpy.run_path(str(HERE / "test-io-claim-references.py"))
WCT = runpy.run_path(str(HERE / "test-wct-claim-references.py"))
PY, sha, pin, encoded, inspect = (WAIT[k] for k in ("PY", "sha", "pin", "encoded", "inspect"))
YES, NO, UNKNOWN = "supported", "refuted", "unknown"

# Simulate a lost writer only after the plan and originals have been published.
INTERRUPT = """
import os, runpy, sys
sys.argv = sys.argv[1:]
app = runpy.run_path(sys.argv[0])
cohort = app["cohort"]
publish_file = cohort.publish_file
def interrupt(inputs, path, protection, raw):
    if path.name == "references.knclaims":
        os._exit(87)
    return publish_file(inputs, path, protection, raw)
cohort.publish_file = interrupt
raise SystemExit(app["model"].main(app["references"].FAMILY, app["execute"]))
"""


def run(tool, *args, code=0):
    proc = subprocess.run([*PY, tool, *args], capture_output=True, input=b"ignore", timeout=90)
    if (proc.returncode, proc.stderr) != (code, b""):
        raise AssertionError((tool.name, args[0], proc.returncode, proc.stderr[-240:], proc.stdout[:110]))
    return json.loads(proc.stdout), proc.stdout


class References(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.collector = pin(cls.args.exe)
        cls.journal = IO["capture"](cls.args.exe)
        cls.event = IO["capture"](cls.args.exe, terminal="event", selected=0)
        with tempfile.TemporaryDirectory() as folder:
            cls.capture = WCT["acquire"](cls.args.exe, Path(folder), "one-way")
        cls.primary = WCT["decode"](json.loads(cls.capture)["wct"])
        if cls.collector != pin(cls.args.exe):
            raise AssertionError("collector changed during acquisition")

    def setUp(self):
        self.owner = WAIT["References"]()
        self.addCleanup(self.owner.doCleanups)
        self.owner.args = self.args
        self.owner.setUp()
        self.root, self.s = self.owner.root, self.owner.signed
        self.f = self.s.f
        self.out = self.root / "통합 참조"
        self.archive = self.out / "references.knclaims"
        self.plan = self.out / "plan.json"
        self.inputs = []
        self.cases = self.owner.cases

    def call(self, *args, code=0):
        result, raw = run(CLI, *args, code=code)
        if code == 2:
            self.assertEqual(result, dict(schema="kn.claim_references_error.v1", outcome="unavailable"))
        else:
            self.assertTrue(inspect("renamed.txt", raw))
            for private in (b"base64", b"name_utf16le", b"actor_transcripts", b"controller.pem", b"watched.txt"):
                self.assertNotIn(private, raw)
        return result

    def add(self, flag, raw):
        path = self.root / (sha(raw) + ".original")
        path.write_bytes(raw)
        self.inputs.extend([flag, path, sha(raw)])

    def io(self, raw, generation=1, claim=IO["SUCCESS"], reference=UNKNOWN, budget=128):
        self.s.raw[sha(raw)] = raw
        self.cases.append(dict(family="io", source_sha256=sha(raw), claim=claim, generation=generation,
                               reference=reference, basis="Controlled test.", max_lines=budget, completion_port=False))

    def wct(self, claim=WCT["PRIMARY"]):
        self.s.raw[sha(self.primary)] = self.primary
        self.cases.append(dict(family="wct", source_sha256=sha(self.primary), claim=claim, reference=UNKNOWN,
                               basis="Controlled test.", max_views=16, mutex_slot=None, policy="kn.wait_process_claim_policy.v1"))

    def mixed(self, arms):
        source = self.owner.wait()
        self.owner.case(source, 0, WAIT["SELECTED"])
        self.io(self.journal)
        self.wct()
        self.io(self.journal, claim=IO["ABORT"])
        self.owner.case(source, 1, WAIT["CONSUMED"])
        self.io(self.journal, generation=2)
        self.add("--source", self.journal)
        self.add("--wct-capture", self.capture)
        self.inputs.extend(["--collector-sha256", self.collector])
        self.options(arms)

    def options(self, arms=("A",)):
        self.owner.plan(arms)
        if self.owner.bindings:
            self.owner.collect(1)
            self.inputs.extend(["--wait-archive", self.owner.archive, pin(self.owner.archive), pin(self.owner.manifest)])
        self.prepare = ["prepare", *self.s.common()[:4], "--plan", self.f.path, "--nonce", self.s.challenge,
                        "--out", self.out, *self.inputs]

    def freeze(self, code=0):
        result = self.call(*self.prepare, code=code)
        self.assertEqual(pin(self.archive), result["archive_sha256"])
        self.assertEqual(self.plan.read_bytes(), self.f.path.read_bytes())
        retained = {p.stem: p.read_bytes() for p in self.out.glob("*.source")}
        self.assertEqual(retained, {q["source_sha256"]: self.s.raw[q["source_sha256"]]
                                    for q in result["sources"] if q["retained"]})
        for file in self.out.iterdir():
            WAIT["LAB"]["PRIVACY"]["acl"](file, WAIT["LAB"]["owner_sid"]())
            self.assertTrue(inspect("renamed.txt", file.read_bytes()))
        decisions = sha(encoded([result["sources"], result["questions"]]))
        self.assertEqual(decisions, result["decisions_sha256"])
        self.s.challenge = sha(encoded(["kn.claim_references_challenge.v1", pin(self.archive), decisions]))
        self.assertEqual(result["challenge"], self.s.challenge)
        self.flags = ["--archive", self.archive, "--archive-sha256", pin(self.archive)]
        self.nonce = self.prepare[self.prepare.index("--nonce")+1]
        self.assertEqual(result, self.call("replay", *self.s.common(), *self.flags, "--nonce", self.nonce, code=code))
        self.f.path, self.f.records = self.plan, self.out
        return result

    def join(self, code=0, registration=0, trials=None):
        self.s.register(code=registration)
        slots = [(i+1, j+1) for j in range(len(self.f.labels)) for i in range(len(self.cases))]
        for i, j in slots if trials is None else trials:
            self.s.invoke("run", *self.s.approval(i, j), code=(0, 1))
        signed = self.s.snapshot(code=int(trials is not None and len(trials) < len(slots)))
        for file in self.out.iterdir():
            if file != self.archive:
                file.unlink()
        self.check = ["adjudicate", *self.s.common(), *self.flags, *self.s.replay_options()]
        result = self.call(*self.check, code=code)
        self.assertEqual(result["execution"], signed)
        self.assertEqual(result, self.call(*self.check, code=code))
        return result

    def test_split_adjudication(self):
        self.check_split_adjudication(grouped=False)

    def test_corpus_adjudication(self):
        self.check_split_adjudication(grouped=True)

    def check_split_adjudication(self, *, grouped):
        self.mixed(("A",))
        self.freeze()
        split = self.s.screen(grouped=grouped)
        if grouped:
            self.assertEqual(split["evaluation_independence_groups"], 1)
            self.assertEqual(split["evaluation_sample_families"], 3)
        joined = self.join(code=1, trials=[(1, 1)])
        execution = joined["execution"]
        self.call(*self.check, "--group-results", "--group-results", code=2)
        if grouped:
            summary = self.call(*self.check, "--group-results", code=1)
            self.assertEqual(summary["claim_group_reference"], "independent_reference")
            self.assertEqual(summary["archive_sha256"], pin(self.archive))
            self.assertEqual(summary["claim_report_sha256"], sha(encoded(joined)))
            self.assertFalse(summary["complete"])
            view = summary["claim_independence_groups"]
            self.assertEqual(view["fully_known"]["numerator"], 1)
            member, = view["groups"]
            self.assertEqual((member["known"], member["distinct_sources"]), (6, 3))
            self.assertEqual((member["arms"][0]["verified"], member["arms"][0]["missing_choice"]), (1, 5))
            self.assertEqual(view["scores"][0]["fully_verified"]["numerator"], 0)
            registered = self.s.invoke("replay", *self.s.replay_options(), "--group-results", code=1)
            self.assertEqual(registered["claim_independence_groups"]["fully_known"]["numerator"], 0)
        else:
            self.call(*self.check, "--group-results", code=2)
        self.assertEqual(execution["split"], split)
        self.assertEqual(execution["confirmed_brokers"]["denominator"], 6)
        capture = self.root / "retained-wct.json"
        capture.write_bytes(self.capture)
        common, package = self.s.common(), self.s.replay_options()
        for tool, options in (
            (CLI, [*common, *self.flags]),
            (IO["CLI"], common),
            (WAIT["CLI"], [*self.owner.check, *common[2:]]),
            (WCT["CLI"], [*common, "--capture", capture, pin(capture), "--collector-sha256", self.collector]),
        ):
            result, _ = run(tool, "adjudicate", *options, *package, code=1)
            self.assertEqual(result["execution"], execution)
            start = options.index("--development-plan")
            rejected = [[], [*self.s.screening[:-1], "0"*64]]
            if grouped:
                rejected.append(self.s.screening[:3] + self.s.screening[-2:])
            for invalid in rejected:
                changed = options[:start] + invalid + options[start+len(self.s.screening):]
                failed, _ = run(tool, "adjudicate", *changed, *package, code=2)
                self.assertEqual(failed["outcome"], "unavailable")

    def test_paired(self):
        self.mixed(("A", "B"))
        frozen = self.freeze()
        self.assertEqual([q["independent_reference"] for q in frozen["questions"]], [YES]*3 + [NO]*3)
        result = self.join()
        self.assertTrue(result["complete"])
        all_scores = result["overall"]
        self.assertEqual(all_scores["positive_exclusions"], {})
        self.assertEqual(result["decisions_sha256"], frozen["decisions_sha256"])
        for key, extra in (("questions", "matches_independent"), ("sources", "registration")):
            self.assertEqual([{k: v for k, v in row.items() if k != extra} for row in result[key]], frozen[key])
        self.assertEqual((all_scores["claims"], all_scores["distinct_sources"]), (6, 3))
        self.assertEqual([s["unknown"] for s in result["execution"]["scores"]], [6, 6])
        self.assertEqual(all_scores["paired_correct"], dict(both=0, first_only=3, second_only=3, neither=0, unknown=0))
        self.assertEqual(all_scores["paired_verified"], all_scores["paired_correct"])
        self.assertEqual(all_scores["paired_fully_verified_sources"],
                         dict(both=0, first_only=1, second_only=0, neither=2, unknown=0))
        for i, score in enumerate(all_scores["independent_scores"]):
            self.assertEqual(score["verified_over_registered"], dict(numerator=3, denominator=6, value=0.5))
            self.assertEqual(score["confirmed_verified_over_registered"], score["verified_over_registered"])
            self.assertEqual(score["fully_verified_sources"]["numerator"], 1-i)
        # Each original adjudicator sees only its own slice of the same snapshot.
        for family, reader, name, flags in (
            ("wait", WAIT, "owner", [*self.owner.check, *self.s.common()[2:]]),
            ("io", IO, "terminal", self.s.common()),
            ("wct", WCT, "actor", [*self.s.common(), "--collector-sha256", self.collector, "--capture",
                                   self.root / (sha(self.capture) + ".original"), sha(self.capture)]),
        ):
            separate, _ = run(reader["CLI"], "adjudicate", *flags, *self.s.replay_options(), code=1)
            rows = [r for r in result["questions"] if r["family"] == family]
            group = result["by_family"][family]
            self.assertEqual(group["claims"], len(rows))
            for r in rows:
                other = separate["questions"][r["case"]-1]
                self.assertEqual(r["independent_reference"], other[name + "_reference"])
                self.assertEqual(r["independent_evidence_id"], other[name + "_evidence_id"])
            for a, b in zip(group["independent_scores"], separate[name + "_scores"], strict=True):
                self.assertEqual(a["known_correct_yield"], b["known_correct_yield"])
                self.assertEqual(a["registered"], len(rows))

    def test_real(self):
        if not self.args.worker:
            self.skipTest("provide the optional local inference files")
        self.mixed(("real",))
        self.freeze()
        result = self.join()
        attempts = [q["attempts"][0] for q in result["execution"]["questions"]]
        choices = "".join(t["choice"] for t in attempts)
        correct = [a == b for a, b in zip(choices, "AAABBB", strict=True)]
        verified = [ok and t["status"] == "verified" for ok, t in zip(correct, attempts, strict=True)]
        score, = result["overall"]["independent_scores"]
        self.assertEqual(score["confirmed_verified_over_registered"]["numerator"], sum(verified))
        self.assertEqual(score["known_correct_yield"]["numerator"], sum(correct))
        self.assertIsNone(result["overall"]["paired_verified"])
        full = sum(all(verified[i] for i in subset) for subset in ((0, 4), (1, 3, 5), (2,)))
        self.assertEqual(score["fully_verified_sources"]["numerator"], full)
        print("Mixed references", choices, sum(correct), "/ 6 correct,", sum(verified), "verified,", full, "/ 3 sources")

    def test_missing_at_registration(self):
        self.io(self.journal)
        self.wct()
        self.add("--source", self.journal)
        self.add("--wct-capture", self.capture)
        self.inputs.extend(["--collector-sha256", self.collector])
        self.options()
        self.freeze()
        (self.out / (sha(self.journal) + ".source")).unlink()
        result = self.join(code=1, registration=1, trials=[(2, 1)])
        self.assertEqual([s["registration"] for s in result["sources"]], ["missing_at_registration", "matched"])
        score, = result["overall"]["independent_scores"]
        self.assertEqual(score["statuses"], dict(source_missing=1, verified=1))
        self.assertEqual(score["positive_recall"], dict(numerator=1, denominator=2, value=0.5))
        self.assertEqual(score["observed_positive_recall"], dict(numerator=1, denominator=1, value=1))
        self.assertEqual(result["overall"]["positive_exclusions"], {"source_missing": 1})
        self.assertEqual(result["by_family"]["io"]["positive_exclusions"], {"source_missing": 1})
        self.assertEqual(score["confirmed_verified_over_registered"], score["positive_recall"])

    def test_no_late_credit(self):
        self.io(self.journal, reference=YES)
        self.io(self.event, claim=IO["ABORT"], reference=YES)
        self.wct()
        self.add("--source", self.event)
        self.options(("A", "B"))
        frozen = self.freeze(1)
        self.assertEqual(frozen["adjudicated_claims"]["numerator"], 0)
        (self.out / (sha(self.journal) + ".source")).write_bytes(self.journal)
        result = self.join(code=1, registration=1, trials=[(1, 1)])
        self.assertEqual([s["registration"] for s in result["sources"]], ["registration_only", "matched", "missing_in_both"])
        self.assertEqual(result["execution"]["scores"][0]["verified_correct_yield"]["numerator"], 1)
        self.assertEqual(result["overall"]["paired_verified"]["unknown"], 3)
        self.assertEqual(result["overall"]["paired_fully_verified_sources"]["unknown"], 3)
        for score in result["overall"]["independent_scores"]:
            self.assertIsNone(score["known_answer_accuracy"]["value"])
            self.assertEqual(score["confirmed_verified_over_registered"], dict(numerator=0, denominator=3, value=0))

    def test_conflicts_and_deferral(self):
        changed = IO["changed"](self.journal)
        self.io(changed, reference=NO)
        self.io(changed, generation=2, claim=IO["ABORT"], budget=0)
        self.wct(WCT["RECIPROCAL"])
        self.add("--source", changed)
        self.add("--wct-capture", self.capture)
        self.inputs.extend(["--collector-sha256", self.collector])
        self.options()
        result = self.freeze(1)
        self.assertEqual((result["submitted_conflicts"], result["native_conflicts"]), (1, 1))
        self.assertEqual([q["independent_reference"] for q in result["questions"]], [YES, YES, NO])
        self.assertEqual(result["questions"][1]["frozen_replay"], "deferred")
        self.assertIsNone(result["questions"][2]["native_conflict"])
        result = self.join(code=1, trials=[])
        score, = result["overall"]["independent_scores"]
        self.assertEqual(score["positive_recall"]["denominator"], 2)
        self.assertEqual(score["observed_positive_recall"]["denominator"], 1)
        self.assertEqual(result["overall"]["positive_exclusions"], {"deferred": 1})
        self.assertEqual(score["verified_over_registered"], dict(numerator=0, denominator=3, value=0))

    def test_pins_and_substitution(self):
        self.io(self.journal)
        self.add("--source", self.journal)
        self.options()
        frozen = self.freeze()
        alternate = self.root / "다른 참조"
        other = self.prepare.copy()
        other[other.index("--nonce")+1] = "a"*64
        other[other.index("--out")+1] = alternate
        rival = self.call(*other)
        self.assertEqual(frozen["decisions_sha256"], rival["decisions_sha256"])
        self.assertNotEqual(frozen["challenge"], rival["challenge"])
        self.call("replay", *self.s.common(), *self.flags, code=2)
        self.call("replay", *self.s.common(), *self.flags, "--nonce", "a"*64, code=2)
        self.join()
        for i, flag in enumerate(self.check):
            if str(flag).endswith("-sha256") or flag == "--challenge":
                altered = self.check.copy()
                altered[i+1] = "0"*64
                self.call(*altered, code=2)
        substitute = self.check.copy()
        for flag, replacement in (("--archive", alternate / self.archive.name),
                                  ("--archive-sha256", rival["archive_sha256"]), ("--challenge", rival["challenge"])):
            substitute[substitute.index(flag)+1] = replacement
            self.call(*substitute, code=2)
        package = json.loads(self.f.package.read_bytes())
        package["body"]["trials"][0]["returned"] = None
        self.f.package.write_bytes(encoded(package))
        self.call(*self.check[:-1], pin(self.f.package), code=2)

    def test_bad_inputs(self):
        self.mixed(("A",))
        for extra in (self.inputs[:3], self.inputs[3:6], ["--nonce", "a"*64], ["--source", self.owner.archive, "0"*64]):
            self.call(*self.prepare, *extra, code=2)
        for index in (self.prepare.index("--nonce")+1, self.prepare.index("--collector-sha256")+1, -1, -2):
            altered = self.prepare.copy()
            altered[index] = "0"*64
            self.call(*altered, code=2)
        self.assertFalse(self.out.exists())
        self.freeze()
        before = {p.name: pin(p) for p in self.out.iterdir()}
        self.call(*self.prepare, code=2)
        self.assertEqual(before, {p.name: pin(p) for p in self.out.iterdir()})
        body = json.loads(self.archive.read_bytes())
        for key, value in (("collector_sha256", None), ("captures_base64", []), ("nonce", "0"*64),
                           ("source_base64", {sha(self.journal): base64.b64encode(self.event).decode()}),
                           ("decisions", []), ("wait", None)):
            self.archive.write_bytes(encoded(dict(body, **{key: value})))
            self.call("replay", *self.s.common(), "--nonce", self.nonce, *self.flags[:-1], pin(self.archive), code=2)

    def test_maximum_roster(self):
        for i in range(64):
            self.io(f"Absent journal {i}".encode())
        self.options(("A", "B"))
        result = self.freeze(1)
        self.assertEqual(result["retained_sources"], dict(numerator=0, denominator=64, value=0))
        result = self.join(code=1, registration=1, trials=[])
        self.assertEqual(result["overall"]["paired_verified"]["unknown"], 64)
        self.assertEqual(result["overall"]["paired_fully_verified_sources"]["unknown"], 64)
        self.assertEqual(result["execution"]["confirmed_brokers"], dict(numerator=0, denominator=128, value=0))
        self.assertEqual(result["overall"], result["by_family"]["io"])
        plan = self.root / "oversize.json"
        self.io(b"Extra journal")
        plan.write_bytes(encoded(self.f.plan))
        altered = self.prepare.copy()
        altered[altered.index("--plan")+1] = plan
        altered[altered.index("--plan-sha256")+1] = pin(plan)
        altered[altered.index("--out")+1] = self.root / "extra"
        self.call(*altered, code=2)
        self.assertFalse((self.root / "extra").exists())

    def test_loose_originals(self):
        wait = self.owner.wait()
        self.owner.case(wait, 0, WAIT["SELECTED"], YES)
        self.owner.bindings.clear()
        self.wct()
        self.add("--source", self.s.raw[wait])
        self.add("--source", self.primary)
        self.options()
        result = self.freeze(1)
        self.assertEqual([q["frozen_verdict"] for q in result["questions"]], [YES, YES])
        self.assertEqual([q["independent_reference"] for q in result["questions"]], [UNKNOWN, UNKNOWN])
        self.assertEqual(result["adjudicated_claims"], dict(numerator=0, denominator=2, value=0))
        self.assertTrue(all(s["retained"] and not s["scope_qualified"] for s in result["sources"]))

    def test_interrupted_publication(self):
        self.io(self.journal)
        self.add("--source", self.journal)
        self.options()
        proc = subprocess.run([*PY, "-c", INTERRUPT, CLI, *self.prepare], capture_output=True, timeout=60)
        self.assertEqual((proc.returncode, proc.stderr, proc.stdout), (87, b"", b""))
        self.assertEqual({p.name for p in self.out.iterdir()}, {"plan.json", sha(self.journal) + ".source"})
        self.call(*self.prepare, code=2)
        self.assertFalse(self.archive.exists())
        with tempfile.TemporaryFile() as sink:
            proc = subprocess.run([*PY, CLI, *self.prepare], stdout=sink, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual((proc.returncode, proc.stderr, sink.tell()), (3, b"", 0))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "probe", "worker", "model"):
        parser.add_argument("--" + name, type=Path, required=name in ("exe", "probe"))
    parser.add_argument("--worker-sha256")
    args = parser.parse_args()
    if len({bool(args.worker), bool(args.model), bool(args.worker_sha256)}) != 1:
        parser.error("provide --worker, --worker-sha256 and --model together")
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.resolve(strict=True))
    References.args = args
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(References)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
