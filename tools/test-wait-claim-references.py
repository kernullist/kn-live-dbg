"""Test owner adjudication on real Windows lab waits and signed offline choices."""
import argparse
import base64
import copy
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import threading
import unittest


HERE = Path(__file__).resolve().parent
CLI = HERE / "wait-claim-references.py"
LAB = runpy.run_path(str(HERE / "test-wait-lab-operation.py"))
EXECUTION = runpy.run_path(str(HERE / "test-claim-execution.py"))
PY, sha, pin, encoded, inspect = (EXECUTION[k] for k in ("PY", "sha", "pin", "encoded", "inspect"))
YES, NO, UNKNOWN = "supported", "refuted", "unknown"
SELECTED, CONSUMED, SUCCESS = "slot_selected_by_wait", "wait_consumed_signal_or_permit", "wait_satisfied"

# Interrupt at actual file publication rather than sleeping until a guessed point.
PUBLISH = """
import os, runpy, sys
sys.argv = sys.argv[1:]
app = runpy.run_path(sys.argv[0])
original = app["publish"]
def publish(inputs, path, protection, raw):
    if path.name == "references.knclaims":
        os.write(2, b"ready\\n")
        if sys.stdin.buffer.read(1) != b"!":
            os._exit(87)
    return original(inputs, path, protection, raw)
app["collect"].__globals__["publish"] = publish
raise SystemExit(app["model"].main(app["references"].FAMILY, app["execute"]))
"""


class References(unittest.TestCase):
    def setUp(self):
        self.lab = LAB["Operations"]()
        self.addCleanup(self.lab.doCleanups)
        self.lab.exe, self.lab.digest = self.args.exe, pin(self.args.exe)
        self.lab.setUp()
        self.signed = EXECUTION["Recorded"]()
        self.addCleanup(self.signed.doCleanups)
        self.signed.args, self.signed.raw = self.args, {}
        self.signed.setUp()
        self.fixture = self.signed.f
        self.root = self.lab.folder
        self.manifest = self.root / "등록.json"
        self.out = self.root / "참조"
        self.archive = self.out / "references.knclaims"
        self.bindings, self.cases = [], []

    def wait(self, mode="any", slots=("auto:1", "sem:2:4"), stop=None, signal=None):
        prepared = self.lab.prepare(mode, slots, 4000 if signal is not None else 0, signal)
        if stop:
            self.lab.call("run", *self.lab.dispatch, fault=(stop, "exit"), code=87)
            result = self.lab.call("status", *self.lab.operation, code=1)
        else:
            result = self.lab.call("run", *self.lab.dispatch)
            self.assertTrue(result["effect_verified"])
        return self.bind(prepared)

    def bind(self, prepared=None):
        paths = [path for path in self.lab.paths if path.exists()]
        last = json.loads(paths[-1].read_bytes())
        raw = base64.b64decode(json.loads(paths[min(4, len(paths)-1)].read_bytes())["payload"]["journal_base64"])
        self.signed.raw[sha(raw)] = raw
        row = dict(operation=last["scope"]["operation"], request_sha256=pin(paths[0]), head_sha256=pin(paths[-1]),
                   journal_sha256=sha(raw))
        if prepared:
            self.assertEqual(row["request_sha256"], prepared["request_sha256"])
        self.bindings.append(row)
        return sha(raw)

    def case(self, source, slot, claim, submitted=UNKNOWN, budget=32):
        self.cases.append(dict(family="wait", source_sha256=source, slot=slot, max_lines=budget, claim=claim,
                               reference=submitted, basis="Separate test declaration."))

    def plan(self, labels=("A",)):
        self.signed.configure(labels, ())
        self.fixture.plan["cases"] = self.cases
        self.fixture.freeze()
        self.manifest.write_bytes(encoded(dict(schema="kn.wait_reference_manifest.v1",
                                               plan_sha256=self.fixture.plan_pin, bindings=self.bindings)))
        self.roster = ["--manifest-sha256", pin(self.manifest)]
        self.prepare = ["collect", *self.roster, "--plan", self.fixture.path, "--manifest", self.manifest,
                        "--store", self.lab.store, "--out", self.out]

    def call(self, *args, code=0):
        proc = subprocess.run([*PY, CLI, *args], capture_output=True, timeout=60)
        self.assertEqual((proc.returncode, proc.stderr), (code, b""), (args[0], proc.stderr[-200:], proc.stdout[:110]))
        result = json.loads(proc.stdout)
        if code == 2:
            self.assertEqual(result, dict(schema="kn.wait_reference_error.v1", outcome="unavailable"))
        else:
            self.assertTrue(inspect("renamed.txt", proc.stdout))
        return result

    def hashes(self):
        return {p.name: pin(p) for p in self.lab.store.iterdir()}

    def collect(self, code=0):
        before = self.hashes()
        report = self.call(*self.prepare, code=code)
        self.assertEqual(before, self.hashes())
        self.check = [*self.roster, "--archive", self.archive, "--archive-sha256", pin(self.archive)]
        self.assertEqual(report["archive_sha256"], pin(self.archive))
        self.assertEqual(report, self.call("replay", *self.check, code=code))
        self.assertTrue(inspect("renamed.txt", self.manifest.read_bytes()))
        for path in self.out.iterdir():
            LAB["PRIVACY"]["acl"](path, LAB["owner_sid"]())
            self.assertTrue(inspect("renamed.txt", path.read_bytes()))
            if path.suffix == ".source":
                self.assertEqual(path.read_bytes(), self.signed.raw[path.stem])
        envelope = json.loads(self.archive.read_bytes())
        self.assertEqual(base64.b64decode(envelope["plan_base64"]), self.fixture.path.read_bytes())
        self.assertEqual(base64.b64decode(envelope["manifest_base64"]), self.manifest.read_bytes())
        for item, chain in zip(self.bindings, envelope["checkpoints_base64"], strict=True):
            for i, entry in enumerate(chain or ()):
                path = self.lab.store / f'{item["operation"]}-{i}.knlab'
                self.assertEqual(base64.b64decode(entry, validate=True), path.read_bytes())
        self.fixture.records = self.out
        return report

    def join(self, code=0, registration=0, seal=0, run=None):
        s = self.signed
        s.register(code=registration)
        for i, j in run or ():
            s.invoke("run", *s.approval(i, j), code=(0, 1))
        signed_report = s.snapshot(seal)
        # Reopen after removal of the operations, original plan, key, controller
        # store and individual source files. Only the two pinned archives remain.
        shutil.rmtree(self.lab.store)
        self.manifest.unlink()
        for file in self.out.glob("*.source"):
            file.unlink()
        self.joined = ["adjudicate", *self.check, *s.common()[2:], *s.replay_options()]
        report = self.call(*self.joined, code=code)
        self.assertEqual(report["execution"], signed_report)
        self.assertEqual(report, self.call(*self.joined, code=code))
        return report

    def test_paired(self):
        first = self.wait()
        second = self.wait("all", ("auto:1", "manual:1", "sem:3:4"))
        for question in ((first, 0, SELECTED, NO), (first, 1, CONSUMED, YES),
                         (second, 1, CONSUMED), (second, 2, SELECTED, YES)):
            self.case(*question)
        self.plan(("A", "B"))
        report = self.collect(1)
        self.assertEqual(report["submitted_conflicts"], 2)
        self.assertEqual(report["native_conflicts"], 0)
        self.assertEqual(report["operations"][0]["effect"], dict(selected=[0], consumed=[0]))
        self.assertEqual(report["operations"][1]["effect"], dict(selected=[0, 1, 2], consumed=[0, 2]))
        questions = report["questions"]
        self.assertEqual([q["owner_reference"] for q in questions], [YES, NO, NO, YES])
        self.assertEqual(len({q["owner_evidence_id"] for q in questions}), 4)
        result = self.join(1, run=[(i, j) for i in range(1, 5) for j in (1, 2)])
        self.assertEqual(result["execution"]["paired_correct"]["unknown"], 1)
        self.assertEqual(result["paired_owner_correct"], dict(first_only=2, second_only=2, both=0, neither=0, unknown=0))
        for score in result["owner_scores"]:
            self.assertEqual(score["verified_over_registered"], dict(numerator=2, denominator=4, value=0.5))
        for index, item in enumerate(self.joined[:-1]):
            if str(item).endswith("-sha256") or item == "--challenge":
                altered = self.joined.copy()
                altered[index+1] = "0"*64
                self.call(*altered, code=2)
        data = json.loads(self.fixture.package.read_bytes())
        data["body"]["trials"][0]["returned"] = None
        self.fixture.package.write_bytes(encoded(data))
        self.call(*self.joined[:-1], pin(self.fixture.package), code=2)

    def test_one_parent_input_and_independent_consumption(self):
        first = self.wait("any", ("auto:0", "sem:0:4"), signal=1)
        second = self.wait("all", ("auto:0", "manual:1", "sem:2:3"), signal=0)
        manual = self.wait("any", ("manual:0",), signal=0)
        for question in ((first, 0, SELECTED, NO), (first, 1, CONSUMED, YES),
                         (second, 0, CONSUMED, YES), (second, 1, SELECTED, YES),
                         (second, 1, CONSUMED, NO), (manual, 0, SUCCESS, YES)):
            self.case(*question)
        self.plan()
        report = self.collect(1)
        operations = report["operations"]
        self.assertEqual([op["effect"] for op in operations],
                         [dict(selected=[1], consumed=[1]), dict(selected=[0, 1, 2], consumed=[0, 2]), None])
        self.assertTrue(all(op["parent_signal"]["applied"] for op in operations))
        self.assertEqual([q["owner_reference"] for q in report["questions"]], [NO, YES, YES, YES, NO, UNKNOWN])
        self.assertEqual(operations[-1]["state"], "no_distinct_effect")
        self.assertEqual(report["native_conflicts"], 0)

    def test_no_visible_change_and_missing_witness(self):
        for source in (self.wait("any", ("manual:1", "sem:1:2")), self.wait("all", ("sem:0:2", "auto:1")),
                       self.wait(stop="engine_returned"), self.wait(stop="dispatched")):
            self.case(source, 0, SUCCESS, YES)
        self.case(self.wait(), 0, "first_snapshot_ready", YES)
        self.case("a"*64, 0, SUCCESS, YES)
        self.plan()
        report = self.collect(1)
        self.assertEqual([q["reason"] for q in report["questions"]],
                         ["no_distinct_effect", "no_distinct_effect", "missing_witness", "approval_unconfirmed",
                          "not_observable_by_owner", "outside_roster"])
        self.assertEqual(report["adjudicated_claims"], dict(numerator=0, denominator=6, value=0.0))
        result = self.join(1, registration=1, seal=1)
        self.assertIsNone(result["owner_scores"][0]["known_correct_yield"]["value"])
        self.assertEqual(result["owner_scores"][0]["unknown"], 6)
        self.assertEqual(result["owner_scores"][0]["verified_over_registered"]["denominator"], 6)

    def test_missing_attempts_and_operations(self):
        first = self.wait()
        self.case(first, 0, SUCCESS)
        self.case(first, 1, SELECTED, budget=0)
        self.case(self.wait(), 1, CONSUMED)
        for path in self.lab.paths:
            path.unlink()
        self.plan()
        report = self.collect(1)
        self.assertEqual(report["retained_operations"], dict(numerator=1, denominator=2, value=0.5))
        self.assertEqual(report["questions"][1]["native_replay"], "deferred")
        self.assertEqual(report["questions"][2]["reason"], "missing_operation")
        (self.out / (first + ".source")).unlink()
        result = self.join(1, registration=1, seal=1)
        score, = result["owner_scores"]
        self.assertEqual(score["known_correct_yield"], dict(numerator=0, denominator=2, value=0.0))
        self.assertEqual(score["statuses"], dict(source_missing=3))

    def test_against_contradictory_child(self):
        self.wait()
        self.bindings.clear()
        path, final = self.lab.paths[-2:]
        record, witness = (json.loads(p.read_bytes()) for p in (path, final))
        journal = base64.b64decode(record["payload"]["journal_base64"])
        # A controlled wrong child result with an intact offer and untouched owner probes.
        self.assertEqual(journal.count(b'"result":0,'), 1)
        changed = journal.replace(b'"result":0,', b'"result":1,')
        record["payload"].update(journal_sha256=sha(changed), journal_base64=base64.b64encode(changed).decode())
        path.write_bytes(encoded(record))
        witness["previous_sha256"] = pin(path)
        final.write_bytes(encoded(witness))
        source = self.bind()
        self.case(source, 0, SELECTED, NO)
        self.case(source, 1, CONSUMED, YES)
        self.plan()
        report = self.collect(1)
        self.assertEqual((report["native_conflicts"], report["submitted_conflicts"]), (2, 2))
        self.assertEqual(report["operations"][0]["lab_state"], "verification_failed")
        self.assertEqual([q["owner_reference"] for q in report["questions"]], [YES, NO])
        result = self.join(1, run=[(1, 1), (2, 1)])
        score, = result["owner_scores"]
        self.assertEqual(score["known_correct_yield"]["numerator"], 1)
        self.assertEqual(score["verified_correct_yield"]["numerator"], 0)
        self.assertEqual(result["execution"]["scores"][0]["verified_correct_yield"]["numerator"], 1)

    def test_owner_rule_against_windows(self):
        # Use the real wait return as the oracle. The effect reader receives
        # only the initial conditions and the results of separate final probes.
        import ctypes as c
        from ctypes import wintypes as w
        from itertools import product
        from wait_claim_references import effect

        native = runpy.run_path(str(HERE / "test-wait-objects.py"))
        wait = native["api"]("WaitForMultipleObjects", w.DWORD, w.DWORD, c.POINTER(w.HANDLE), w.BOOL, w.DWORD)
        choices = ("manual:0", "manual:1", "auto:0", "auto:1", "sem:0:2", "sem:1:2", "sem:2:2")
        total = visible = 0
        for slots in product(choices, repeat=3):
            for mode in ("any", "all"):
                handles = []
                try:
                    for spec in slots:
                        kind, count, *_ = spec.split(":")
                        if kind == "sem":
                            h = native["semaphore"](None, int(count), 2, None)
                        else:
                            h = native["event"](None, kind == "manual", int(count), None)
                        self.assertTrue(h)
                        handles.append(h)
                    result = wait(3, (w.HANDLE * 3)(*handles), mode == "all", 0)
                    self.assertIn(result, (0, 1, 2, 258))
                    samples = []
                    for h, spec in zip(handles, slots):
                        row = []
                        for _ in range(3 if spec.startswith("sem") else 2):
                            row.append(native["single"](h, 0))
                            self.assertIn(row[-1], (0, 258))
                            if row[-1] == 258:
                                break
                        samples.append(row)
                finally:
                    for h in handles:
                        self.assertTrue(native["close"](h))
                witness = dict(probe_results=samples, close_win32=[0]*6, probe_win32=[0]*3)
                state, actual = effect(dict(objects=slots, mode=mode), witness)
                selected = [] if result == 258 else [result] if mode == "any" else [0, 1, 2]
                consumed = [i for i in selected if not slots[i].startswith("manual")]
                if consumed:
                    visible += 1
                    self.assertEqual((state, actual), ("observed_decrement", dict(selected=selected, consumed=consumed)))
                else:
                    self.assertEqual((state, actual), ("no_distinct_effect", None))
                total += 1
        self.assertEqual(total, 686)
        print("Windows owner probes", visible, "observable of", total, flush=True)

    def test_owner_probes_and_cleanup(self):
        for kind in ("probe_failed", "cleanup_failed", "inconsistent_probes", "no_distinct_effect"):
            self.wait("all", ("auto:1", "sem:3:4"))
            self.bindings.pop()
            final = self.lab.paths[-1]
            witness = json.loads(final.read_bytes())
            probes = witness["payload"]
            if kind == "probe_failed":
                probes["probe_results"][1] = [0xffffffff]
                probes["probe_win32"][1] = 6
            elif kind == "cleanup_failed":
                probes["close_win32"][0] = 6
            elif kind == "inconsistent_probes":
                probes["probe_results"][1] = [0, 258]
            else:
                probes["probe_results"] = [[0, 258], [0, 0, 0, 258]]
            final.write_bytes(encoded(witness))
            self.case(self.bind(), 0, CONSUMED, YES)
        self.plan()
        report = self.collect(1)
        self.assertEqual([o["state"] for o in report["operations"]],
                         ["probe_failed", "cleanup_failed", "inconsistent_probes", "no_distinct_effect"])
        self.assertTrue(all(q["owner_reference"] == UNKNOWN and q["owner_evidence_id"] is None
                            for q in report["questions"]))

    def test_wrong_or_stale_records(self):
        self.wait()
        other = self.bindings.pop()["operation"]
        self.case(self.wait(), 0, SUCCESS)
        self.plan()
        old = self.manifest.read_bytes()
        for key in self.bindings[0]:
            data = json.loads(old)
            data["bindings"][0][key] = other if key == "operation" else "a"*64
            self.manifest.write_bytes(encoded(data))
            self.call(*self.prepare, code=2)
            self.call(*self.prepare[:2], pin(self.manifest), *self.prepare[3:], code=2)
            self.assertFalse(self.out.exists())
        self.manifest.write_bytes(old)
        self.case(self.bindings[0]["journal_sha256"], 2, CONSUMED)
        self.plan()
        self.call(*self.prepare, code=2)
        self.assertFalse(self.out.exists())
        self.cases.pop()
        self.plan()
        self.call(*self.prepare[:-1], self.lab.store / "inside", code=2)
        self.call(*self.prepare, *self.roster, code=2)
        self.collect()
        self.call(*self.prepare, code=2)
        self.assertEqual(pin(self.archive), self.check[-1])
        envelope = json.loads(self.archive.read_bytes())
        for kind in ("gap", "truncate", "torn", "foreign_scope", "repeat", "plan", "manifest", "oversize"):
            item = copy.deepcopy(envelope)
            chain = item["checkpoints_base64"][0]
            if kind == "gap":
                chain.pop(1)
            elif kind == "truncate":
                chain.pop()
            elif kind == "torn":
                chain[-1] = chain[-1][:-2]
            elif kind == "foreign_scope":
                row = json.loads(base64.b64decode(chain[0]))
                row["scope"]["operation"] = "f"*32
                chain[0] = base64.b64encode(encoded(row)).decode()
            elif kind == "repeat":
                item["checkpoints_base64"].append(chain)
            elif kind == "oversize":
                chain[-1] = base64.b64encode(b" " * (192 * 1024 + 1)).decode()
            else:
                item[kind + "_base64"] = item[kind + "_base64"][:-4]
            self.archive.write_bytes(encoded(item))
            self.call("replay", *self.check, code=2)
            self.call("replay", *self.check[:-1], pin(self.archive), code=2)
        self.lab.paths[2].unlink()
        self.call(*self.prepare[:-1], self.root / "broken", code=2)

    def test_interruption_and_exclusive_publication(self):
        source = self.wait()
        self.case(source, 0, SUCCESS)
        self.plan()
        before = self.hashes()
        with subprocess.Popen([*PY, "-c", PUBLISH, CLI, *self.prepare], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            timer = threading.Timer(60, child.kill)
            timer.start()
            try:
                self.assertEqual(child.stderr.readline(), b"ready\n")
                self.assertFalse(self.archive.exists())
                journal = self.out / (source + ".source")
                self.assertEqual(pin(journal), source)
                for file in [journal, self.manifest, self.fixture.path, *self.lab.paths]:
                    with self.assertRaises(PermissionError):
                        with file.open("ab"):
                            pass
                self.call(*self.prepare, code=2)
                out, err = child.communicate(b"?", timeout=10)
                self.assertEqual((child.returncode, out, err), (87, b"", b""))
            finally:
                timer.cancel()
                if child.poll() is None:
                    child.kill()
                    child.wait()
        self.assertEqual(self.hashes(), before)
        self.assertFalse(self.archive.exists())
        self.call("replay", *self.roster, "--archive", self.archive, "--archive-sha256", "0"*64, code=2)
        self.call(*self.prepare, code=2)
        self.assertEqual(pin(journal), source)
        self.out = self.root / "recovered"
        self.archive = self.out / "references.knclaims"
        self.prepare[-1] = self.out
        self.collect()

    def test_maximum_questions(self):
        source = self.wait("all", ("sem:16:16",)*16)
        for slot in range(16):
            for claim in (SELECTED, SUCCESS, CONSUMED, "first_snapshot_ready"):
                self.case(source, slot, claim)
        self.plan(("A", "B"))
        report = self.collect(1)
        self.assertEqual(report["adjudicated_claims"], dict(numerator=48, denominator=64, value=0.75))
        self.assertEqual(report["retained_operations"]["numerator"], 1)
        self.assertEqual(report["operations"][0]["effect"]["consumed"], list(range(16)))
        result = self.join(1, seal=1)
        self.assertEqual(result["paired_owner_correct"], dict(both=0, first_only=0, second_only=0, neither=48, unknown=16))
        for score in result["owner_scores"]:
            self.assertEqual(score["statuses"], {"missing_preview": 64})
            self.assertEqual(score["positive_recall"]["denominator"], 48)
            self.assertIsNone(score["known_answer_accuracy"]["value"])

    def test_real(self):
        if not self.args.worker:
            self.skipTest("provide the optional local inference files")
        first = self.wait("any", ("manual:0", "sem:2:3", "auto:1"))
        second = self.wait("all", ("auto:1", "manual:1", "sem:3:4"))
        for question in ((first, 0, SELECTED), (first, 1, CONSUMED), (first, 2, CONSUMED),
                         (second, 0, SUCCESS), (second, 1, CONSUMED), (second, 2, SELECTED)):
            self.case(*question)
        self.plan(("real",))
        report = self.collect()
        self.assertEqual(report["adjudicated_claims"]["numerator"], 6)
        self.assertEqual([q["owner_reference"] for q in report["questions"]], [NO, YES, NO, YES, NO, YES])
        result = self.join(run=[(i, 1) for i in range(1, 7)])
        execution = result["execution"]
        self.assertEqual(execution["scores"][0]["unknown"], 6)
        self.assertEqual(execution["confirmed_brokers"]["numerator"], 6)
        choices = "".join(q["attempts"][0]["choice"] for q in execution["questions"])
        correct = sum(a == b for a, b in zip(choices, "BABABA", strict=True))
        score, = result["owner_scores"]
        self.assertEqual(score["verified_correct_yield"]["numerator"], correct)
        self.assertEqual(score["known_correct_yield"]["denominator"], 6)
        print("Owner references", choices, correct, "/ 6", score["statuses"], flush=True)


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
