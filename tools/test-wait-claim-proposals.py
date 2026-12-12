"""Check reviewed choices with the Windows broker, controlled peer and optional GGUF."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wait_claim_review as policy
CAPTURE = runpy.run_path(str(HERE / "test-wait-objects.py"))["WaitObjects"]
LAB = runpy.run_path(str(HERE / "test-wait-lab-operation.py"))["Operations"]
PUBLIC = runpy.run_path(str(HERE / "validate-public-content.py"))["inspect"]
TOOL = HERE / "propose-wait-claim.py"
PY = [sys.executable, "-I", "-B"]
MODEL = "2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d"
CLAIMS = ("first_snapshot_ready", "ready_at_every_planned_snapshot", "change_between_adjacent_snapshots",
          "wait_satisfied", "slot_selected_by_wait", "wait_consumed_signal_or_permit",
          "slot_matches_wait_only_transition", "lab_wait_approved")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encode(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode("ascii")


class Proposal(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory(prefix="kn-wait-choice-")
        self.addCleanup(root.cleanup)
        self.folder = Path(root.name)
        self.exe = self.folder / "KnLiveDbg.exe"
        self.worker = self.folder / "KnOfflineModel.exe"
        shutil.copyfile(self.args.reader or self.args.exe, self.exe)
        if self.args.reader:
            for library in self.args.reader.parent.glob("clang_rt.asan_dynamic*.dll"):
                shutil.copyfile(library, self.folder / library.name)
        shutil.copyfile(self.args.probe, self.worker)
        self.broker_hash = pin(self.exe)
        self.capture = CAPTURE()
        self.capture.exe = self.args.exe
        self.capture.folder = self.folder
        self.addCleanup(self.capture.doCleanups)
        self.journal = self.folder / "보관된 대기.jsonl"
        self.env = dict(os.environ, KNLIVEDBG_OPENROUTER_API_KEY="synthetic-private-stream-witness")
        self.peer("A")

    def peer(self, letter):
        self.model = self.folder / ("controlled " + letter + ".gguf")
        self.model.write_bytes(b"GGUF" + letter.encode("ascii"))
        self.inputs = ["--exe", self.exe, "--exe-sha256", self.broker_hash, "--worker-sha256", pin(self.worker),
                       "--model", self.model, "--model-sha256", pin(self.model)]

    def save(self, raw):
        self.raw = raw
        self.journal.write_bytes(raw)
        self.source = ["--journal", self.journal, "--sha256", sha(raw)]

    def prepare_lab(self):
        lab = LAB()
        lab.exe = self.args.exe
        lab.digest = pin(lab.exe)
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        lab.prepare(slots=("auto:1", "sem:2:3"))
        return lab

    def store(self):
        lab = self.prepare_lab()
        final = lab.call("run", *lab.dispatch)
        self.save(base64.b64decode(json.loads(lab.paths[4].read_bytes())["payload"]["journal_base64"]))
        self.source = ["--store", lab.store, *lab.operation, "--head", final["head_sha256"]]
        return lab, final

    def options(self, claim, slot=0, budget=32):
        return [*self.inputs, *self.source, "--slot", str(slot), "--claim", claim, "--max-lines", str(budget)]

    def call(self, action, *args, code=0):
        p = subprocess.run([*PY, TOOL, action, *args], capture_output=True, env=self.env,
                           input=b"ignored external message", timeout=110)
        self.assertEqual(p.returncode, code, (p.stderr[-380:], p.stdout[:120], action))
        self.assertFalse(p.stderr)
        obj = json.loads(p.stdout)
        if code == 2:
            self.assertEqual(obj, dict(schema="kn.wait_claim_error.v1", outcome="unavailable"))
        else:
            self.assertTrue(PUBLIC("detached.txt", p.stdout))
        return obj

    def preview(self, options):
        obj = self.call("preview", *options)
        request = obj["request"]
        self.assertEqual(obj["review_sha256"], sha(encode(request)))
        self.assertEqual(request["source"]["journal_sha256"], sha(self.raw))
        self.assertEqual(request["artifacts"]["exe"]["sha256"], self.broker_hash)
        self.assertEqual(request["artifacts"]["worker"]["sha256"], pin(self.worker))
        self.assertEqual(request["artifacts"]["model"]["sha256"], pin(self.model))
        self.assertEqual(request["max_model_calls"], 1)
        self.assertFalse(request["live_reads"] or request["transfer_authorized"])
        self.assertTrue(PUBLIC("detached.json", encode(request)))
        text = request["prompt"]
        self.assertEqual(request["prompt_sha256"], sha(text.encode("ascii")))
        self.assertLessEqual(len(text), 8192)
        for forbidden in ("qpc", "created", "pid", "sha256", "witness", "Local\\", "private-stream",
                          "evidence_ids", "verdict", "proposed", "issuer", "Win32", "KnWaitObjects", "manual_event_satisfied"):
            self.assertNotIn(forbidden, text)
        plan = json.loads(self.raw.splitlines()[0])
        for key in ("run", "thread_created", "process_created"):
            self.assertNotIn(plan[key], text)
        self.assertIsNone(request["choices"]["C"])
        a, b = (request["choices"][k] for k in "AB")
        self.assertEqual(a["claims"][0]["verdict"], "supported")
        self.assertEqual(b["claims"][0]["verdict"], "refuted")
        self.assertEqual(a["claims"][0]["evidence_ids"], b["claims"][0]["evidence_ids"])
        return obj

    def compare(self, options, review, expected=None, outcome=None):
        result = self.call("run", *options, "--approve", review["review_sha256"], code=int(outcome != "verified"))
        response = result["response"]
        self.assertEqual(response["choice"], expected)
        self.assertFalse(response["model_claims_verified"])
        self.assertEqual(response["prompt_sha256"], review["request"]["prompt_sha256"])
        self.assertEqual(result["review_sha256"], review["review_sha256"])
        self.assertEqual(result["source"], review["request"]["source"])
        self.assertEqual(result["outcome"], outcome)
        self.assertEqual(result["model_claims_verified"], outcome == "verified")
        proposal = review["request"]["choices"][expected]
        self.assertEqual(result["proposal"], proposal)
        if proposal is None:
            self.assertIsNone(result["investigation"])
        else:
            checker = subprocess.run([sys.executable, "-B", HERE / "replay-wait-objects.py", self.journal,
                                      "--sha256", sha(self.raw), "--slot", str(result["slot"]), "--check-claims",
                                      "--max-lines", str(review["request"]["max_lines"])],
                                     capture_output=True, input=encode(proposal), timeout=20)
            self.assertEqual(checker.returncode, int(outcome != "verified"), checker.stderr[:200])
            received = json.loads(checker.stdout)
            self.assertEqual(received, result["investigation"])
            chosen = received["proposal_checks"][0]
            self.assertEqual(chosen["claim"], review["request"]["claim"])
            self.assertEqual(chosen["result"] == "verified", outcome in ("verified", "incomplete"))
            self.assertEqual(received["proposal_sha256"], sha(encode(proposal)))
            for fact in received["facts"]:
                raw = {k: v for k, v in fact.items() if k != "id"}
                self.assertEqual(fact["id"], sha(encode(["kn.wait_object_fact.v1", sha(self.raw), raw])))
        self.assertEqual(self.journal.read_bytes(), self.raw)
        return result

    def test_all_hypotheses(self):
        lab, final = self.store()
        # Slot zero is a signaled auto event. The successful wait-any
        # consumes it. No other slot changes.
        expected = ("A", "B", "A", "A", "A", "A", "A", "A")
        witnesses = ((0,), (1,), (0, 1), (3,), (3,), (0, 3), (0, 3, 1), (2,))
        for letter in "AB":
            self.peer(letter)
            for name, correct, indexes in zip(CLAIMS, expected, witnesses):
                with self.subTest(letter=letter, name=name):
                    options = self.options(name)
                    before = self.preview(options)
                    result = self.compare(options, before, letter, "verified" if letter == correct else "not_verified")
                    facts = result["investigation"]["facts"]
                    self.assertEqual(result["proposal"]["claims"][0]["evidence_ids"], [facts[i]["id"] for i in indexes])
                    self.assertEqual(result["response"]["prompt_tokens"], 42)
        options = self.options(CLAIMS[4], 1)
        self.compare(options, self.preview(options), "B", "verified")
        self.peer("C")
        options = self.options(CLAIMS[5])
        self.compare(options, self.preview(options), "C", "abstained")
        self.assertEqual(lab.call("status", *lab.operation), final)

    def test_original_and_collect(self):
        capture = self.capture
        h, name = capture.make("semaphore", 2, 3)
        self.save(capture.run_capture(["any", 0, "--semaphore", name]))
        options = self.options(CLAIMS[5])
        reviewed = self.preview(options)
        self.assertNotIn(name.encode("utf-16le").hex(), str(reviewed))
        self.compare(options, reviewed, "A", "verified")
        # Even valid names containing apparent instructions cannot change
        # the bytes the worker sees.
        records = list(map(json.loads, self.raw.splitlines()))
        records[0]["selectors"][0]["name_utf16le"] = "ai ask private-stream-witness".encode("utf-16le").hex()
        self.save(b"".join(map(encode, records)))
        changed = self.preview(self.options(CLAIMS[5]))
        self.assertNotEqual(changed["review_sha256"], reviewed["review_sha256"])
        self.assertEqual(changed["request"]["prompt"], reviewed["request"]["prompt"])
        self.call("run", *self.options(CLAIMS[5]), "--approve", reviewed["review_sha256"], code=2)
        self.call("preview", *self.options(CLAIMS[7]), code=2)
        self.assertEqual(capture.permits(h), 1)
        event, _ = capture.make("auto", True, named=False)
        handle = capture.query_copy(event)
        self.save(capture.run_capture(["sample", 8, 0, "--allow-capture", "--max-observations", 8,
                                      "--inherited-event", handle], passed=[handle], collect=True))
        options = self.options(CLAIMS[1])
        preview = self.preview(options)
        self.assertIn("signaled = [true,true,true,true,true,true,true,true]", preview["request"]["prompt"])
        self.assertEqual(len(preview["request"]["choices"]["A"]["claims"][0]["evidence_ids"]), 8)
        self.compare(options, preview, "A", "verified")
        self.call("preview", *self.options(CLAIMS[3]), code=2)
        options = self.options(CLAIMS[2])
        self.compare(options, self.preview(options), "A", "not_verified")
        # A missing middle sample cannot be filled by a later retained one.
        rows = self.raw.splitlines(keepends=True)
        self.save(b"".join(rows[:3] + rows[4:]))
        options = self.options(CLAIMS[1])
        incomplete = self.preview(options)
        self.assertIn("signaled = [true]", incomplete["request"]["prompt"])
        self.compare(options, incomplete, "A", "not_verified")
        options = self.options(CLAIMS[0])
        self.compare(options, self.preview(options), "A", "incomplete")

    def test_deferred_and_substitution(self):
        lab, final = self.store()
        original = self.raw
        options = self.options(CLAIMS[0])
        review = self.preview(options)
        approval = ["--approve", review["review_sha256"]]
        for name, slot, budget in ((CLAIMS[7], 0, 32), (CLAIMS[0], 1, 32), (CLAIMS[0], 0, 10)):
            self.call("run", *self.options(name, slot, budget), *approval, code=2)
        for extra in ([], approval * 2, [*approval, "--slot", "0"], [*approval, "--sha256", sha(original)]):
            self.call("run", *options, *extra, code=2)
        for extra in (approval, ["--operation", final["scope"]["operation"]], ["--unknown"]):
            self.call("preview", *options, *extra, code=2)
        for key in ("--exe-sha256", "--worker-sha256", "--model-sha256", "--head"):
            altered = list(options)
            altered[options.index(key) + 1] = "0" * 64
            self.call("preview", *altered, code=2)
            self.call("run", *altered, *approval, code=2)
        self.peer("B")
        self.call("run", *self.options(CLAIMS[0]), *approval, code=2)
        self.peer("A")
        self.assertEqual(lab.call("status", *lab.operation), final)
        self.save(original)
        self.call("run", *self.options(CLAIMS[0]), *approval, code=2)
        self.call("preview", *self.options(CLAIMS[0], 2), code=2)
        self.call("preview", *self.options(CLAIMS[0], 0, 33), code=2)
        for budget in (0, 9):
            result = self.call("preview", *self.options(CLAIMS[0], 0, budget), code=1)
            self.assertEqual((result["reason"], result["model_calls"]), ("line_budget_exceeded", 0))
        self.save(b"".join(original.splitlines(keepends=True)[:6]))
        result = self.call("preview", *self.options(CLAIMS[3]), code=1)
        self.assertEqual((result["reason"], result["model_calls"]), ("no_relevant_observations", 0))
        options = self.options(CLAIMS[5])
        self.compare(options, self.preview(options), "A", "not_verified")
        self.assertEqual(lab.call("status", *lab.operation), final)

    def test_output_and_input_custody(self):
        self.save(self.capture.run_capture(["sample", 1, 0, "--event", self.capture.make("manual", True)[1]]))
        options = self.options(CLAIMS[0])
        approval = ["--approve", self.preview(options)["review_sha256"]]
        for path in (self.model, self.worker, self.journal):
            before = path.read_bytes()
            with path.open("r+b"):
                self.call("run", *options, *approval, code=2)
            for target in ("stdout", "stderr"):
                with path.open("ab") as sink:
                    out = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    out[target] = sink
                    p = subprocess.run([*PY, TOOL, "run", *options, *approval], **out, timeout=20)
                    self.assertEqual(p.returncode, 3)
                self.assertEqual(before, path.read_bytes())
        version = self.journal.rename(self.folder / "new name.jsonl")
        self.journal.write_bytes(version.read_bytes())
        self.call("run", *options, *approval, code=2)
        self.journal.unlink()
        version.rename(self.journal)
        self.compare(options, self.preview(options), "A", "verified")

    def test_broker_bindings(self):
        if not self.args.reader:
            help_text = subprocess.check_output([self.exe, "--help"], timeout=15)
            self.assertIn(b"--offline ai propose choice", help_text)
            inventory = json.loads(subprocess.check_output([self.exe, "--mode", "offline", "--capabilities"], timeout=15))
            self.assertEqual([row["backend"] for row in inventory["capabilities"]
                              if row["operation"] == "offline_prompt_choice"], ["local_cpu"])
        prompt = b"Assess one historical claim.\nTest input"
        command = [self.exe, "--offline", "ai", "propose", "choice", self.model, pin(self.model), pin(self.worker), sha(prompt)]
        def invoke(data, expected, cmd=command):
            p = subprocess.run(cmd, input=data, capture_output=True, timeout=95, env=self.env)
            self.assertEqual(p.returncode, expected, p.stderr[:300])
            if expected:
                self.assertFalse(p.stdout)
            else:
                obj = json.loads(p.stdout)
                self.assertEqual(obj, dict(schema="kn.offline_choice.v1", worker_sha256=pin(self.worker),
                                           model_sha256=pin(self.model), prompt_sha256=sha(data),
                                           prompt_tokens=42, choice="A", model_claims_verified=False))
                self.assertTrue(PUBLIC("result.json", p.stdout))
        invoke(prompt, 0)
        invoke(prompt, 2, command[:-1])
        invoke(prompt, 2, command + ["extra"])
        invoke(prompt + b"!", 1)
        for position in (-1, -2, -3):
            other = list(command)
            other[position] = "a" * 64
            invoke(prompt, 1, other)
        for data in (b"", prompt + b"\0", prompt + b"\xff", prompt.ljust(8193)):
            invoke(data, 2, [*command[:-1], sha(data)])
        invoke(prompt.ljust(8192), 0, [*command[:-1], sha(prompt.ljust(8192))])
        path = self.folder / "prompt"
        path.write_bytes(prompt)
        with path.open("rb") as stream:
            p = subprocess.run(command, stdin=stream, capture_output=True, timeout=20)
            self.assertEqual(p.returncode, 2)
            self.assertFalse(p.stdout)
        target = self.folder / "output"
        with target.open("xb") as sink:
            p = subprocess.run(command, input=prompt, stdout=sink, stderr=subprocess.PIPE, timeout=20)
            self.assertEqual(p.returncode, 2)
        self.assertFalse(target.read_bytes())
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            p.stdin.write(prompt)
            p.stdin.flush()
            try:
                self.assertEqual(p.wait(timeout=18), 2)
                self.assertFalse(p.stdout.read())
            finally:
                if p.poll() is None:
                    p.kill()

    def test_malformed_peer(self):
        self.save(self.capture.run_capture(["sample", 1, 0, "--event", self.capture.make("manual", True)[1]]))
        for letter in "XGZUTSOP":
            self.peer(letter)
            options = self.options(CLAIMS[0])
            approved = self.preview(options)["review_sha256"]
            self.call("run", *options, "--approve", approved, code=2)

    def test_operation_advances_before_delivery(self):
        lab = self.prepare_lab()
        producer = lab.pause("engine_returned", "before")
        self.assertEqual(producer.stderr.readline().strip(), b"ready")
        prefix = lab.call("status", *lab.operation, code=1)
        self.raw = base64.b64decode(json.loads(lab.paths[3].read_bytes())["payload"]["journal_base64"])
        self.assertEqual(len(self.raw.splitlines()), 4)
        self.assertEqual(prefix["journal_sha256"], sha(self.raw))
        self.source = ["--store", lab.store, *lab.operation, "--head", prefix["head_sha256"]]
        options = self.options(CLAIMS[0])
        approval = self.preview(options)["review_sha256"]
        # Publish the next two genuine records only after a matching worker
        # reply, before the production recheck of the operation head.
        script = r"""
import os, runpy, sys
sys.argv = sys.argv[1:]
app = runpy.run_path(sys.argv[0])
inputs = app["model"].Inputs
ask = inputs.ask
def hold(self, request):
    choice = ask(self, request)
    os.write(2, choice["choice"].encode() + b"\n")
    sys.stdin.buffer.read(1)
    return choice
inputs.ask = hold
raise SystemExit(app["model"].main(app["FAMILY"], app["execute"]))
"""
        command = [*PY, "-c", script, TOOL, "run", *options, "--approve", approval]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=self.env) as p:
            guard = threading.Timer(100, p.kill)
            guard.start()
            try:
                self.assertEqual(p.stderr.readline().strip(), b"A")
                for path in (self.model, self.worker, lab.paths[0], lab.paths[3]):
                    with self.assertRaises(PermissionError):
                        with path.open("r+b"):
                            pass
                published, errors = producer.communicate(input=b"x", timeout=15)
                self.assertEqual(producer.returncode, 0, (published[:120], errors))
                final = json.loads(published)
                self.assertNotEqual(prefix["head_sha256"], final["head_sha256"])
                complete = base64.b64decode(json.loads(lab.paths[4].read_bytes())["payload"]["journal_base64"])
                self.assertEqual(self.raw, b"".join(complete.splitlines(keepends=True)[:4]))
                self.assertTrue(final["effect_verified"])
                out, err = p.communicate(input=b"x", timeout=20)
                self.assertEqual(p.returncode, 2, err[:200])
                self.assertEqual(json.loads(out), dict(schema="kn.wait_claim_error.v1", outcome="unavailable"))
            finally:
                guard.cancel()
                if p.poll() is None:
                    p.kill()
        self.assertEqual(lab.call("status", *lab.operation), final)

    def test_timeout_and_decline(self):
        capture = self.capture
        event, _ = capture.make("auto", False, named=False)
        selected = capture.query_copy(event, rights=0x100001)
        self.save(capture.lab("any", 1, [("event", selected)]))
        self.peer("B")
        options = self.options(CLAIMS[3])
        self.compare(options, self.preview(options), "B", "verified")
        options = self.options(CLAIMS[4])
        self.compare(options, self.preview(options), "B", "not_verified")
        self.save(capture.lab("any", 1, [("event", selected)], reply=lambda _: b"decline\n", code=1))
        options = self.options(CLAIMS[7])
        self.compare(options, self.preview(options), "B", "incomplete")
        self.assertEqual(self.call("preview", *self.options(CLAIMS[3]), code=1)["model_calls"], 0)

    def test_claims_under_missing_records(self):
        # Independent expectations from the two disposable objects. For
        # each scenario, stop anywhere or omit a whole intermediate line.
        capture = self.capture
        artifacts = dict(worker=dict(sha256="a" * 64), model=dict(sha256="b" * 64))
        for scenario in ("any", "all", "timeout", "decline"):
            mode = "all" if scenario in ("all", "timeout") else "any"
            event = capture.make("manual" if scenario == "all" else "auto", True, named=False)[0]
            sem = capture.make("semaphore", 0 if scenario == "timeout" else 1, 3, named=False)[0]
            slots = [(kind, capture.query_copy(handle, 0x100001)) for kind, handle in
                     (("event", event), ("semaphore", sem))]
            denied = scenario == "decline"
            data = capture.lab(mode, 2 if mode == "all" else 1, slots, reply=(lambda _: b"decline\n") if denied else None,
                               code=int(denied))
            self.assertEqual(capture.permits(sem), int(scenario in ("any", "decline")))
            lines = data.splitlines(keepends=True)
            self.assertEqual(len(lines), 8 if denied else 10)
            for n in range(1, len(lines) + 1):
                series = [lines[:n]]
                if n + 1 < len(lines):
                    series.append(lines[:n] + lines[n+1:])
                for kept in series:
                    for slot in (0, 1):
                        before = not (slot == 1 and scenario == "timeout")
                        consumed = (slot == 0 and scenario == "any") or (slot == 1 and scenario == "all")
                        selected = scenario == "all" or (slot == 0 and scenario == "any")
                        returned, both = n >= 7 and not denied, n >= 8 and not denied
                        success = returned and scenario != "timeout"
                        answers = [before if n >= 3 else None,
                                   False if n >= 3 and not before else not consumed if both else None,
                                   True if both and consumed else None, success if returned else None,
                                   selected if success else None, consumed if success else None,
                                   True if success and both else None, not denied if n >= 5 else None]
                        self.check_choices(b"".join(kept), slot, answers, n == 10, artifacts)

    def check_choices(self, raw, slot, answers, complete, artifacts):
        for claim, answer in zip(CLAIMS, answers):
            record, reason = policy.review(raw, dict(journal_sha256=sha(raw)), artifacts, claim, slot, 32)
            if record is None:
                self.assertIsNone(answer)
                self.assertEqual(reason, "no_relevant_observations")
                continue
            for label in "ABC":
                reply = dict(schema="kn.offline_choice.v1", worker_sha256="a" * 64, model_sha256="b" * 64,
                             prompt_sha256=record["request"]["prompt_sha256"], prompt_tokens=11,
                             choice=label, model_claims_verified=False)
                correct = answer is not None and label == ("A" if answer else "B")
                expected = "abstained" if label == "C" else "not_verified"
                if correct:
                    expected = "verified" if complete else "incomplete"
                result = policy.assess(record, raw, reply)
                self.assertEqual(result["outcome"], expected)
                self.assertEqual(result["model_claims_verified"], expected == "verified")
            for key, bad in (("model_sha256", "d"*64), ("worker_sha256", "d"*64), ("choice", "A\n"),
                             ("schema", False), ("prompt_sha256", "d"*64), ("prompt_tokens", True),
                             ("prompt_tokens", 1441), ("model_claims_verified", True)):
                with self.assertRaises(ValueError):
                    policy.assess(record, raw, {**reply, key: bad})

    def test_local_model(self):
        if not self.args.worker:
            self.skipTest("real inference needs the approved model and worker")
        self.assertEqual(pin(self.args.worker), self.args.worker_sha256)
        self.assertEqual(pin(self.args.model), MODEL)
        shutil.copyfile(self.args.worker, self.worker)
        self.model = self.args.model
        self.inputs = ["--exe", self.exe, "--exe-sha256", self.broker_hash, "--worker-sha256", self.args.worker_sha256,
                       "--model", self.model, "--model-sha256", MODEL]
        lab, final = self.store()
        cases = [(0, name, expected) for name, expected in zip(CLAIMS, "ABAAAAAA")]
        cases.append((1, CLAIMS[5], "B"))
        for slot, name, correct in cases:
            options = self.options(name, slot)
            approved = self.preview(options)
            p = subprocess.run([*PY, TOOL, "run", *options, "--approve", approved["review_sha256"]],
                               capture_output=True, env=self.env, timeout=110)
            self.assertIn(p.returncode, (0, 1), p.stderr[:180])
            result = json.loads(p.stdout)
            label = result["response"]["choice"]
            self.assertIn(label, ("A", "B", "C"))
            expected = "abstained" if label == "C" else "verified" if label == correct else "not_verified"
            self.assertEqual(result["outcome"], expected)
            self.assertEqual(result["proposal"], approved["request"]["choices"][label])
            self.assertEqual(p.returncode, int(label != correct))
            self.assertEqual(result["model_claims_verified"], label == correct)
            self.assertEqual(result["response"]["prompt_sha256"], approved["request"]["prompt_sha256"])
            self.assertTrue(0 < result["response"]["prompt_tokens"] <= 1440)
            print(f"{name} slot={slot} choice={label} expected={correct} outcome={expected}", flush=True)
        self.assertEqual(lab.call("status", *lab.operation), final)
        self.assertEqual(pin(self.args.model), MODEL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "reader", "probe", "worker", "model"):
        parser.add_argument("--" + name, type=Path, required=name in ("exe", "probe"))
    parser.add_argument("--worker-sha256")
    args = parser.parse_args()
    if len({bool(args.worker), bool(args.model), bool(args.worker_sha256)}) != 1:
        parser.error("provide --worker, --worker-sha256 and --model together")
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.resolve(strict=True))
    Proposal.args = args
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Proposal)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
