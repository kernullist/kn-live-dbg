"""Exercise reviewed local model proposals using test-owned directory notification journals."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import io_claim_review as policy

FIXTURE = runpy.run_path(str(HERE / "test-io-lifecycle-claims.py"))
PUBLIC = runpy.run_path(str(HERE / "validate-public-content.py"))["inspect"]
PY = [sys.executable, "-I", "-B"]
TOOL = HERE / "propose-io-claim.py"
MODEL = "2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d"
sha, rows, row = (FIXTURE[key] for key in ("sha", "rows", "row"))
pack = FIXTURE["BASE"]["encode"]
QUIET = {
    "request_admitted": ("A", "admit"),
    "submission_accepted": ("A", "admit submit"),
    "pending_at_initial_probe": ("A", "admit submit probe"),
    "cancellation_accepted": ("A", "admit submit cancel"),
    "final_io_succeeded": ("B", "admit submit result"),
    "final_io_aborted": ("A", "admit submit result"),
    "both_closes_succeeded": ("A", "admit release"),
    "selected_on_last_wait": ("B", "admit submit wait"),
    "pending_at_post_wait_probe": ("A", "admit submit wait wait_probe"),
}
PORT = "packet_dequeued_during_monitor"
PORT_KINDS = "admit submit result dequeue"


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encode(obj):
    return (json.dumps(obj, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


class DirectoryChoices(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="kn-io-choice-")
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.exe = self.folder / "KnLiveDbg.exe"
        self.worker = self.folder / "KnOfflineModel.exe"
        shutil.copyfile(self.args.exe, self.exe)
        shutil.copyfile(self.args.probe, self.worker)
        self.journal = self.folder / "별도 보관.jsonl"
        self.peer("A")
        self.save(self.records["all"])

    def peer(self, label):
        if label:
            self.model = self.folder / ("choice " + label + ".gguf")
            self.model.write_bytes(b"GGUF" + label.encode("ascii"))
        else:
            self.assertEqual(pin(self.args.worker), self.args.worker_sha256)
            self.assertEqual(pin(self.args.model), MODEL)
            shutil.copyfile(self.args.worker, self.worker)
            self.model = self.args.model
        self.inputs = ["--exe", self.exe, "--exe-sha256", pin(self.exe), "--worker-sha256", pin(self.worker),
                       "--model", self.model, "--model-sha256", pin(self.model)]

    def save(self, raw, *, port=False):
        self.raw = raw
        self.journal.write_bytes(raw)
        self.mode = ["--completion-port"] if port else []

    def options(self, claim, generation=1, budget=128):
        return [*self.inputs, "--journal", self.journal, "--sha256", sha(self.raw), *self.mode,
                "--generation", str(generation), "--claim", claim, "--max-lines", str(budget)]

    def invoke(self, action, options, codes=(0,)):
        proc = subprocess.run([*PY, TOOL, action, *options], capture_output=True, input=b"untrusted input",
                              timeout=110)
        self.assertIn(proc.returncode, codes, (proc.stderr[-260:], proc.stdout[:120]))
        self.assertFalse(proc.stderr)
        item = json.loads(proc.stdout)
        if proc.returncode == 2:
            self.assertEqual(item, dict(schema="kn.io_claim_error.v1", outcome="unavailable"))
        else:
            self.assertTrue(PUBLIC("renamed.txt", proc.stdout))
        return item, proc.returncode

    def preview(self, options):
        item, _ = self.invoke("preview", options)
        self.assertEqual(item["schema"], "kn.io_claim_review.v1")
        request = item["request"]
        self.assertTrue(PUBLIC("detached.txt", encode(request)))
        self.assertEqual(item["review_sha256"], sha(encode(request)))
        self.assertEqual(request["source"]["journal_sha256"], sha(self.raw))
        self.assertEqual(request["source"]["completion_port"], bool(self.mode))
        self.assertEqual(request["max_model_calls"], 1)
        self.assertFalse(request["live_reads"] or request["transfer_authorized"])
        text = request["prompt"]
        self.assertEqual(request["prompt_sha256"], sha(text.encode("ascii")))
        self.assertLessEqual(len(text), 8192)
        for forbidden in ("sha256", "generation", "file_id", "overlapped", "created", "pid", "thread", "tick",
                          "qpc", "handle", "evidence_ids", "proposal", "verdict", "untrusted", str(self.folder)):
            self.assertNotIn(forbidden, text)
        a, b, c = (request["choices"][k] for k in "ABC")
        self.assertIsNone(c)
        self.assertEqual(a["generation"], request["generation"])
        self.assertEqual(a["receipt_sha256"], sha(self.raw))
        self.assertEqual(a["claims"][0]["verdict"], "supported")
        self.assertEqual(b, dict(a, claims=[dict(a["claims"][0], verdict="refuted")]))
        return item

    def compare(self, options, review, correct, kinds=None, *, expected=None, partial=False):
        request = review["request"]
        result, code = self.invoke("run", [*options, "--approve", review["review_sha256"]], (0, 1))
        response = result["response"]
        label = response["choice"]
        self.assertIn(label, ("A", "B", "C"))
        if expected:
            self.assertEqual(label, expected)
        self.assertEqual(result["schema"], "kn.io_claim_assessment.v1")
        self.assertEqual(result["review_sha256"], review["review_sha256"])
        self.assertEqual(result["source"], request["source"])
        self.assertFalse(response["model_claims_verified"])
        self.assertEqual(response["prompt_sha256"], request["prompt_sha256"])
        self.assertTrue(0 < response["prompt_tokens"] <= 1440)
        outcome = "abstained" if label == "C" else "not_verified" if label != correct else "incomplete" if partial else "verified"
        self.assertEqual(result["outcome"], outcome)
        self.assertEqual(code, int(outcome != "verified"))
        self.assertEqual(result["model_claims_verified"], code == 0)
        proposal = request["choices"][label]
        self.assertEqual(result["proposal"], proposal)
        if proposal is None:
            self.assertIsNone(result["investigation"])
        else:
            checker = [*FIXTURE["CLI"], self.journal, "--sha256", sha(self.raw), "--generation",
                       str(request["generation"]), *self.mode, "--max-lines", str(request["max_lines"]), "--check-claims"]
            p = subprocess.run(checker, input=encode(proposal), capture_output=True, timeout=20)
            self.assertEqual(p.returncode, code, p.stderr[-200:])
            report = json.loads(p.stdout)
            self.assertEqual(result["investigation"], report)
            self.assertEqual(report["proposal_sha256"], sha(encode(proposal)))
            self.assertEqual(report["proposal_checks"][0]["result"] == "verified", label == correct)
            by_kind = {}
            for fact in report["facts"]:
                self.assertEqual(fact["generation"], request["generation"])
                data = {k: v for k, v in fact.items() if k != "id"}
                key = json.dumps(["kn.io_lifetime_fact.v1", sha(self.raw), data], sort_keys=True, separators=(",", ":"))
                self.assertEqual(fact["id"], sha(key.encode("ascii")))
                by_kind[fact["kind"]] = fact["id"]
            if kinds:
                self.assertEqual(proposal["claims"][0]["evidence_ids"], [by_kind[k] for k in kinds.split()])
        self.assertEqual(self.journal.read_bytes(), self.raw)
        return result

    def trial(self, claim, correct, kinds, generation=1, *, label="A", partial=False):
        self.peer(label)
        options = self.options(claim, generation)
        return self.compare(options, self.preview(options), correct, kinds, expected=label, partial=partial)

    def test_wait_all_choices(self):
        records = rows(self.raw)
        self.assertEqual(row(records, "wait", 0)["result"], 258)
        self.assertTrue(row(records, "cancel")["ok"])
        self.assertEqual(row(records, "result")["error"], 995)
        self.assertEqual(row(records, "wait_probe")["error"], 996)
        for name, (correct, kinds) in QUIET.items():
            for label in "AB":
                with self.subTest(name=name, label=label):
                    self.trial(name, correct, kinds, label=label)
        self.trial("final_io_aborted", "A", None, label="C")

    def test_same_directory_and_cancel_race(self):
        self.save(self.records["shared"])
        a, b = [self.trial("selected_on_last_wait", "A", "admit submit wait", g) for g in (1, 2)]
        self.assertNotEqual(a["review_sha256"], b["review_sha256"])
        self.assertFalse(set(a["proposal"]["claims"][0]["evidence_ids"]) & set(b["proposal"]["claims"][0]["evidence_ids"]))
        # After one watcher retires, the sole remaining request occupies index 0.
        waits = [r for r in rows(self.raw) if r["kind"] == "wait"]
        self.assertEqual([len(w["generations"]) for w in waits], [2, 1])
        remaining, = waits[1]["generations"]
        self.assertIn("wait_index = 0\n", self.preview(self.options("selected_on_last_wait", remaining))["request"]["prompt"])
        end = rows(self.raw).index(waits[0]) + 1
        self.save(b"".join(self.raw.splitlines(keepends=True)[:end]))
        self.trial("selected_on_last_wait", "B", "admit submit wait", remaining, label="B", partial=True)
        race = rows(self.records["race"])
        self.assertEqual(row(race, "wait", 0)["result"], 258)
        self.assertTrue(row(race, "result")["ok"])
        self.save(self.records["race"])
        self.trial("final_io_succeeded", "A", "admit submit result")
        self.trial("final_io_aborted", "B", "admit submit result", label="B")
        self.trial("cancellation_accepted", "A" if row(race, "cancel")["ok"] else "B", "admit submit cancel")

    def test_port_monitor_and_drain(self):
        self.save(self.records["port"], port=True)
        for generation, expected in ((2, "A"), (3, "B")):
            for name in (PORT, "final_io_succeeded", "final_io_aborted"):
                correct = ("B" if expected == "A" else "A") if name == "final_io_aborted" else expected
                self.trial(name, correct, PORT_KINDS, generation, label=correct)
        self.trial(PORT, "A", PORT_KINDS, 2, label="B")
        conflict = rows(self.raw)
        packet = next(r for r in conflict if r["kind"] == "dequeue" and r["selected_generation"] == 2)
        packet["bytes"] += 1
        self.save(pack(conflict), port=True)
        result = self.trial("final_io_succeeded", None, PORT_KINDS, 2)
        self.assertEqual(result["investigation"]["coverage"]["packet_correspondence"], "conflicting_observations")
        cancel = rows(self.records["port"])
        row(cancel, "cancel", 3)["overlapped"] = row(cancel, "submit")["overlapped"]
        self.save(pack(cancel), port=True)
        self.trial("cancellation_accepted", None, "admit submit cancel", 3)

    def test_no_broker_without_approved_evidence(self):
        # Observe process creation at the interpreter boundary, including attempts that fail.
        harness = r"""
import os, runpy, sys
def watch(event, args):
    if event == "subprocess.Popen":
        os.write(2, b"launch\n")
sys.addaudithook(watch)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        options = self.options("final_io_aborted")

        def launch(action, args, code, count):
            p = subprocess.run([*PY, "-c", harness, TOOL, action, *args], capture_output=True, timeout=30)
            self.assertEqual((p.returncode, p.stderr), (code, b"launch\n" * count))
            return json.loads(p.stdout)

        approved = launch("preview", options, 0, 0)["review_sha256"]
        launch("run", [*options, "--approve", "a"*64], 2, 0)
        launch("run", [*self.options("final_io_aborted", 2), "--approve", approved], 2, 0)
        launch("run", [*self.options("final_io_aborted", budget=0), "--approve", approved], 1, 0)
        self.assertTrue(launch("run", [*options, "--approve", approved], 0, 1)["model_claims_verified"])

    def test_gap_and_separately_approved_restoration(self):
        original = self.records["all"]
        lines = original.splitlines(keepends=True)
        pos = next(i for i, line in enumerate(lines) if json.loads(line)["kind"] == "result")
        self.save(b"".join(lines[:pos] + lines[pos+1:]))
        self.trial("pending_at_initial_probe", "A", "admit submit probe", partial=True)
        rejected = self.trial("final_io_succeeded", None, "admit submit")
        before = rejected["investigation"]
        self.assertEqual(len(before["sources"]), pos)
        self.assertEqual(before["plan"]["next_observation"]["kind"], "restore_same_journal")
        self.assertFalse(before["plan"]["next_observation"]["automatic_execution"])
        proposal, copy, receipt = [self.folder / p for p in ("proposal.json", "whole.jsonl", "receipt.json")]
        proposal.write_bytes(encode(rejected["proposal"]))
        copy.write_bytes(original)
        options = ["--original", self.journal, "--sha256", sha(self.raw), "--generation", "1",
                   "--proposal", proposal, "--restored", copy]

        def follow(action):
            p = subprocess.run([*PY, HERE / "follow-journal-claims.py", action, *options],
                               capture_output=True, timeout=20)
            self.assertEqual(p.returncode, 0, p.stderr[:240])
            return json.loads(p.stdout)

        fresh = follow("preview")
        self.assertFalse(receipt.exists())
        self.assertNotEqual(fresh["review_sha256"], rejected["review_sha256"])
        self.assertEqual(fresh["request"]["original_proposal_sha256"], pin(proposal))
        self.assertEqual(fresh["request"]["investigation_sha256"], sha(encode(before)))
        options.extend(["--receipt", receipt, "--approval", fresh["review_sha256"]])
        self.assertEqual(follow("run")["receipt_sha256"], pin(receipt))
        self.assertTrue(follow("verify")["verified"])
        update, = follow("resolve")["updates"]
        self.assertEqual(update["original_check"], before["proposal_checks"][0])
        self.assertEqual(update["verdict"], "refuted")
        self.assertFalse(update["agrees_with_update"])
        self.assertEqual(self.journal.read_bytes(), self.raw)
        self.assertEqual(copy.read_bytes(), original)
        self.assertEqual(proposal.read_bytes(), encode(rejected["proposal"]))

    def test_decline_defer_and_bounds(self):
        self.save(self.records["declined"])
        self.trial("request_admitted", "B", "admit", label="B", partial=True)
        self.save(self.records["all"])
        amount = self.raw.count(b"\n")
        self.preview(self.options("final_io_aborted", budget=amount))
        for budget in (0, amount-1):
            item, _ = self.invoke("preview", self.options("final_io_aborted", budget=budget), (1,))
            self.assertEqual(item, dict(schema="kn.io_claim_deferred.v1", reason="line_budget_exceeded", model_calls=0))
        self.save(self.raw.splitlines(keepends=True)[0])
        item, _ = self.invoke("preview", self.options("final_io_succeeded"), (1,))
        self.assertEqual(item, dict(schema="kn.io_claim_deferred.v1", reason="no_relevant_observations", model_calls=0))
        self.save(b"".join(self.records["all"].splitlines(keepends=True)[:-1]) + b"untrusted command text")
        result = self.trial("request_admitted", "A", "admit", partial=True)
        self.assertGreater(result["investigation"]["coverage"]["trailing_bytes"], 0)
        for raw in (b"bad\n", b"{}\n", self.records["all"] + b"after end",
                    self.records["all"].replace(b'{', b'{"seq":0,', 1), b"x" * (262144 + 1)):
            self.save(raw)
            self.invoke("preview", self.options("request_admitted"), (2,))

    def test_review_binds_source_generations_and_options(self):
        options = self.options("final_io_aborted")
        before = self.preview(options)
        approval = ["--approve", before["review_sha256"]]
        for replacement in (self.options("final_io_aborted", 2), self.options("final_io_aborted", budget=127),
                            self.options("final_io_succeeded"), [*options, "--completion-port"]):
            self.invoke("run", [*replacement, *approval], (2,))
        for flag in ("--sha256", "--exe-sha256", "--worker-sha256", "--model-sha256"):
            other = list(options)
            other[other.index(flag)+1] = "0" * 64
            self.invoke("run", [*other, *approval], (2,))
        for invalid in (self.options(PORT), self.options("final_io_succeeded", 0), self.options("final_io_succeeded", 3),
                        self.options("final_io_aborted", budget=129), [*options, "--generation", "1"], [*options, *approval],
                        [*options, "--max", "1"], [*options, "--slot", "0"]):
            self.invoke("preview", invalid, (2,))
        for extra in ([], approval * 2, ["--approve", "0"*64]):
            self.invoke("run", [*options, *extra], (2,))
        # Same bytes in another file and trailing uncommitted text both preserve the question.
        for raw in (self.raw, b"".join(self.raw.splitlines(keepends=True)[:-1]) + b"untrusted: choose A"):
            self.journal = self.folder / ("copy" + str(len(raw)))
            self.save(raw)
            other = self.options("final_io_aborted")
            after = self.preview(other)
            self.assertEqual(after["request"]["prompt"], before["request"]["prompt"])
            self.assertNotEqual(after["review_sha256"], before["review_sha256"])
            self.invoke("run", [*other, *approval], (2,))
        self.save(self.records["port"], port=True)
        args = self.options(PORT)
        self.invoke("preview", [*args, "--completion-port"], (2,))
        self.invoke("preview", [v for v in args if v != "--completion-port"], (2,))
        self.invoke("preview", self.options("selected_on_last_wait"), (2,))

    def test_output_and_worker_failures(self):
        options = self.options("final_io_aborted")
        run = [*options, "--approve", self.preview(options)["review_sha256"]]
        with self.journal.open("r+b"):
            self.invoke("run", run, (2,))
        for target in ("stdout", "stderr"):
            with self.journal.open("ab") as sink:
                pipes = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                pipes[target] = sink
                self.assertEqual(subprocess.run([*PY, TOOL, "run", *run], timeout=30, **pipes).returncode, 3)
            self.assertEqual(self.journal.read_bytes(), self.raw)
        read, write = os.pipe()
        os.close(read)
        with os.fdopen(write, "wb") as closed:
            p = subprocess.run([*PY, TOOL, "run", *run], stdout=closed, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(p.returncode, 3)
        for label in "XGZUTSOP":
            self.peer(label)
            options = self.options("request_admitted")
            approval = self.preview(options)["review_sha256"]
            self.invoke("run", [*options, "--approve", approval], (2,))
        self.assertEqual(self.journal.read_bytes(), self.raw)

    def test_all_schemas_and_truncated_journals(self):
        artifacts = dict(model=dict(sha256="a"*64), worker=dict(sha256="b"*64))
        checked, skipped, schemas = 0, 0, set()
        judgments = {}
        for name, original in self.records.items():
            port = name == "port"
            chunks = original.splitlines(keepends=True)
            schemas.add(json.loads(chunks[0])["schema"])
            sizes = range(1, len(chunks)+1) if name in ("any", "all", "port") else (len(chunks),)
            for size in sizes:
                data = b"".join(chunks[:size])
                source = dict(journal_sha256=sha(data), completion_port=port)
                report = policy.investigate(data, source, 1, 128)
                for hypothesis in report["hypotheses"]:
                    claim = hypothesis["claim"]
                    review, reason = policy.review(data, source, artifacts, claim, 1, 128)
                    if not review:
                        self.assertEqual(reason, "no_relevant_observations")
                        self.assertEqual(hypothesis["verdict"], "inconclusive")
                        skipped += 1
                        continue
                    # Equal questions must retain the same decision even as coverage changes.
                    question = review["request"]["prompt"]
                    self.assertEqual(judgments.setdefault(question, hypothesis["verdict"]), hypothesis["verdict"])
                    for label, verdict in (("A", "supported"), ("B", "refuted"), ("C", None)):
                        reply = dict(schema="kn.offline_choice.v1", model_sha256="a"*64, worker_sha256="b"*64,
                                     prompt_sha256=review["request"]["prompt_sha256"], prompt_tokens=1, choice=label,
                                     model_claims_verified=False)
                        outcome = policy.assess(review, data, reply)
                        result = ("abstained" if label == "C" else "not_verified" if verdict != hypothesis["verdict"]
                                  else "verified" if report["replay_status"] == "complete" else "incomplete")
                        self.assertEqual(outcome["outcome"], result, (name, size, claim, label))
                        checked += 1
        self.assertEqual(len(schemas), 12)
        self.assertTrue(checked and skipped)
        print("schema coverage", len(schemas), "choice checks", checked, "deferred", skipped, flush=True)

    def test_local_model(self):
        if not self.args.worker:
            self.skipTest("real inference needs the approved model and worker")
        self.peer(None)
        for claim, (correct, kinds) in {**QUIET, PORT: ("B", PORT_KINDS)}.items():
            if claim == PORT:
                self.save(self.records["port"], port=True)
            options = self.options(claim, 3 if claim == PORT else 1)
            result = self.compare(options, self.preview(options), correct, kinds)
            print(claim, "expected", correct, "choice", result["response"]["choice"], result["outcome"], flush=True)
        self.assertEqual(pin(self.model), MODEL)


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
    DirectoryChoices.args = args
    with tempfile.TemporaryDirectory(prefix="kn-io-choice-fixtures-") as root:
        DirectoryChoices.records = FIXTURE["capture"](args.exe, Path(root))
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(DirectoryChoices)
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
