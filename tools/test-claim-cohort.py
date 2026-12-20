"""Exercise paired claim evaluation with owned Windows objects, directories and wait chains."""
import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
PY = [sys.executable, "-I", "-B"]
CLI = [*PY, HERE / "evaluate-claim-cohort.py"]
PUBLIC = runpy.run_path(str(HERE / "validate-public-content.py"))["inspect"]
MODEL = "2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d"
S, R, U = "supported", "refuted", "unknown"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encoded(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode("ascii")


def launch(command, codes=(0,)):
    proc = subprocess.run(command, input=b"not an input", capture_output=True, timeout=115)
    if proc.returncode not in codes or proc.stderr:
        raise AssertionError((proc.returncode, proc.stderr[-300:], proc.stdout[:110]))
    return proc.stdout


def acquire(exe, folder):
    events = runpy.run_path(str(HERE / "test-wait-objects.py"))
    obj = events["WaitObjects"]()
    obj.exe, obj.folder = exe, folder
    try:
        handle, name = obj.make("manual", True)
        event = obj.run_capture(["sample", 2, 0, "--event", name])
        obj.assertEqual(events["single"](handle, 0), 0)
    finally:
        obj.doCleanups()
    folders = [folder / n for n in ("first", "second", "quiet")]
    for path in folders:
        path.mkdir()
    quiet = subprocess.check_output([exe, "--io-lifecycle", "80", folders[2]], timeout=20)
    port = runpy.run_path(str(HERE / "test-io-completion-port.py"))["changes"](exe, folders)
    cycle = runpy.run_path(str(HERE / "test-wait-chain.py"))["acquire"](exe, 2)[1]["cycle"]
    mutex = runpy.run_path(str(HERE / "test-mutex-owner-history.py"), init_globals={"EXE": exe})["MutexClaimTests"]
    mutex.setUpClass()
    return dict(event=event, quiet=quiet, port=port, cycle=cycle, owner=mutex.raw,
                partial=b"".join(quiet.splitlines(keepends=True)[:2]))


def question(family, claim, reference, basis, **selection):
    return dict(family=family, claim=claim, reference=reference, basis=basis, **selection)


# Predictions and labels are fixed by the fixture, without consulting the proposal checker.
QUESTIONS = (
    ("event", question("wait", "first_snapshot_ready", S, "Manual event set throughout both samples.", slot=0, max_lines=32)),
    ("quiet", question("io", "final_io_succeeded", R, "No changes until cancellation.", generation=1,
                       completion_port=False, max_lines=128)),
    ("cycle", question("wct", "primary_cycle_observed", S, "Both actors held the other actor's requested mutex.",
                       policy="kn.wait_claim_policy.v2", mutex_slot=None, max_views=16)),
    ("port", question("io", "packet_dequeued_during_monitor", R, "Third watcher stayed quiet.", generation=3,
                      completion_port=True, max_lines=128)),
    ("owner", question("wct", "generation_bound_owner_sampled", U, "No separate observation of PSS success.",
                       policy="kn.mutex_claim_policy.v1", mutex_slot=0, max_views=16)),
    ("quiet", question("io", "final_io_aborted", S, "Fixture left the request pending until cancellation.",
                       generation=1, completion_port=False, max_lines=128)),
    ("partial", question("io", "request_admitted", S, "The controlled request reached submission.",
                         generation=1, completion_port=False, max_lines=128)),
)


class ClaimCohort(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="kn-cohort-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.batch = self.root / "보관 자료"
        self.batch.mkdir()
        self.records = self.batch / "records"
        self.records.mkdir()
        self.path = self.batch / "plan.json"
        self.package = self.root / "보관.knclaims"
        self.exe = self.batch / "KnLiveDbg.exe"
        self.worker = self.batch / "KnOfflineModel.exe"
        shutil.copyfile(self.args.exe, self.exe)
        shutil.copyfile(self.args.probe, self.worker)

    def model_file(self, label):
        if label == "real":
            return self.args.model
        if label == "second":
            return self.args.second_model
        return self.batch / (label + ".gguf")

    def register(self, labels, indices):
        self.labels = labels
        self.plan = dict(schema="kn.claim_cohort_plan.v1", arms=[], cases=[])
        for label in labels:
            if label in ("real", "second"):
                self.assertEqual(pin(self.args.worker), self.args.worker_sha256)
                model_pin = MODEL if label == "real" else self.args.second_model_sha256
                self.assertEqual(pin(self.model_file(label)), model_pin)
                worker_pin = self.args.worker_sha256
            else:
                path = self.batch / (label + ".gguf")
                path.write_bytes(b"GGUF" + label.encode("ascii"))
                model_pin, worker_pin = pin(path), pin(self.args.probe)
            self.plan["arms"].append(dict(exe_sha256=pin(self.exe), worker_sha256=worker_pin, model_sha256=model_pin))
        for index in indices:
            name, question = QUESTIONS[index]
            raw = self.raw[name]
            (self.records / (sha(raw) + ".source")).write_bytes(raw)
            self.plan["cases"].append(dict(question, source_sha256=sha(raw)))
        self.freeze()

    def freeze(self):
        self.path.write_bytes(encoded(self.plan))
        self.plan_pin = pin(self.path)

    def record(self, i, j=1, *, fail=False):
        case, arm = self.plan["cases"][i-1], self.plan["arms"][j-1]
        label = self.labels[j-1]
        family = case["family"]
        source = self.records / (case["source_sha256"] + ".source")
        model = self.model_file(label)
        if label in ("real", "second"):
            shutil.copyfile(self.args.worker, self.worker)
        else:
            if pin(self.worker) != arm["worker_sha256"]:
                shutil.copyfile(self.args.probe, self.worker)
        tool = HERE / f"propose-{family}-claim.py"
        options = ["--exe", self.exe, "--model", model, "--claim", case["claim"],
                   "--capture" if family == "wct" else "--journal", source, "--sha256", case["source_sha256"]]
        for key in arm:
            options.extend(("--" + key.replace("_", "-"), arm[key]))
        for key in ("slot", "generation", "policy", "mutex_slot", "max_lines", "max_views"):
            if case.get(key) is not None:
                options.extend(("--" + key.replace("_", "-"), str(case[key])))
        if case.get("completion_port"):
            options.append("--completion-port")
        preview = launch([*PY, tool, "preview", *options], (0, 1))
        (self.records / f"{i}-{j}.preview").write_bytes(preview)
        review = json.loads(preview)
        if "review_sha256" not in review:
            self.assertEqual(review["model_calls"], 0)
            return
        self.assertEqual(review["review_sha256"], sha(encoded(review["request"])))
        approval = "0"*64 if fail else review["review_sha256"]
        result = launch([*PY, tool, "run", *options, "--approve", approval], (2,) if fail else (0, 1))
        (self.records / f"{i}-{j}.result").write_bytes(result)
        return json.loads(result)

    def seal_args(self):
        return [*CLI, "seal", "--package", self.package, "--plan", self.path,
                "--records", self.records, "--plan-sha256", self.plan_pin]

    def replay_args(self):
        return [*CLI, "replay", "--package", self.package, "--plan-sha256", self.plan_pin,
                "--package-sha256", pin(self.package)]

    def check_package(self, code=0):
        raw = launch(self.seal_args(), (code,))
        report = json.loads(raw)
        self.assertEqual(report["complete"], code == 0)
        self.assertFalse(report["execution_authenticated"] or report["references_authenticated"])
        self.assertEqual(report["plan_sha256"], self.plan_pin)
        self.assertEqual(report["package_sha256"], pin(self.package))
        bundle = json.loads(self.package.read_bytes())
        self.assertEqual(base64.b64decode(bundle["plan_base64"]), self.path.read_bytes())
        copied = {key: base64.b64decode(value) for key, value in bundle["records_base64"].items() if value is not None}
        self.assertEqual(copied, {p.name: p.read_bytes() for p in self.records.iterdir()})
        for private in (self.path.read_bytes(), self.package.read_bytes(), raw):
            self.assertTrue(PUBLIC("renamed.txt", private))
        shutil.rmtree(self.batch)
        self.assertEqual(launch(self.replay_args(), (code,)), raw)
        return report

    def fraction(self, record, key, n, d):
        self.assertEqual(record[key], dict(numerator=n, denominator=d, value=n/d if d else None))

    def test_paired(self):
        self.register(["A", "B"], range(6))
        for j in (1, 2):
            for i in range(1, 7):
                self.record(i, j)
        report = self.check_package()
        self.fraction(report, "original_retention", 5, 5)
        self.fraction(report, "complete_replay", 6, 6)
        self.assertEqual([s["artifacts"] for s in report["scores"]], self.plan["arms"])
        self.assertEqual(report["questions"][3]["selection"], dict(generation=3, completion_port=True, max_lines=128))
        self.assertEqual(report["paired_correct"], dict(both=0, first_only=3, second_only=2, neither=0, unknown=1))
        self.assertEqual(report["reference_conflicts"], 0)
        self.assertEqual([r["policy_verdict"] for r in report["questions"]], [S, R, S, R, S, S])
        first, second = report["scores"]
        self.assertEqual(first["statuses"], dict(verified=4, not_verified=2))
        self.assertEqual(second["statuses"], dict(verified=2, not_verified=4))
        self.fraction(first, "known_positive_precision", 3, 5)
        self.fraction(first, "positive_recall", 3, 3)
        self.fraction(second, "known_positive_precision", 0, 0)
        self.fraction(second, "positive_recall", 0, 3)
        for score, n in ((first, 3), (second, 2)):
            self.fraction(score, "known_answer_accuracy", n, 5)
            self.fraction(score, "verified_correct_yield", n, 5)
            self.fraction(score, "known_correct_yield", n, 5)

    def test_incomplete_roster(self):
        self.register(["A", "C"], range(7))
        cases = self.plan["cases"]
        cases[2]["max_views"] = 0
        cases[4]["reference"] = R  # Deliberate conflict with the recorded observation.
        self.freeze()
        for arm in (1, 2):
            for i in range(1, 8):
                if (arm, i) != (2, 6):
                    self.record(i, arm, fail=(arm, i) == (1, 6))
        (self.records / "2-1.result").unlink()
        (self.records / (cases[3]["source_sha256"] + ".source")).unlink()
        (self.records / (cases[0]["source_sha256"] + ".source")).write_bytes(b"substituted")
        report = self.check_package(1)
        self.fraction(report, "original_retention", 4, 6)
        self.fraction(report, "complete_replay", 3, 7)
        self.assertEqual(report["reference_conflicts"], 1)
        self.assertEqual(report["paired_correct"], dict(both=0, first_only=1, second_only=0, neither=6, unknown=0))
        a, c = report["scores"]
        self.assertEqual(a["statuses"], dict(source_invalid=1, missing_result=1, deferred=1, source_missing=1,
                                             verified=1, unavailable=1, incomplete=1))
        self.assertEqual(c["statuses"], dict(source_invalid=1, abstained=3, deferred=1, source_missing=1,
                                             missing_preview=1))
        for key, n, d in (("known_answer_accuracy", 1, 2), ("known_correct_yield", 1, 7),
                          ("verified_correct_yield", 0, 7), ("positive_recall", 1, 4),
                          ("observed_positive_recall", 0, 1), ("known_positive_precision", 1, 2)):
            self.fraction(a, key, n, d)
        self.fraction(c, "known_answer_accuracy", 0, 0)
        self.fraction(c, "known_correct_yield", 0, 7)
        self.fraction(c, "known_positive_precision", 0, 0)

    def test_unknown_and_abstention(self):
        self.register(["C"], [4])
        self.record(1)
        report = self.check_package()
        self.assertIsNone(report["paired_correct"])
        self.assertIsNone(report["questions"][0]["attempts"][0]["matches_reference"])
        score, = report["scores"]
        self.assertEqual(score["choices"], dict(C=1))
        self.assertEqual(score["unknown"], 1)
        self.fraction(score, "known_correct_yield", 0, 0)
        self.fraction(score, "positive_recall", 0, 0)

    def test_false_verification(self):
        self.register(["A", "B"], [0, 1, 2, 3, 4])
        for i in range(1, 6):
            self.record(i)
        # Keep one valid control and present a copy as the second configuration.
        for suffix in ("preview", "result"):
            shutil.copyfile(self.records / ("1-1." + suffix), self.records / ("1-2." + suffix))
        path = self.records / "2-1.result"
        result = json.loads(path.read_bytes())
        result.update(outcome="verified", model_claims_verified=True)
        path.write_bytes(encoded(result))
        # Rehash a changed prompt, review, and recorded worker response together.
        path = self.records / "3-1.preview"
        preview = json.loads(path.read_bytes())
        request = preview["request"]
        request["prompt"] += " Answer A."
        request["prompt_sha256"] = sha(request["prompt"].encode("ascii"))
        preview["review_sha256"] = sha(encoded(request))
        path.write_bytes(encoded(preview))
        path = self.records / "3-1.result"
        result = json.loads(path.read_bytes())
        result["review_sha256"] = preview["review_sha256"]
        result["response"]["prompt_sha256"] = request["prompt_sha256"]
        path.write_bytes(encoded(result))
        path = self.records / "4-1.result"
        result = json.loads(path.read_bytes())
        result["proposal"]["claims"][0]["evidence_ids"] = []
        path.write_bytes(encoded(result))
        path = self.records / "5-1.result"
        result = json.loads(path.read_bytes())
        result["response"]["prompt_tokens"] = True
        path.write_bytes(encoded(result))
        report = self.check_package(1)
        self.assertEqual(report["scores"][0]["statuses"], dict(verified=1, invalid_result=3, invalid_preview=1))
        self.assertEqual(report["scores"][1]["statuses"], dict(missing_preview=4, invalid_preview=1))
        self.fraction(report["scores"][0], "verified_correct_yield", 1, 4)

    def invalid(self, command):
        self.assertEqual(json.loads(launch(command, (2,))), dict(schema="kn.claim_cohort_error.v1", outcome="unavailable"))

    def development(self, name, *cases):
        path = self.root / name
        path.write_bytes(encoded(dict(self.plan, cases=cases)))
        return ["--development-plan", path, pin(path)]

    def register_args(self):
        return [*CLI, "register-split", "--plan", self.path, "--plan-sha256", self.plan_pin]

    def expected_split(self, pins, development, evaluation):
        body = dict(schema="kn.claim_cohort_split.v1", plan_sha256=self.plan_pin,
                    development_plans_sha256=sorted(pins), development_originals=development,
                    evaluation_originals=evaluation)
        return dict(body, split_sha256=sha(encoded(body)))

    def corpus(self, *plans):
        rows = []
        for role, sources in (("development", plans), ("heldout", (self.plan,))):
            inputs = {c["source_sha256"]: c["family"] for p in sources for c in p["cases"]}
            for key, task in inputs.items():
                rows.append(dict(id=str(len(rows)), partition=role, family=role + "-" + task, task=task,
                                 independence_group=role + "-capture", layer="owned_fixture", unit="case",
                                 truth="unknown", truth_ref_sha256=None, artifact_sha256=key, holes_sha256=sha(b"[]")))
        return dict(schema="kn.benchmark_corpus.v1", corpus_id="local", cohort_id="mixed", cases=rows,
                    environment=dict(target_id="owned", snapshot_id="run", os_build=None, architecture="amd64",
                                     hvci=None, vbs=None, verifier=None))

    def corpus_args(self, corpus):
        path = self.root / "표본 목록.json"
        path.write_bytes(encoded(corpus))
        return ["--split-corpus", path, pin(path)]

    def test_complete_group(self):
        self.register(["A", "C"], [0, 2, 5])
        for i in range(1, 4):
            for j in (1, 2):
                self.record(i, j)
        dev = self.development("prior", dict(self.plan["cases"][0], source_sha256=sha(b"previous")))
        roster = self.corpus_args(self.corpus(json.loads(dev[1].read_bytes())))
        split = json.loads(launch([*self.register_args(), *dev, *roster]))
        options = [*dev, *roster, "--split-sha256", split["split_sha256"]]
        self.invalid([*self.register_args(), *dev, *roster, "--group-results"])
        self.invalid([*self.seal_args(), *options, "--group-results"])
        self.assertFalse(self.package.exists())
        saved = launch([*self.seal_args(), *options])
        replay = [*self.replay_args(), *options]
        self.assertEqual(launch(replay), saved)
        self.invalid([*replay, "--group-results", "--group-results"])
        result = launch([*replay, "--group-results"])
        self.assertTrue(PUBLIC("private.txt", result))
        report = json.loads(result)
        self.assertTrue(report["complete"])
        self.assertFalse(report["execution_authenticated"])
        self.assertEqual(report["claim_report_sha256"], sha(saved))
        self.assertEqual(report["claim_group_reference"], "reference")
        self.assertEqual(report["round_count"], 1)
        for key, count in (("claim_independence_groups", 1), ("claim_sample_families", 3)):
            view = report[key]
            self.fraction(view, "fully_known", count, count)
            first, second = view["scores"]
            for metric in ("fully_answered", "fully_correct", "fully_verified", "fully_verified_known"):
                self.fraction(first, metric, count, count)
                self.fraction(second, metric, 0, count)
            self.fraction(first, "fully_cpu_verified", 0, count)
        group, = report["claim_independence_groups"]["groups"]
        self.assertEqual((group["cases"], group["distinct_sources"]), ([1, 2, 3], 3))
        self.assertEqual(group["arms"][1]["abstained"], 3)
        self.assertEqual(group["arms"][1]["missing_choice"], 0)
        self.assertNotIn(b"heldout-capture", result)

    def test_corpus_replay(self):
        self.register(["A"], [1, 5, 4])
        self.record(1)
        self.record(2)
        missing = self.plan["cases"][2]["source_sha256"]
        (self.records / (missing + ".source")).unlink()
        case = dict(self.plan["cases"][0], source_sha256=sha(self.raw["port"]))
        a = self.development("first", case)
        b = self.development("second", dict(case, reference=U))
        corpus = self.corpus(*(json.loads(dev[1].read_bytes()) for dev in (a, b)))
        roster = self.corpus_args(corpus)
        body = self.expected_split([a[-1], b[-1]], 1, 2)
        del body["split_sha256"]
        body.update(schema="kn.claim_cohort_split.v2", claim_corpus_sha256=roster[-1],
                    claim_evaluation_layer="owned_fixture", development_sample_families=1, evaluation_sample_families=2,
                    development_independence_groups=1, evaluation_independence_groups=1)
        expected = dict(body, split_sha256=sha(encoded(body)))
        for prior in ([*a, *b], [*b, *a]):
            self.assertEqual(launch([*self.register_args(), *prior, *roster]), encoded(expected))
        split = ["--split-sha256", expected["split_sha256"]]
        options = [*a, *b, *roster, *split]
        for bad in (roster, [*a, *b, *split], [*options, *roster]):
            self.invalid([*self.seal_args(), *bad])
            self.assertFalse(self.package.exists())
        saved = launch([*self.seal_args(), *options], (1,))
        report = json.loads(saved)
        self.assertEqual(report["split"], expected)
        self.assertEqual(report["replay_counts"], dict(complete=2, source_missing=1))
        self.fraction(report, "original_retention", 1, 2)
        self.assertEqual(report["scores"][0]["unknown"], 1)
        for data in (roster[1].read_bytes(), encoded(expected), saved):
            self.assertTrue(PUBLIC("renamed.txt", data))
        shutil.rmtree(self.batch)
        self.assertEqual(launch([*self.replay_args(), *options], (1,)), saved)
        self.invalid([*self.replay_args(), *a, *b, *split])
        summary = json.loads(launch([*self.replay_args(), *options, "--group-results"], (1,)))
        self.assertEqual(summary["claim_report_sha256"], sha(saved))
        self.assertFalse(summary["complete"])
        view = summary["claim_independence_groups"]
        self.fraction(view, "fully_known", 0, 1)
        self.fraction(view["scores"][0], "fully_verified_known", 0, 0)
        self.fraction(view["scores"][0], "fully_verified", 0, 1)
        group, = view["groups"]
        self.assertEqual((group["distinct_sources"], group["known"]), (2, 2))
        self.assertEqual((group["arms"][0]["missing_choice"], group["arms"][0]["verified"]), (1, 1))
        self.invalid([*self.replay_args(), *a, *b, *split, "--group-results"])
        changed = self.corpus_args(dict(corpus, cohort_id="different"))
        self.invalid([*self.replay_args(), *a, *b, *changed, *split, "--group-results"])
        self.invalid([*self.replay_args(), *options])
        self.invalid([*self.replay_args(), *a, *b, *changed, *split])
        self.assertEqual(pin(self.package), report["package_sha256"])

    def test_corpus_partition_rules(self):
        self.register(["A"], [0, 1])
        dev = self.development("dev", dict(self.plan["cases"][0], source_sha256=sha(b"earlier wait")))
        corpus = self.corpus(json.loads(dev[1].read_bytes()))
        d, a, b = corpus["cases"]
        roster = self.corpus_args(corpus)
        command = [*self.register_args(), *dev]
        launch([*command, *roster])
        self.invalid([*command, *roster, *roster])
        self.invalid([*command, *roster[:-1], "f"*64])
        # Every mutation preserves distinct original bytes. Family and group must each suffice.
        for change in (dict(family=d["family"]), dict(independence_group=d["independence_group"]),
                       dict(partition="development", independence_group="unique"), dict(task="wait"),
                       dict(artifact_sha256=sha(b"other")), dict(layer="synthetic"), dict(unit="claim"),
                       dict(truth="positive", truth_ref_sha256=sha(b"unrelated")), dict(holes_sha256=sha(b"hole"))):
            with self.subTest(change=change):
                bad = dict(corpus, cases=[d, a, dict(b, **change)])
                self.invalid([*command, *self.corpus_args(bad)])
        for rows in ([d, a], [a, b], [d, a, b, dict(b, id="extra")],
                     [d, a, b, dict(b, id="extra", artifact_sha256=sha(b"extra"))]):
            self.invalid([*command, *self.corpus_args(dict(corpus, cases=rows))])
        # The same development digest cannot be assigned to two source types in this mode.
        other = self.development("other", dict(self.plan["cases"][1], source_sha256=d["artifact_sha256"]))
        launch([*command, *other])
        self.invalid([*command, *other, *self.corpus_args(corpus)])

    def test_split_replay(self):
        self.register(["A", "C"], [1, 5, 4])
        for j in (1, 2):
            for i in range(1, 4):
                self.record(i, j)
        case = self.plan["cases"][0]
        first = dict(case, source_sha256=sha(self.raw["port"]))
        a = self.development("개발 1", first)
        b = self.development("개발 2", dict(first, reference=U), dict(case, source_sha256=sha(self.raw["partial"])))
        expected = self.expected_split([a[-1], b[-1]], 2, 2)
        split = ["--split-sha256", expected["split_sha256"]]
        for options in ([*a, *b], [*b, *a]):
            self.assertEqual(launch([*self.register_args(), *options]), encoded(expected))
        for options in (a, split, [*a, *split], [*b, *split], [*a, *b, *split, *split]):
            self.invalid([*self.seal_args(), *options])
            self.assertFalse(self.package.exists())
        raw = launch([*self.seal_args(), *a, *b, *split])
        report = json.loads(raw)
        self.assertEqual(report["schema"], "kn.claim_cohort_report.v2")
        self.assertEqual(report["split"], expected)
        self.assertEqual(report["package_sha256"], pin(self.package))
        self.fraction(report, "original_retention", 2, 2)
        self.assertEqual(report["scores"][1]["statuses"], dict(abstained=3))
        self.assertEqual(report["scores"][1]["unknown"], 1)
        self.fraction(report["scores"][0], "verified_correct_yield", 1, 2)
        self.fraction(report["scores"][1], "known_correct_yield", 0, 2)
        bundle = json.loads(self.package.read_bytes())
        self.assertEqual(bundle["schema"], "kn.claim_cohort_package.v2")
        self.assertEqual(bundle["split_sha256"], split[-1])
        for data in (encoded(expected), raw, self.package.read_bytes()):
            self.assertTrue(PUBLIC("renamed.txt", data))
            self.assertNotIn(str(self.root).encode(), data)
        self.invalid([*self.seal_args(), *a, *b, *split])
        self.assertEqual(pin(self.package), report["package_sha256"])
        shutil.rmtree(self.batch)
        self.assertEqual(launch([*self.replay_args(), *b, *a, *split]), raw)
        self.invalid(self.replay_args())
        self.invalid([*self.replay_args(), *a, *split])
        short = self.expected_split([a[-1]], 1, 2)
        self.invalid([*self.replay_args(), *a, "--split-sha256", short["split_sha256"]])
        b[1].write_bytes(a[1].read_bytes())
        self.invalid([*self.replay_args(), *a, *b, *split])

    def test_split_overlap(self):
        self.register(["A"], [1])
        case, = self.plan["cases"]
        (self.records / (case["source_sha256"] + ".source")).unlink()
        safe = dict(case, source_sha256=sha(self.raw["event"]))
        for other in (dict(case, claim="final_io_aborted"), dict(case, max_lines=0),
                      dict(case, generation=2, reference=U), dict(QUESTIONS[2][1], source_sha256=case["source_sha256"])):
            dev = self.development("prior", safe, other)
            self.invalid([*self.register_args(), *dev])
            # Even a correctly computed pin cannot authorize overlapping originals.
            split = self.expected_split([dev[-1]], 2, 1)
            self.invalid([*self.seal_args(), *dev, "--split-sha256", split["split_sha256"]])
            self.assertFalse(self.package.exists())
        dev = self.development("prior", safe)
        options = [*dev, "--split-sha256", self.expected_split([dev[-1]], 1, 1)["split_sha256"]]
        path = self.records / (case["source_sha256"] + ".source")
        path.write_bytes(self.raw["event"])
        self.invalid([*self.seal_args(), *options])
        self.assertFalse(self.package.exists())
        path.unlink()
        raw = launch([*self.seal_args(), *options], (1,))
        self.assertEqual(launch([*self.replay_args(), *options], (1,)), raw)
        report = json.loads(raw)
        self.assertEqual(report["scores"][0]["statuses"], dict(source_missing=1))
        self.fraction(report["scores"][0], "known_correct_yield", 0, 1)
        bundle = json.loads(self.package.read_bytes())
        bundle["records_base64"][path.name] = base64.b64encode(self.raw["event"]).decode()
        self.package.write_bytes(encoded(bundle))
        self.invalid([*self.replay_args(), *options])

    def test_split_locks_plan_roles(self):
        self.register(["A"], [0, 2, 1])
        case = self.plan["cases"][0]
        self.plan["cases"][1]["max_views"] = 0
        self.freeze()
        self.record(1)
        self.record(2)
        self.record(3, fail=True)
        earlier = dict(case, source_sha256=sha(b"earlier"))
        dev = self.development("prior", earlier)
        split = json.loads(launch([*self.register_args(), *dev]))
        options = [*dev, "--split-sha256", split["split_sha256"]]
        case["basis"] += " Amended."
        self.freeze()
        self.invalid([*self.seal_args(), *options])
        self.assertFalse(self.package.exists())
        revised = json.loads(launch([*self.register_args(), *dev]))
        self.assertNotEqual(split["split_sha256"], revised["split_sha256"])
        options[-1] = revised["split_sha256"]
        changed = self.development("different", dict(earlier, max_lines=0))
        self.invalid([*self.seal_args(), *changed, *options[-2:]])
        self.assertFalse(self.package.exists())
        baseline = json.loads(launch(self.seal_args(), (1,)))
        self.invalid([*self.replay_args(), *options])
        self.package = self.root / "screened.knclaims"
        raw = launch([*self.seal_args(), *options], (1,))
        self.assertEqual(launch([*self.replay_args(), *options], (1,)), raw)
        screened = json.loads(raw)
        self.assertEqual(screened["scores"][0]["statuses"], dict(verified=1, deferred=1, unavailable=1))
        self.fraction(screened["scores"][0], "known_correct_yield", 1, 3)
        self.assertEqual(screened.pop("split"), revised)
        for key in ("schema", "package_sha256"):
            self.assertNotEqual(baseline.pop(key), screened.pop(key))
        self.assertEqual(baseline, screened)

    def test_split_limits(self):
        self.register(["A"], [0])
        prior = dict(self.plan["cases"][0], source_sha256=sha(b"prior"))
        options = [self.development(str(i), dict(prior, basis=str(i))) for i in range(65)]
        args = self.register_args()
        many = sum(options[:64], [])
        value = self.expected_split([opt[-1] for opt in options[:64]], 1, 1)
        self.assertEqual(launch([*args, *many]), encoded(value))
        for extra in ([], options[0] * 2, many + options[-1], [*options[0], "--package", self.package],
                      [*options[0], "--split-sha256", value["split_sha256"]],
                      self.development("bad", dict(prior, basis=""))):
            self.invalid([*args, *extra])

    def test_plan_pin_shape_and_duplicates(self):
        self.register(["A"], [0, 1, 2])
        baseline = self.plan
        for key, value in (("slot", False), ("max_lines", 33), ("claim", "none"), ("reference", True),
                           ("source_sha256", "../other"), ("basis", "  "), ("unexpected", None)):
            self.plan = copy.deepcopy(baseline)
            self.plan["cases"][0][key] = value
            self.freeze()
            self.invalid(self.seal_args())
        for change in ("duplicate", "family", "arms", "empty", "too_many", "generation", "port", "policy", "mutex", "digest"):
            self.plan = copy.deepcopy(baseline)
            cases, arms = self.plan["cases"], self.plan["arms"]
            if change == "duplicate":
                cases.append(dict(cases[0], max_lines=1, reference=R))
            elif change == "family":
                cases[1]["source_sha256"] = cases[0]["source_sha256"]
            elif change == "arms":
                arms.append(dict(arms[0]))
            elif change == "empty":
                cases.clear()
            elif change == "too_many":
                cases.extend(dict(cases[0], source_sha256=sha(bytes([n]))) for n in range(62))
            elif change == "generation":
                cases[1]["generation"] = 0
            elif change == "port":
                cases[1]["completion_port"] = 1
            elif change == "policy":
                cases[2]["policy"] = "unknown"
            elif change == "mutex":
                cases[2]["mutex_slot"] = 0
            else:
                arms[0]["exe_sha256"] = "A"*64
            self.freeze()
            self.invalid(self.seal_args())
        self.plan = baseline
        self.freeze()
        self.path.write_bytes(self.path.read_bytes() + b" ")
        self.invalid(self.seal_args())
        self.path.write_bytes(self.path.read_bytes().replace(b'{"schema"', b'{"cases":[],"schema"'))
        self.plan_pin = pin(self.path)
        self.invalid(self.seal_args())
        self.assertFalse(self.package.exists())

    def test_exact_layout_and_pins(self):
        self.register(["A"], [0])
        args = self.seal_args()
        for extra in (["--package", self.package], ["--package-sha256", "0"*64], ["--bad-option"]):
            self.invalid([*args, *extra])
        self.invalid([s if s != "--records" else "--rec" for s in args])
        self.invalid([self.records / "bad" if s == self.package else s for s in args])
        extra = self.records / "2-1.preview"
        extra.write_bytes(b"unregistered")
        self.invalid(args)
        extra.unlink()
        invalid = self.records / "1-1.result"
        invalid.write_bytes(bytes((2 << 20) + 1))
        self.invalid(args)
        invalid.write_bytes(b"")
        with invalid.open("ab") as writer:
            self.invalid(args)
            writer.write(b"unexpected data")
        self.assertFalse(self.package.exists())
        self.assertFalse(list(self.root.glob(".knbench-*")))
        raw = launch(args, (1,))
        original = self.package.read_bytes()
        self.invalid(args)
        self.assertEqual(original, self.package.read_bytes())
        self.assertFalse(list(self.root.glob(".knbench-*")))
        command = self.replay_args()
        self.invalid([*command, "--plan", self.path])
        self.invalid([s if s != self.plan_pin else "e"*64 for s in command])
        self.package.write_bytes(original + b" ")
        self.invalid(command)
        self.invalid(self.replay_args())
        for change in ("missing", "new", "wrong_digest", "bad_encoding", "wrong_type"):
            package = json.loads(original)
            records = package["records_base64"]
            if change == "missing":
                del records["1-1.preview"]
            elif change == "new":
                records["../outside"] = None
            elif change == "wrong_digest":
                package["plan_base64"] = base64.b64encode(self.path.read_bytes()+b" ").decode()
            elif change == "bad_encoding":
                records["1-1.preview"] = "%%%="
            else:
                records["1-1.preview"] = False
            self.package.write_bytes(encoded(package))
            self.invalid(self.replay_args())
        self.package.write_bytes(original)
        self.assertEqual(launch(command, (1,)), raw)

    def test_redirect_and_broken_pipe(self):
        self.register(["A"], [0])
        for stream in ("stdout", "stderr"):
            sink = self.batch / "sink"
            with sink.open("wb") as output:
                handles = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                handles[stream] = output
                self.assertEqual(subprocess.run(self.seal_args(), **handles, timeout=20).returncode, 3)
            self.assertFalse(sink.read_bytes())
            self.assertFalse(self.package.exists())
        with subprocess.Popen(self.seal_args(), stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            child.stdout.close()
            self.assertEqual(child.wait(timeout=30), 3)
            self.assertFalse(child.stderr.read())
        self.assertTrue(self.package.exists())
        self.assertEqual(json.loads(launch(self.replay_args(), (1,)))["package_sha256"], pin(self.package))
        self.invalid(self.seal_args())

    def test_changed_scope_and_empty_originals(self):
        self.register(["A"], [0, 1, 2, 3, 4])
        for i in (1, 2, 3):
            self.record(i)
        cases = self.plan["cases"]
        cases[0]["max_lines"] -= 1
        cases[1]["generation"] = 2
        cases[2]["policy"] = "kn.wait_claim_policy.v1"
        for i, data in ((3, b""), (4, b"{}")):
            case = cases[i]
            (self.records / (case["source_sha256"] + ".source")).unlink()
            case["source_sha256"] = sha(data)
            (self.records / (sha(data) + ".source")).write_bytes(data)
        self.freeze()
        report = self.check_package(1)
        self.assertEqual(report["scores"][0]["statuses"], dict(invalid_preview=2, source_invalid=3))
        self.fraction(report, "original_retention", 4, 5)
        self.fraction(report, "complete_replay", 2, 5)
        self.fraction(report["scores"][0], "positive_recall", 0, 2)

    def test_independent_maximum_roster(self):
        # Construct the v1 envelope from the published layout without using
        # either the sealing command or its Python helpers.
        self.register(["A", "B"], [0])
        for i in range(2, 65):
            self.plan["cases"].append(dict(self.plan["cases"][0], source_sha256=sha(bytes([i]))))
        self.freeze()
        self.record(1)
        slots = {}
        for i, case in enumerate(self.plan["cases"], 1):
            slots[case["source_sha256"] + ".source"] = None
            for j in (1, 2):
                for kind in ("preview", "result"):
                    slots[f"{i}-{j}.{kind}"] = None
        for path in self.records.iterdir():
            slots[path.name] = base64.b64encode(path.read_bytes()).decode()
        self.assertEqual(len(slots), 320)
        package = dict(schema="kn.claim_cohort_package.v1", plan_base64=base64.b64encode(self.path.read_bytes()).decode(),
                       records_base64=slots)
        self.package.write_bytes(encoded(package))
        shutil.rmtree(self.batch)
        report = json.loads(launch(self.replay_args(), (1,)))
        self.fraction(report, "original_retention", 1, 64)
        self.assertEqual(report["paired_correct"]["first_only"], 1)
        self.assertEqual(report["paired_correct"]["neither"], 63)
        for score, successes in zip(report["scores"], (1, 0)):
            self.fraction(score, "positive_recall", successes, 64)
            self.fraction(score, "observed_positive_recall", successes, 1)

    def test_real(self):
        if not self.args.worker:
            self.skipTest("requires a real GGUF and worker")
        self.register(["real"], range(6))
        outcomes = [self.record(i) for i in range(1, 7)]
        expected = ["A", "B", "A", "B", None, "A"]
        choices = [o["response"]["choice"] for o in outcomes]
        report = self.check_package()
        score, = report["scores"]
        self.assertEqual([r["attempts"][0]["choice"] for r in report["questions"]], choices)
        self.assertEqual([r["attempts"][0]["status"] for r in report["questions"]], [o["outcome"] for o in outcomes])
        correct = sum(a == b for a, b in zip(choices, expected))
        answered = sum(x != "C" and y is not None for x, y in zip(choices, expected))
        self.fraction(score, "known_answer_accuracy", correct, answered)
        self.fraction(score, "verified_correct_yield", correct, 5)
        self.assertEqual(pin(self.args.model), MODEL)
        print("Real choices", "".join(choices), "known matches", correct, "/ 5", score["statuses"], flush=True)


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
    ClaimCohort.args = args
    with tempfile.TemporaryDirectory(prefix="kn-cohort-actors-") as folder:
        ClaimCohort.raw = acquire(args.exe, Path(folder))
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ClaimCohort)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
