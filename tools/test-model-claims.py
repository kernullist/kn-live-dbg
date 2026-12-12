"""Verify pinned, single-claim local model assessments and the independent package checker."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess


MODEL = "2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d"
IMAGE = {
    "difference_in_compared_bytes": ("compared_bytes", "changed_bytes"),
    "recorded_extent_fully_compared": ("extent_bytes", "compared_bytes", "excluded_bytes", "unreadable_bytes", "unobserved_bytes"),
    "qualified_match_across_recorded_extent": ("extent_bytes", "compared_bytes", "changed_bytes", "reference_qualified"),
}
IRP = {
    "supplied_inventory_marked_complete": ("supplied_threads", "threads_visited", "qualified_replay", "complete_for_supplied_inventory"),
    "requests_retained": ("irps_inspected", "requests_retained"),
    "unstable_observations_recorded": ("unstable_observations",),
    "original_claims_omitted": ("recorded_claims/claims_possible", "recorded_claims/claims_emitted", "recorded_claims/claims_omitted"),
    "contradiction_in_emitted_claims": ("recorded_claims/claims_emitted", "recorded_claims/contradicted"),
}
QUESTIONS = {
    "difference_in_compared_bytes": "Did any compared byte differ?",
    "recorded_extent_fully_compared": "Was every byte of the recorded extent compared?",
    "qualified_match_across_recorded_extent": "Did the entire recorded extent match a qualified reference? One qualified difference rules out a match.",
    "supplied_inventory_marked_complete": "Was the replay marked complete for the supplied thread inventory?",
    "requests_retained": "Was at least one IRP retained?",
    "unstable_observations_recorded": "Was any unstable observation recorded?",
    "original_claims_omitted": "Did the original report omit any claims?",
    "contradiction_in_emitted_claims": "Did the original report contradict any emitted claim?",
}


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def saved(root):
    return {p.name: digest(p) for p in root.iterdir()}


def check_review(preview, inputs, manifest, facts):
    _, model_hash, worker_hash, _, claim = inputs
    package = json.loads(facts)
    request = preview["request"]
    assert preview == dict(schema="kn.offline_claim_review.v1", review_sha256=sha(encode(request)), request=request)
    fields = (IMAGE | IRP)[claim]
    if fields[0].startswith("recorded_claims/") and package["recorded_claims"] is None:
        fields = ("recorded_claims",)
    prefix = f"kn.disclosure_fact.v1\n{sha(manifest)}\n{sha(facts)}\n"
    ids = {"/" + key: sha((prefix + "/" + key).encode()) for key in fields}
    choices = {}
    for label, verdict in (("A", "supported"), ("B", "refuted")):
        row = dict(claim=claim, verdict=verdict, evidence_ids=list(ids.values()))
        choices[label] = dict(schema="kn.disclosure_claim_proposal.v1", policy="kn.disclosure_claim_policy.v1",
                              manifest_sha256=sha(manifest), facts_sha256=sha(facts), claims=[row])
    choices["C"] = None
    lines = request["prompt"].splitlines()
    assert lines[:2] == ["Assess one historical claim.", QUESTIONS[claim]]
    assert lines[2] == "Use all the listed facts. Null means unknown."
    expected = []
    for key in fields:
        value = package
        for part in key.split("/"):
            value = value[part]
        expected.append(f"/{key} = " + (value if isinstance(value, str) else json.dumps(value)))
    assert lines[3:-4] == expected and lines[-4:] == ["Answer with one letter.", "A. Yes, supported by these facts.",
                                                       "B. No, refuted by these facts.", "C. Insufficient evidence."]
    assert package["redaction_id"] not in request["prompt"] and "\\" not in request["prompt"]
    assert request == dict(schema="kn.offline_claim_request.v1", worker_sha256=worker_hash, model_sha256=model_hash,
                           manifest_sha256=sha(manifest), facts_sha256=sha(facts), claim=claim, prompt=request["prompt"],
                           evidence=[dict(id=ids[k], pointer=k) for k in sorted(ids)], choices=choices,
                           max_model_calls=1, live_reads=False, transfer_authorized=False)


def exercise(args, folder, runner):
    producer = runner.cli
    reader = folder / "KnLiveDbg.exe"
    shutil.copyfile(args.reader or producer, reader)
    if args.reader:
        for dll in args.reader.parent.glob("clang_rt.asan_dynamic*.dll"):
            shutil.copyfile(dll, folder / dll.name)
    runner.cli = reader
    worker = folder / "KnOfflineModel.exe"
    fixtures, irps = args.slices.resolve(strict=True), args.irps.resolve(strict=True)
    inspect = runpy.run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]
    run = runner.run
    baseline = {}
    checks = 0

    def private(data):
        assert "private-evidence-bundle" in {item["rule"] for item in inspect("renamed.txt", data)}

    def make(name, family, source, encrypted=False):
        root = folder / ("private counts " + name)
        flags = [] if encrypted else ["/acl-only"]
        record = json.loads(run(producer, "--offline", "!kmon", "redact-" + family, source, root, *flags, "/json"))
        assert record["status"] == "ready"
        if encrypted:
            assert all(ctypes.windll.kernel32.GetFileAttributesW(str(p)) & 0x4000 for p in (root, *root.iterdir()))
        baseline[root] = saved(root)
        return root

    def command(*argv, **kw):
        return run(reader, "--offline", "ai", "propose", *argv, **kw)

    def preview(inputs):
        raw = command("preview", *inputs)
        obj = json.loads(raw)
        root = inputs[3]
        check_review(obj, inputs, (root / "redaction.knredact").read_bytes(), (root / "facts.knshare").read_bytes())
        private(raw)
        private(encode(obj["request"]))
        return obj

    def assess(inputs, expected=None, console=False):
        nonlocal checks
        review = preview(inputs)
        pin = review["review_sha256"]
        r = command("run", *inputs, pin.upper(), assessment=True)
        obj = json.loads(r.stdout)
        request = review["request"]
        label = obj["choice"]
        assert label in {"A", "B", "C"}
        if expected is not None:
            assert label == inputs[0].read_bytes()[4:5].decode() and obj["prompt_tokens"] == 42
        proposal = request["choices"][label]
        verified = False
        investigation = None
        if proposal:
            comparison = run(reader, "--offline", "ai", "check-claims", inputs[3], proposal=encode(proposal), assessment=True)
            assert comparison.returncode == r.returncode
            check = json.loads(comparison.stdout)
            assert check["proposal_sha256"] == sha(encode(proposal))
            assert check["plan"]["selected_claims"] == [inputs[-1]]
            assert len(check["checks"]) == 1 and check["checks"][0]["claim"] == inputs[-1]
            verified = check["all_verified"]
            assert verified == (check["checks"][0]["result"] == "verified")
            investigation = check
            checks += 1
        outcome = "abstained" if label == "C" else "verified" if verified else "not_verified"
        assert r.returncode == (0 if verified else 1)
        assert obj == dict(schema="kn.offline_claim_assessment.v1", review_sha256=pin, worker_sha256=inputs[2],
                           model_sha256=inputs[1], manifest_sha256=request["manifest_sha256"], facts_sha256=request["facts_sha256"],
                           claim=inputs[-1], prompt_sha256=sha(request["prompt"].encode()), prompt_tokens=obj["prompt_tokens"],
                           choice=label, outcome=outcome, model_claims_verified=verified, proposal=proposal, investigation=investigation)
        if expected is not None:
            assert outcome == expected, (inputs[-1], outcome, expected)
        private(r.stdout)
        if console and not args.reader:
            runner.interactive("preview", *inputs, expected=encode(review))
            runner.interactive("run", *inputs, pin, expected=r.stdout)
        assert saved(inputs[3]) == baseline[inputs[3]]
        return review, obj

    def sweep(case):
        return fixtures / ("sweep_" + case) / "image-sweeps" / "sweep-7-1.knsweep"

    clean = make("clean", "image", sweep("clean"))
    modified = make("modified", "image", sweep("modified"), args.efs)
    gap = make("gap", "image", sweep("gap"))
    raw = make("raw", "irp", irps / "case-1.knirp")
    published = folder / "reviewed.knirp"
    for reference in irps.glob("irp-reference-*.knblob"):
        shutil.copyfile(reference, folder / reference.name)
    run(args.publisher.resolve(strict=True), "--publish-irp", irps / "case-21.knirp", published)
    wrapped = make("wrapped", "irp", published)
    if not args.reader:
        help_text = run(reader, "--help")
        assert b"--offline ai propose preview" in help_text and b"--offline ai propose run" in help_text
        caps = json.loads(run(reader, "--mode", "offline", "--capabilities"))["capabilities"]
        assert [r["backend"] for r in caps if r["operation"] == "offline_claim_proposal"] == ["local_cpu"]

    difference, coverage, match = IMAGE
    if args.model:
        assert digest(args.worker) == args.worker_sha256.lower() and digest(args.model) == MODEL
        for root, claim in ((clean, difference), (modified, difference), (raw, "requests_retained")):
            shutil.copyfile(args.worker, worker)
            inputs = args.model.resolve(strict=True), MODEL, digest(worker), root, claim
            review, result = assess(inputs)
            print(f"[model.claim] {claim} choice={result['choice']} outcome={result['outcome']}")
            assert 0 < result["prompt_tokens"] <= 1440
            assert digest(worker) == args.worker_sha256.lower()
        wait = runpy.run_path(str(Path(__file__).with_name("test-offline-inference.py")))["wait_for_owned_worker"]
        shared = folder / "second writer.json"
        marker = b"preserve earlier bytes"
        with shared.open("xb") as target:
            with subprocess.Popen([reader, "--offline", "ai", "propose", "run", *inputs, review["review_sha256"]],
                                  env=runner.env, cwd=folder, stdin=subprocess.DEVNULL,
                                  stdout=target, stderr=subprocess.PIPE) as broker:
                wait(broker)
                with shared.open("ab") as writer:
                    writer.write(marker)
                _, error = broker.communicate(timeout=95)
                assert broker.returncode == 1 and b"empty output file outside" in error, (broker.returncode, error)
        assert shared.read_bytes() == marker
        print("[model.claim] preserved a second writer's output after worker start")
        assert digest(args.model) == MODEL
        if args.previous_worker:
            shutil.copyfile(args.previous_worker, worker)
            legacy = inputs[:2] + (digest(worker),) + inputs[3:]
            pin = preview(legacy)["review_sha256"]
            assert pin != review["review_sha256"]
            command("run", *legacy, review["review_sha256"], status=1)
            error = command("run", *legacy, pin, status=1, diagnostic=True)
            assert b"worker_failed" in error.stderr
            print("[model.claim] older text-only worker refused")

    shutil.copyfile(args.probe, worker)
    probe_pin = digest(worker)
    models = {}

    def parts(code, root=modified, claim=difference):
        if code not in models:
            file = folder / f"controlled {code}.gguf"
            file.write_bytes(b"GGUF" + code.encode())
            models[code] = file
        return models[code], digest(models[code]), probe_pin, root, claim

    for root, names, truth in ((modified, IMAGE, (True, True, False)), (clean, IMAGE, (False, True, True)),
                               (wrapped, IRP, (True, True, False, True, True))):
        for claim, expected in zip(names, truth, strict=True):
            for code, supports in (("A", True), ("B", False)):
                assess(parts(code, root, claim), "verified" if expected == supports else "not_verified",
                       console=root == modified and claim == difference)
    for root, claim, next_kind in ((gap, match, "unobserved_range_coverage"), (raw, "original_claims_omitted", "capture_time_claim_report"),
                                   (raw, "contradiction_in_emitted_claims", "capture_time_claim_report")):
        for code in "AB":
            _, obj = assess(parts(code, root, claim), "not_verified")
            plan = obj["investigation"]["plan"]
            assert plan["inconclusive_claims"] == [claim] and plan["next_observation"]["kind"] == next_kind
            assert plan["next_observation"]["automatic_execution"] is False
    assess(parts("C", gap, match), "abstained", console=True)
    assert checks >= 28
    inputs = parts("A")
    approval = preview(inputs)["review_sha256"]
    command("run", *inputs, status=2)
    command("run", *inputs, "x" * 64, status=2)
    command("run", *inputs, approval, "extra", status=2)
    command("preview", *inputs, approval, status=2)
    command("preview", *inputs[:-1], "requests_retained", status=2)
    command("preview", *inputs[:-1], "ai ask synthetic-private-canary", status=2)
    command("run", *inputs, "0" * 64, status=1)
    for substituted in (parts("B"), parts("A", clean), parts("A", modified, coverage)):
        assert preview(substituted)["review_sha256"] != approval
        command("run", *substituted, approval, status=1)
    command("run", *inputs[:1], "0" * 64, *inputs[2:], approval, status=1)
    command("run", *inputs[:2], "0" * 64, *inputs[3:], approval, status=1)
    for busy in (worker, inputs[0], modified / "facts.knshare", modified / "redaction.knredact"):
        with busy.open("r+b"):
            command("run", *inputs, approval, status=1)
    meta = modified / "redaction.knredact"
    prior = meta.read_bytes()
    try:
        meta.write_bytes(encode(dict(json.loads(prior), source_path="ai ask synthetic-private-canary")))
        reviewed = preview(inputs)
        assert reviewed["review_sha256"] != approval and b"synthetic-private-canary" not in encode(reviewed)
        command("run", *inputs, approval, status=1)
        assert json.loads(command("run", *inputs, reviewed["review_sha256"]))["outcome"] == "verified"
    finally:
        meta.write_bytes(prior)
    output = folder / "saved assessment.json"
    with output.open("xb") as sink:
        command("run", *inputs, approval, stdout=sink)
    saved_bytes = output.read_bytes()
    assert json.loads(saved_bytes)["outcome"] == "verified"
    with output.open("ab") as sink:
        command("preview", *inputs, stdout=sink, status=1)
        command("run", *inputs, approval, stdout=sink, status=1)
    assert output.read_bytes() == saved_bytes
    inside = clean / "output.json"
    clean_pin = preview(parts("B", clean))["review_sha256"]
    with inside.open("xb") as sink:
        command("run", *parts("B", clean), clean_pin, stdout=sink, status=1)
    assert not inside.read_bytes()
    inside.unlink()
    # Each malformed reply follows a matching preview of the same input.
    failures = {"X": b"invalid claim choice", "G": b"invalid claim reply", "Z": b"invalid claim reply",
                "U": b"invalid claim reply", "T": b"invalid claim reply", "S": b"incomplete claim reply",
                "O": b"output_limit", "P": b"worker_failed"}
    for code, reason in failures.items():
        malformed = parts(code)
        pin = preview(malformed)["review_sha256"]
        r = run(reader, "--offline", "ai", "propose", "run", *malformed, pin, status=1, diagnostic=True)
        assert reason in r.stderr and not r.stdout, (code, r.stderr)
    if not args.reader:
        runner.interactive("run", *inputs, "0" * 64, error=b"review SHA-256")
        runner.interactive("preview", *inputs[:-1], "ai ask synthetic-private-canary", error=b"expected a claim")
        runner.interactive("run", *inputs, error=b"usage: ai propose")
        runner.interactive("ChOiCe", *inputs[:3], "a" * 64, error=b"offline pipe interface")
    assert runner.console_calls == (0 if args.reader else 10)
    assess(inputs, "verified")
    assert all(saved(root) == files for root, files in baseline.items())
    assert digest(worker) == probe_pin
    print(f"[model.claim] calls={runner.calls} rechecked={checks} console={runner.console_calls} "
          f"denied_origins={runner.console_calls * 3} malformed={len(failures)} efs={args.efs}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cli", "probe", "slices", "irps", "publisher"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("model", "worker", "reader"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--worker-sha256")
    parser.add_argument("--previous-worker", type=Path, help="optional pinned text-only worker from an earlier build")
    parser.add_argument("--efs", action="store_true")
    args = parser.parse_args()
    if len({bool(args.model), bool(args.worker), bool(args.worker_sha256)}) != 1:
        parser.error("supply --model, --worker and --worker-sha256 together for real inference")
    if args.previous_worker and not args.model:
        parser.error("--previous-worker requires real inference inputs")
    support = runpy.run_path(str(Path(__file__).with_name("followup-test-support.py")))
    support["exercise_local"](args, "propose", exercise)


if __name__ == "__main__":
    main()
