"""Reproduce the original report of a retained IRP capture and verify a separate receipt."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import runpy
import shutil


FIELDS = {
    "original_claims_omitted": ("claims_possible", "claims_emitted", "claims_omitted"),
    "contradiction_in_emitted_claims": ("claims_emitted", "contradicted"),
}


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify_result(record, preview, original, published, raw_proof, wrapped_proof, names):
    request = preview["request"]
    envelope = json.loads(published)
    assert encode(envelope["payload"]["capture"]) == original
    report = envelope["payload"]["recorded_claim"]
    assert record["schema"] == "kn.irp_followup_receipt.v1" and record["request"] == request
    assert record["review_sha256"] == preview["review_sha256"] == sha(encode(request))
    assert request["original_capture_sha256"] == report["capture_sha256"] == sha(original)
    assert request["publication_file_sha256"] == sha(published)
    assert record["publication_sha256"] == envelope["publication_sha256"] == sha(encode(envelope["payload"]))
    assert record["raw_replay_sha256"] == sha(raw_proof) and record["publication_replay_sha256"] == sha(wrapped_proof)
    assert record["recorded_report_sha256"] == sha(encode(report))
    assert record["stop_reason"] == "original_report_reproduced"
    assert all(record[key] is False for key in ("collector_authenticated", "journal_membership_checked", "package_modified"))
    counts = {key: report[key] for key in ("claims_possible", "claims_emitted", "claims_omitted")}
    counts.update(report["counts"])
    assert record["observation"] == {"recorded_claims": counts}
    prefix = f"kn.irp_followup_fact.v1\n{record['review_sha256']}\n{record['recorded_report_sha256']}\n"
    pointers = {}
    expected = []
    for name in names:
        ids = []
        for field in FIELDS[name]:
            pointer = "/recorded_claims/" + field
            pointers[pointer] = sha((prefix + pointer).encode())
            ids.append(pointers[pointer])
        positive = int(counts["claims_omitted" if name == "original_claims_omitted" else "contradicted"]) > 0
        expected.append(dict(claim=name, previous_verdict="inconclusive", verdict="supported" if positive else "refuted",
                             evidence_ids=ids))
    assert record["updates"] == expected
    assert record["evidence"] == [dict(id=pointers[p], pointer=p) for p in sorted(pointers)]


def exercise(args, folder, runner):
    cli = args.cli.resolve(strict=True)
    reader = args.reader.resolve(strict=True) if args.reader else cli
    fixtures = args.fixtures.resolve(strict=True)
    publisher = args.publisher.resolve(strict=True)
    public = runpy.run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]
    run, interactive = runner.run, runner.interactive

    def follow(action, root, pub, ref, *tail, **options):
        return run(reader, "--offline", "ai", "follow-irp", action, root, pub, ref, *tail, **options)

    def prepare(source, root, encrypted=False):
        flags = [] if encrypted else ["/acl-only"]
        data = json.loads(run(cli, "--offline", "!kmon", "redact-irp", source, root, *flags, "/json"))
        assert data["status"] == "ready"
        if encrypted:
            assert all(ctypes.windll.kernel32.GetFileAttributesW(str(path)) & 0x4000 for path in (root, *root.iterdir()))

    def private(data):
        assert "private-evidence-bundle" in {row["rule"] for row in public("renamed.txt", data)}

    def saved(root):
        return {p.name: sha(p.read_bytes()) for p in root.iterdir()}

    def console_cycle(root, pub, ref, preview, receipt, verification, *flags):
        if args.reader:
            return  # Standalone instrumented readers have no console dispatcher.
        pin = preview["review_sha256"]
        inputs = [pub, receipt] + ([] if ref == "none" else [ref]) + ([flags[-1]] if flags else [])
        before = saved(root), [sha(p.read_bytes()) for p in inputs]
        interactive("preview", root, pub, ref, *flags, expected=encode(preview))
        interactive("run", root, pub, ref, pin, *flags, expected=receipt.read_bytes())
        interactive("verify", root, pub, ref, pin, receipt, *flags, expected=verification)
        assert before == (saved(root), [sha(p.read_bytes()) for p in inputs])

    cases = {}
    sources = folder / "retained"
    sources.mkdir()
    refs = list(fixtures.glob("irp-reference-*.knblob"))
    assert len(refs) == 1
    sibling = sources / refs[0].name
    ref = folder / "selected reference.knblob"
    shutil.copyfile(refs[0], sibling)
    shutil.copyfile(sibling, ref)
    if not args.reader:
        assert b"--offline ai follow-irp" in run(cli, "--help")
        capabilities = json.loads(run(cli, "--mode", "offline", "--capabilities"))["capabilities"]
        assert [row["backend"] for row in capabilities if row["operation"] == "irp_report_followup"] == ["local_files"]

    for n in range(1, 22):
        source = fixtures / f"case-{n}.knirp"
        original = source.read_bytes()
        raw = sources / source.name
        raw.write_bytes(original)
        pub = sources / f"published-{n}.knirp"
        run(publisher, "--publish-irp", raw, pub)
        published = pub.read_bytes()
        envelope = json.loads(published)
        assert encode(envelope["payload"]["recorded_claim"]) == source.with_suffix(".knirp.knclaims").read_bytes()
        raw_proof = run(publisher, "--replay-irp", raw).strip()
        wrapped_proof = run(publisher, "--replay-irp", pub).strip()
        root = folder / f"private counts {n}"
        prepare(raw, root, args.efs and n == 21)
        raw.unlink()
        before = saved(root)
        baseline = run(reader, "--offline", "ai", "investigate", root).strip()
        plan = json.loads(baseline)["plan"]
        assert plan["next_observation"]["affected_claims"] == list(FIELDS)
        reference = ref if int(json.loads(original)["reference_captured_bytes"]) else "none"
        preview = json.loads(follow("preview", root, pub, reference))
        assert preview["schema"] == "kn.irp_followup_review.v1" and preview["replayed"] is False
        request = preview["request"]
        assert request["schema"] == "kn.irp_followup_request.v1" and request["observation"] == plan["next_observation"]
        assert request["reference_file_sha256"] == (sha(ref.read_bytes()) if reference == ref else None)
        assert request["facts_sha256"] == before["facts.knshare"] and request["manifest_sha256"] == before["redaction.knredact"]
        assert request["investigation_sha256"] == sha(baseline) and request["proposal_sha256"] is None
        assert request["max_replays"] == 1 and not request["live_reads"] and not request["transfer_authorized"]
        approval = sha(encode(request))
        assert preview["review_sha256"] == approval
        receipt = folder / f"receipt {n}.json"
        with receipt.open("xb") as sink:
            follow("run", root, pub, reference, approval, stdout=sink)
        encoded = receipt.read_bytes().rstrip(b"\n")
        record = json.loads(encoded)
        verify_result(record, preview, original, published, raw_proof, wrapped_proof, FIELDS)
        assert b"source_path" not in encoded and b"thread_inputs" not in encoded and b"retained\\" not in encoded
        check = follow("verify", root, pub, reference, approval, receipt)
        assert json.loads(check) == dict(schema="kn.irp_followup_verification.v1", verified=True,
                                         review_sha256=approval, receipt_sha256=sha(encoded))
        if n in (1, 21):
            console_cycle(root, pub, reference, preview, receipt, check)
        for data in (encode(request), encode(preview), encoded, check, encode(record["updates"][0])):
            private(data)
        assert pub.read_bytes() == published and saved(root) == before and not raw.exists()
        cases[n] = root, pub, receipt, approval

    # Derive a zero-byte retention case and let the native publisher calculate
    # the original report. A reference on disk must not upgrade this inventory.
    reduced = json.loads((fixtures / "case-1.knirp").read_bytes())
    reduced["reference_captured_bytes"] = "0"
    original = encode(reduced)
    raw, pub = sources / "without-reference.knirp", sources / "without-reference-published.knirp"
    root = folder / "no retained reference"
    raw.write_bytes(original)
    run(publisher, "--publish-irp", raw, pub)
    raw_proof = run(publisher, "--replay-irp", raw).strip()
    wrapped_proof = run(publisher, "--replay-irp", pub).strip()
    prepare(raw, root)
    raw.unlink()
    preview = json.loads(follow("preview", root, pub, "none"))
    assert preview["request"]["reference_file_sha256"] is None
    pin = preview["review_sha256"]
    result = follow("run", root, pub, "none", pin)
    verify_result(json.loads(result), preview, original, pub.read_bytes(), raw_proof, wrapped_proof, FIELDS)
    receipt = folder / "without-reference.json"
    receipt.write_bytes(result)
    check = follow("verify", root, pub, "none", pin, receipt)
    console_cycle(root, pub, "none", preview, receipt, check)
    other = json.loads(follow("preview", root, pub, ref))["review_sha256"]
    assert pin != other
    follow("run", root, pub, ref, other, status=1)

    root, pub, receipt, approval = cases[21]
    before = saved(root)
    content = receipt.read_bytes()
    assert [u["verdict"] for u in json.loads(content)["updates"]] == ["supported", "supported"]
    assert [u["verdict"] for u in json.loads(cases[20][2].read_bytes())["updates"]] == ["refuted", "refuted"]
    parts = root, pub, ref
    follow("run", *parts, "0" * 64, status=1)
    follow("run", *parts, status=2)
    follow("verify", *parts, approval, status=2)
    follow("run", *parts, approval, "extra", status=2)
    follow("run", *parts, approval, "/proposal", receipt, status=1)
    follow("verify", *parts, approval, cases[20][2], status=1)
    follow("preview", *parts, approval, status=2)
    follow("preview", root, pub, "NUL", status=1)
    for busy in (pub, ref):
        with busy.open("r+b"):
            follow("run", *parts, approval, status=1)
    assert follow("run", *parts, approval) == content
    complete = folder / "already recorded"
    prepare(pub, complete)
    follow("preview", complete, pub, ref, status=1)
    with receipt.open("ab") as sink:
        follow("run", *parts, approval, stdout=sink, status=1)
        if not args.reader:
            follow("preview", *parts, "--mode", "offline", stdout=sink, status=2)
    assert receipt.read_bytes() == content
    with (complete / "output").open("xb") as sink:
        follow("preview", complete, pub, ref, stdout=sink, status=1)
    assert not (complete / "output").read_bytes()

    def deny_after_preview(*inputs):
        pin = json.loads(follow("preview", *inputs))["review_sha256"]
        assert pin != approval
        follow("run", *inputs, approval, status=1)
        follow("run", *inputs, pin, status=1)

    # Even a refreshed approval cannot turn a foreign or forged report into a match.
    deny_after_preview(root, cases[1][1], ref)
    deny_after_preview(root, fixtures / "case-21.knirp", ref)
    deny_after_preview(root, pub, "none")  # A valid sibling is present but was never authorized.
    wrong = folder / "substituted.knblob"
    wrong.write_bytes(b"X" * ref.stat().st_size)
    deny_after_preview(root, pub, wrong)
    forged = folder / "altered.knirp"
    modified = json.loads(pub.read_bytes())
    modified["payload"]["recorded_claim"]["counts"]["contradicted"] = "0"
    modified["publication_sha256"] = sha(encode(modified["payload"]))
    forged.write_bytes(encode(modified))
    deny_after_preview(root, forged, ref)
    manifest, facts = root / "redaction.knredact", root / "facts.knshare"
    old, original_facts = manifest.read_bytes(), facts.read_bytes()
    try:
        manifest.write_bytes(encode(dict(json.loads(old), replay_proof_sha256="a" * 64)))
        deny_after_preview(*parts)
        facts.write_bytes(encode(dict(json.loads(original_facts), unstable_observations="1")))
        manifest.write_bytes(encode(dict(json.loads(old), facts_sha256=sha(facts.read_bytes()))))
        deny_after_preview(*parts)
    finally:
        facts.write_bytes(original_facts)
        manifest.write_bytes(old)

    for path in (pub, ref, receipt):
        api = ctypes.windll.kernel32
        flags = api.GetFileAttributesW(str(path))
        assert flags != -1 and api.SetFileAttributesW(str(path), flags | 0x1000)
        try:
            follow("verify", *parts, approval, receipt, status=2 if path == receipt else 1)
        finally:
            assert api.SetFileAttributesW(str(path), flags)
    bad = folder / "other.json"
    canonical = content.rstrip(b"\n")
    for candidate in (canonical[:-1], canonical + b"{}", canonical + b"\n\n", canonical.replace(b'"supported"', b'"refuted"', 1),
                      encode(dict(json.loads(content), command="never dispatch"))):
        assert candidate != canonical
        bad.write_bytes(candidate)
        follow("verify", *parts, approval, bad, status=1)
    bad.write_bytes(canonical + b"\r\n")
    follow("verify", *parts, approval, bad)

    baseline = json.loads(run(reader, "--offline", "ai", "investigate", root))
    proposal = folder / "one claim.json"
    def select(index):
        h = baseline["hypotheses"][index]
        packet = dict(schema="kn.disclosure_claim_proposal.v1", policy=baseline["policy"],
                      facts_sha256=baseline["facts_sha256"], manifest_sha256=baseline["manifest_sha256"],
                      claims=[dict(claim=h["claim"], verdict="refuted", evidence_ids=h["evidence_ids"])])
        proposal.write_bytes(encode(packet))
    select(-1)
    flags = ("/proposal", proposal)
    review = json.loads(follow("preview", *parts, *flags))
    pin = review["review_sha256"]
    assert pin != approval and review["request"]["proposal_sha256"] == sha(proposal.read_bytes())
    follow("run", *parts, approval, *flags, status=1)
    response = follow("run", *parts, pin, *flags)
    assert json.loads(response)["updates"][0]["verdict"] == "supported"
    assert [u["claim"] for u in json.loads(response)["updates"]] == [list(FIELDS)[-1]]
    bad.write_bytes(response)
    check = follow("verify", *parts, pin, bad, *flags)
    console_cycle(*parts, review, bad, check, *flags)
    if not args.reader:
        interactive("run", *parts, approval, *flags, error=b"no matching IRP follow-up")
        interactive("verify", *parts, pin, receipt, *flags, error=b"receipt does not match")
        interactive("preview", *parts, "/proposal", "NUL", error=b"invalid local proposal")
        interactive("run", *parts, error=b"usage: ai follow-irp")
        unsolicited = folder / "untrusted input.json"
        for kind, source in (("receipt", response), ("proposal", proposal.read_bytes())):
            payload = encode(dict(json.loads(source), command="ai ask synthetic-private-canary"))
            unsolicited.write_bytes(payload)
            if kind == "receipt":
                interactive("verify", *parts, pin, unsolicited, *flags, error=b"receipt does not match")
            else:
                interactive("preview", *parts, "/proposal", unsolicited, error=b"no matching IRP follow-up")
            assert unsolicited.read_bytes() == payload
    proposal.write_bytes(proposal.read_bytes() + b" ")
    follow("verify", *parts, pin, bad, *flags, status=1)
    select(0)
    follow("preview", *parts, *flags, status=1)
    assert follow("run", *parts, approval) == content and saved(root) == before
    console_calls, calls = runner.console_calls, runner.calls
    assert console_calls == (0 if args.reader else 18)
    if console_calls:
        print(f"[irp.console] calls={console_calls} reports=12 rejected=6 denied_origins={3 * console_calls}")
    print(f"[irp.followup] native={len(cases)} no_reference=1 calls={calls} efs={args.efs} original reports, selective replay and receipt checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("cli", "fixtures", "publisher"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--reader", type=Path, help="alternate instrumented offline command reader")
    parser.add_argument("--efs", action="store_true", help="require EFS on the case with omissions")
    args = parser.parse_args()
    support = runpy.run_path(str(Path(__file__).with_name("followup-test-support.py")))
    support["exercise_local"](args, "irp", exercise)


if __name__ == "__main__":
    main()
