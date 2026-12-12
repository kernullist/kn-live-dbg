"""Check approved same-sweep restoration against native historical image fixtures."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import runpy
import shutil


MATCH = "qualified_match_across_recorded_extent"
POINTERS = ["/extent_bytes", "/compared_bytes", "/changed_bytes", "/reference_qualified"]
# Independently known totals from the two-page test image and the native recorder.
CASES = {
    "clean": ("supported", 8192, 0, 0, 0),
    "modified": ("refuted", 8192, 1, 0, 0),
    "excluded": ("inconclusive", 8184, 0, 8, 0),
    "unstable": ("inconclusive", 4096, 0, 0, 4096),
}


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest(payload):
    return encode(dict(schema="kn.image_sweep.v1", manifest_sha256=sha(encode(payload)), payload=payload))


def publication(artifact, report):
    payload = dict(artifact=artifact, recorded_claim=report)
    return encode(dict(schema="kn.image_scope_claim_publication.v1", publication_sha256=sha(encode(payload)), payload=payload))


def saved(root):
    return {p.relative_to(root).as_posix(): sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}


def check_budgets(follow, parts, folder):
    # Structural controls only. A valid package is rebound to synthetic
    # manifests for preview. These placeholder sidecars must fail replay.
    root, source, full, _ = parts
    meta = root / "redaction.knredact"
    original = meta.read_bytes()
    mock = folder / "budget"
    reads = mock / "image-reads"
    refs = mock / "image-references"
    reads.mkdir(parents=True)
    refs.mkdir()
    first = mock / source.name
    second = mock / full.name
    inputs = root, first, second, mock
    data = json.loads(full.read_bytes())["payload"]
    a, b = data["slices"]
    (refs / (b["reference_sha256"] + ".knblob")).write_bytes(b"x")
    files = []
    for i in range(33):
        for ext in (".knreads", ".knslice"):
            path = reads / f"reads-7-{i + 1}{ext}"
            path.write_bytes(b"x")
            files.append(path)

    def set_count(count):
        # Nondecreasing intervals, contiguous ranges and a consistent terminal.
        rows = [dict(a, start_range=str(i), ordinal=str(i + 1), read_set_id=str(i + 1),
                     ended_tick=a["started_tick"]) for i in range(count - 1)]
        rows.append(dict(b, start_range=str(count - 1), ordinal=str(count), read_set_id=str(count)))
        body = dict(data, sweep=dict(data["sweep"], total_ranges=str(count)), observed_slices=str(count),
                    retained_entries=str(count), slices=rows)
        second.write_bytes(manifest(body))
        first.write_bytes(manifest(dict(body, slices=rows[-1:], retained_entries="1", missing_entries=str(count - 1))))
        meta.write_bytes(encode(dict(json.loads(original), source_file_sha256=sha(first.read_bytes()),
                                     source_semantic_sha256=json.loads(first.read_bytes())["manifest_sha256"])))

    try:
        set_count(33)
        follow("preview", *inputs, status=1)
        set_count(32)
        review = json.loads(follow("preview", *inputs))
        assert review["request"]["input_files"] == "65"
        follow("run", *inputs, review["review_sha256"], status=1)
        for path in files[:16]:
            path.write_bytes(b"a" * (2 << 20))
        files[15].write_bytes(b"b" * ((2 << 20) - 48))
        request = json.loads(follow("preview", *inputs))["request"]
        assert int(request["input_bytes"]) == (32 << 20) + 1  # Includes the separate reference.
        files[16].write_bytes(b"ab")
        follow("preview", *inputs, status=1)
        for path in files[:16]:
            path.write_bytes(b"x")
        files[0].write_bytes(b"a" * ((2 << 20) + 1))
        follow("preview", *inputs, status=1)
    finally:
        meta.write_bytes(original)


def check_result(parts, review, receipt, check, name, baseline, original, restored, proposal=None):
    root, source, full, directory = parts
    request = review["request"]
    pin = sha(encode(request))
    assert review == dict(schema="kn.image_followup_review.v1", review_sha256=pin, request=request, replayed=False)
    inventory = {key: digest for key, digest in saved(directory).items()
                 if key.endswith((".knblob", ".knreads", ".knslice"))}
    assert len(inventory) == 5
    inputs = "kn.image_followup_inputs.v1\n" + "".join(f"{k}\n{inventory[k]}\n" for k in sorted(inventory))
    assert request == dict(schema="kn.image_followup_request.v1", operation="replay_restored_sweep",
                           policy=baseline["policy"], manifest_sha256=sha((root / "redaction.knredact").read_bytes()),
                           facts_sha256=sha((root / "facts.knshare").read_bytes()), investigation_sha256=sha(encode(baseline)),
                           proposal_sha256=sha(proposal.read_bytes()) if proposal else None,
                           original_file_sha256=sha(source.read_bytes()), restored_file_sha256=sha(full.read_bytes()),
                           inputs_sha256=sha(inputs.encode()), input_files="5",
                           input_bytes=str(sum((directory / k).stat().st_size for k in inventory)), restored_entries="1",
                           observation=baseline["plan"]["next_observation"], max_sweep_replays=2,
                           live_reads=False, transfer_authorized=False)
    assert request["observation"]["kind"] == "unobserved_range_coverage"
    assert request["observation"]["affected_claims"] == [MATCH]
    assert baseline["facts"]["unobserved_bytes"] == "4096"
    assert baseline["hypotheses"][-1]["verdict"] == "inconclusive"
    verdict, compared, changed, excluded, unreadable = CASES[name]
    observed = dict(extent_bytes="8192", compared_bytes=str(compared), excluded_bytes=str(excluded),
                    unreadable_bytes=str(unreadable), unobserved_bytes="0", changed_bytes=str(changed), reference_qualified=True)
    assert all(restored[k] == v for k, v in observed.items() if k.endswith("_bytes") and k != "extent_bytes")
    digest = sha(encode(restored))
    prefix = f"kn.image_followup_fact.v1\n{pin}\n{digest}\n"
    ids = {pointer: sha((prefix + pointer).encode()) for pointer in POINTERS}
    update = dict(claim=MATCH, previous_verdict="inconclusive", verdict=verdict, evidence_ids=list(ids.values()),
                  missing_evidence="comparison_of_remaining_extent" if verdict == "inconclusive" else None)
    result = dict(observation=observed, evidence=[dict(id=ids[p], pointer=p) for p in sorted(ids)], updates=[update])
    expected = dict(schema="kn.image_followup_receipt.v1", review_sha256=pin, request=request,
                    original_proof_sha256=sha(encode(original)), restored_proof_sha256=digest, result=result,
                    stop_reason="restored_sweep_replayed", scope="temporal_sweep", atomic_snapshot=False,
                    execution_observed=False, collector_authenticated=False, journal_membership_checked=False, package_modified=False)
    assert receipt == expected, (receipt["result"], expected["result"])
    assert check == dict(schema="kn.image_followup_verification.v1", verified=True,
                         review_sha256=pin, receipt_sha256=sha(encode(expected)))


def exercise(args, folder, runner):
    cli, run = runner.cli, runner.run
    producer = args.producer.resolve(strict=True) if args.producer else cli
    reader = args.reader.resolve(strict=True) if args.reader else cli
    fixtures = args.fixtures.resolve(strict=True)
    inspect = runpy.run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]

    def follow(*argv, **options):
        return run(reader, "--offline", "ai", "follow-image", *argv, **options)

    def prepare(source, package, encrypted=False):
        flags = [] if encrypted else ["/acl-only"]
        record = json.loads(run(producer, "--offline", "!kmon", "redact-image", source, package, *flags, "/json"))
        assert record["status"] == "ready"
        if encrypted:
            assert all(ctypes.windll.kernel32.GetFileAttributesW(str(path)) & 0x4000 for path in (package, *package.iterdir()))

    def replay(path):
        record = json.loads(run(producer, "--offline", "!kmon", "replay-image", path, "/json"))
        assert record["status"] == "replayed" and record["mode"] == "original_policy"
        return record

    def select(baseline, index=-1):
        h = baseline["hypotheses"][index]
        return dict(schema="kn.disclosure_claim_proposal.v1", policy=baseline["policy"],
                    manifest_sha256=baseline["manifest_sha256"], facts_sha256=baseline["facts_sha256"],
                    claims=[dict(claim=h["claim"], verdict="refuted", evidence_ids=h["evidence_ids"])])

    if not args.reader:
        assert b"--offline ai follow-image" in run(cli, "--help")
        capabilities = json.loads(run(cli, "--mode", "offline", "--capabilities"))["capabilities"]
        assert [row["backend"] for row in capabilities if row["operation"] == "image_sweep_followup"] == ["local_files"]

    cases = {}
    for index, name in enumerate([*CASES, "clean", "modified"]):
        work = folder / f"owned {name} {index}"
        full_dir = work / "artifacts"
        shutil.copytree(fixtures / ("sweep_" + name), full_dir)
        full = full_dir / "image-sweeps" / "sweep-7-1.knsweep"
        source = full.with_name("partial.knsweep")
        payload = json.loads(full.read_bytes())["payload"]
        assert manifest(payload) == full.read_bytes() and len(payload["slices"]) == 2
        # Simulate one missing entry, retaining the original observed total,
        # identity and terminal metadata. Also exercise a missing terminal row.
        keep = 0 if index == 4 else 1
        partial = dict(payload, slices=[payload["slices"][keep]], retained_entries="1", missing_entries="1")
        source.write_bytes(manifest(partial))
        prior, complete = replay(source), replay(full)
        assert prior["result"]["membership_complete"] is False and complete["result"]["membership_complete"] is True
        if index >= 4:
            for path, native in ((source, prior), (full, complete)):
                path.write_bytes(publication(json.loads(path.read_bytes()), native["claim_assessment"]))
                assert replay(path)["proof"] == native["proof"]
        root = work / "private counts"
        prepare(source, root, args.efs and index == 5)
        # The path in the package and nearby fallback files cannot resolve now.
        old = source
        source = source.rename(work / "original input.knsweep")
        full = full.rename(work / "restored input.knsweep")
        before = saved(root), saved(full_dir), source.read_bytes(), full.read_bytes()
        baseline = json.loads(run(reader, "--offline", "ai", "investigate", root))
        parts = root, source, full, full_dir
        proposal = None
        flags = ()
        if index == 5:
            proposal = work / "selection.json"
            proposal.write_bytes(encode(select(baseline)))
            flags = ("/proposal", proposal)
            report = run(reader, "--offline", "ai", "check-claims", root, proposal=proposal.read_bytes(), status=1)
            baseline = json.loads(report)
            assert baseline["all_verified"] is False
        preview = follow("preview", *parts, *flags)
        review = json.loads(preview)
        pin = review["review_sha256"]
        receipt = work / "receipt.json"
        with receipt.open("xb") as sink:
            follow("run", *parts, pin.upper(), *flags, stdout=sink)
        record = json.loads(receipt.read_bytes())
        verification = follow("verify", *parts, pin, receipt, *flags)
        check_result(parts, review, record, json.loads(verification), name, baseline, prior["proof"], complete["proof"], proposal)
        for data in (encode(review["request"]), preview, receipt.read_bytes(), verification, encode(record["result"]["updates"][0])):
            assert "private-evidence-bundle" in {row["rule"] for row in inspect("renamed.txt", data)}
        if not args.reader and index in (0, 2, 5):
            runner.interactive("preview", *parts, *flags, expected=preview)
            runner.interactive("run", *parts, pin, *flags, expected=receipt.read_bytes())
            runner.interactive("verify", *parts, pin, receipt, *flags, expected=verification)
        assert not old.exists() and before == (saved(root), saved(full_dir), source.read_bytes(), full.read_bytes())
        cases[index] = parts, review, receipt, baseline
        print(f"[image.followup] fixture={name} wrapped={index >= 4} verdict={CASES[name][0]}")

    parts, review, receipt, baseline = cases[0]
    root, source, full, directory = parts
    pin = review["review_sha256"]
    canonical = encode(json.loads(receipt.read_bytes()))
    before = saved(root), saved(directory), sha(source.read_bytes()), sha(full.read_bytes())
    for invalid in (("run", *parts), ("verify", *parts, pin), ("preview", *parts, pin),
                    ("run", *parts, "bad-pin"), ("preview", *parts, "/proposal", "NUL")):
        follow(*invalid, status=2)
    follow("run", *parts, "0" * 64, status=1)
    follow("verify", *parts, pin, cases[1][2], status=1)
    follow("preview", root, cases[1][0][1], full, directory, status=1)
    follow("preview", root, source, source, directory, status=1)
    follow("preview", root, source, *cases[1][0][2:], status=1)
    follow("preview", root, source, full, "NUL", status=1)
    # A genuine gap from a different observation cannot use these files,
    # even though collection ID, sweep ID, image base, PID and size agree.
    foreign = fixtures / "sweep_gap" / "image-sweeps" / "sweep-7-1.knsweep"
    gap = folder / "different gap"
    prepare(foreign, gap)
    follow("preview", gap, foreign, full, directory, status=1)
    complete_root = folder / "no gap"
    prepare(fixtures / "sweep_clean" / "image-sweeps" / "sweep-7-1.knsweep", complete_root)
    follow("preview", complete_root, full, full, directory, status=1)

    def deny_after_review(inputs, previous=pin):
        fresh = json.loads(follow("preview", *inputs))["review_sha256"]
        assert fresh != previous
        follow("run", *inputs, previous, status=1)
        follow("run", *inputs, fresh, status=1)

    altered = folder / "changed.knsweep"
    for change in ("identity", "timing", "path", "ordinal", "prior", "duplicate", "overlap", "no_raw", "unpublished", "tail"):
        data = json.loads(full.read_bytes())["payload"]
        first, last = data["slices"]
        if change == "identity":
            data["sweep"]["sweep_id"] = "7-8"
        elif change == "timing":
            data["sweep"]["started_filetime"] = str(int(data["sweep"]["started_filetime"]) - 1)
        elif change == "path":
            data["sweep"]["image"] = "unrelated recorded path"
        elif change == "ordinal":
            first["ordinal"] = last["ordinal"]
        elif change == "prior":
            last["observed_filetime"] = str(int(last["observed_filetime"]) + 1)
        elif change == "duplicate":
            first["read_set_id"] = last["read_set_id"]
        elif change == "overlap":
            first["range_count"] = "2"
        elif change == "no_raw":
            first.update(raw_written=False, raw_payload_sha256="")
        elif change == "unpublished":
            first.update(recipe_written=False, recipe_sha256="")
        else:
            data.update(observed_slices="3", missing_entries="1")
        altered.write_bytes(manifest(data))
        follow("preview", root, source, altered, directory, status=1)
    # A well-formed edit to a new row passes structural preview. Reproducing
    # its bound recipe must fail even with fresh approval.
    payload = json.loads(full.read_bytes())["payload"]
    payload["slices"][0]["recipe_sha256"] = "c" * 64
    altered.write_bytes(manifest(payload))
    deny_after_review((root, source, altered, directory))
    wrapped, old_review, _, _ = cases[4]
    body = json.loads(wrapped[2].read_bytes())["payload"]
    report = body["recorded_claim"]
    report["policy"] = "kn.image_claim_policy.sweep.v9"
    altered.write_bytes(publication(body["artifact"], report))
    deny_after_review((*wrapped[:2], altered, wrapped[3]), old_review["review_sha256"])

    copy = folder / "operator copy"
    shutil.copytree(directory, copy)
    # Valid files next to a manifest must never rescue a missing operator input.
    near = copy / "image-sweeps" / full.name
    shutil.copyfile(full, near)
    assert follow("run", root, source, near, copy, pin).strip() == canonical
    raw = directory / "image-reads" / "reads-7-1.knreads"
    recipe = raw.with_suffix(".knslice")
    reference = next((directory / "image-references").glob("*.knblob"))
    # BOM-preserving physical identity is stronger than replay equivalence.
    # Re-approval of these exact bytes must produce the same proof but new IDs.
    for path in (full, raw):
        initial = path.read_bytes()
        try:
            path.write_bytes(b"\xef\xbb\xbf" + initial)
            new_pin = json.loads(follow("preview", *parts))["review_sha256"]
            assert new_pin != pin
            follow("run", *parts, pin, status=1)
            new_record = json.loads(follow("run", *parts, new_pin))
            prior_record = json.loads(canonical)
            assert new_record["restored_proof_sha256"] == prior_record["restored_proof_sha256"]
            assert new_record["result"]["evidence"] != prior_record["result"]["evidence"]
            follow("verify", *parts, new_pin, receipt, status=1)
        finally:
            path.write_bytes(initial)
    for file in (raw, recipe, reference):
        initial = file.read_bytes()
        file.unlink()
        try:
            follow("preview", root, source, near, directory, status=1)
            file.write_bytes(b"!" + initial[1:])
            deny_after_review(parts)
        finally:
            file.write_bytes(initial)
    for path in (source, full, raw, recipe, reference, receipt):
        with path.open("r+b"):
            follow("verify", *parts, pin, receipt, status=2 if path == receipt else 1)
        api = ctypes.windll.kernel32
        flags = api.GetFileAttributesW(str(path))
        assert flags != -1 and api.SetFileAttributesW(str(path), flags | 0x1000)
        try:
            follow("verify", *parts, pin, receipt, status=2 if path == receipt else 1)
        finally:
            assert api.SetFileAttributesW(str(path), flags)
    with receipt.open("ab") as sink:
        follow("run", *parts, pin, stdout=sink, status=1)
        if not args.reader:
            follow("preview", *parts, "--mode", "offline", stdout=sink, status=2)
    assert receipt.read_bytes().strip() == canonical
    with (root / "inside").open("xb") as sink:
        follow("preview", *parts, stdout=sink, status=1)
    assert not (root / "inside").read_bytes()
    (root / "inside").unlink()

    meta, facts = root / "redaction.knredact", root / "facts.knshare"
    old, original = meta.read_bytes(), facts.read_bytes()
    try:
        meta.write_bytes(encode(dict(json.loads(old), replay_proof_sha256="f" * 64)))
        deny_after_review(parts)
        meta.write_bytes(encode(dict(json.loads(old), source_semantic_sha256="f" * 64)))
        follow("preview", *parts, status=1)
        facts.write_bytes(encode(dict(json.loads(original), compared_bytes="4095", excluded_bytes="1")))
        meta.write_bytes(encode(dict(json.loads(old), facts_sha256=sha(facts.read_bytes()))))
        deny_after_review(parts)
    finally:
        facts.write_bytes(original)
        meta.write_bytes(old)

    bad = folder / "changed.json"
    bad.write_bytes(canonical + b"\r\n")
    follow("verify", *parts, pin, bad)
    for candidate in (canonical + b"\n\n", canonical.replace(b'"supported"', b'"refuted"'),
                      encode(dict(json.loads(canonical), command="ai ask synthetic-private-canary"))):
        assert candidate != canonical
        bad.write_bytes(candidate)
        follow("verify", *parts, pin, bad, status=1)
    if not args.reader:
        runner.interactive("verify", *parts, pin, bad, error=b"receipt does not match")
        runner.interactive("run", *parts, "0" * 64, error=b"no matching image follow-up")
        runner.interactive("run", *parts, error=b"usage: ai follow-image")
    for proposal in (select(baseline, 0), dict(select(baseline), command="ai ask synthetic-private-canary")):
        bad.write_bytes(encode(proposal))
        follow("preview", *parts, "/proposal", bad, status=1)
    if not args.reader:
        runner.interactive("preview", *parts, "/proposal", bad, error=b"no matching image follow-up")
    bad.write_bytes(encode(select(baseline)))
    flags = ("/proposal", bad)
    fresh = json.loads(follow("preview", *parts, *flags))["review_sha256"]
    assert fresh != pin
    follow("run", *parts, pin, *flags, status=1)
    bad.write_bytes(bad.read_bytes() + b" ")
    follow("run", *parts, fresh, *flags, status=1)
    check_budgets(follow, parts, folder)
    assert follow("run", *parts, pin).strip() == canonical
    assert before == (saved(root), saved(directory), sha(source.read_bytes()), sha(full.read_bytes()))
    assert runner.console_calls == (0 if args.reader else 13)
    print(f"[image.followup] cases={len(cases)} calls={runner.calls} console={runner.console_calls} "
          f"denied_origins={runner.console_calls * 3} efs={args.efs}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--reader", type=Path, help="alternate instrumented offline command reader")
    parser.add_argument("--producer", type=Path, help="alternate producer of packages and independent replay reports")
    parser.add_argument("--efs", action="store_true", help="require default encryption on the published difference case")
    args = parser.parse_args()
    support = runpy.run_path(str(Path(__file__).with_name("followup-test-support.py")))
    support["exercise_local"](args, "image", exercise)


if __name__ == "__main__":
    main()
