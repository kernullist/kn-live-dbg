"""Exercise archived image-load publisher assessment with actual Windows stream and protection APIs."""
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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import publisher_history as history


HERE = Path(__file__).resolve().parent
TOOL = HERE / "assess-timeline-publisher.py"
archive = runpy.run_path(str(HERE / "test-timeline-image-archive.py"))
repo_tools = runpy.run_path(str(HERE / "test-publisher-truth.py"))
sha = archive["sha"]
run = archive["retained"]["run"]
AT = "20240201T000000Z"
TARGET = "windows/stable/component.dll"


def capture(cli, fixture, root, ids, *, encrypted=False, separate=None, image=None):
    root.mkdir()
    source, origin, packing, restored = (root / name for name in ("source", "capture store", "packing store", "restored store"))
    source.mkdir()
    for directory in (origin, packing, restored):
        archive["retained"]["initialize"](cli, directory, encrypted)
    first = source / "first.dll"
    shutil.copyfile(image if image is not None else Path(os.environ["SystemRoot"]) / "System32" / "version.dll", first)
    data = first.read_bytes()
    os.link(first, source / "alias.dll")
    shutil.copyfile(first, source / "copy.dll")
    Path(str(first) + ":alternate").write_bytes(data)
    if separate is not None:
        data = separate
        (source / "reference.bin").write_bytes(data)
        os.link(source / "reference.bin", source / "reference-alias.bin")
    run([fixture, "--streams" if separate is None else "--distinct-reference", source, origin])
    observed = source / "observations"
    timeline = observed / "archive.jsonl"
    lines = timeline.read_bytes().splitlines()
    cases = {}
    for event in ids:
        receipt = observed / f"{event}.knimagemap"
        blob = origin / (sha(data) + ".knstreamref")
        case = packing / f"{event}.kntimeline"
        packed = archive["native"](cli, ["pack-mapped-from", timeline, receipt, blob, case])
        final = restored / case.name
        shutil.copyfile(case, final)
        assert packed["package_sha256"] == sha(final.read_bytes())
        evidence = packed["observation"]["edge"]["evidence"]
        assert evidence["original_event_sha256"] == sha(lines[event - 1])
        assert packed["observation"]["receipt_sha256"] == sha(receipt.read_bytes())
        cases[event] = final, packed["package_sha256"], packed["observation"]
    archive["remove_fixture_trees"](root, source, origin, packing)
    assert all(not p.exists() for p in (source, origin, packing))
    return cases, data


def arguments(cli, reader_pin, case, metadata, root_pin, **overrides):
    path, pin, _ = case
    options = dict(debugger=cli, debugger_sha256=reader_pin, archive=path, package_sha256=pin, publisher_reference=metadata,
                   publisher_reference_sha256=sha(metadata.read_bytes()), trusted_root_sha256=root_pin, target=TARGET,
                   verification_time=AT)
    options.update(overrides)
    return [sys.executable, "-B", TOOL, *(v for key, value in options.items() for v in ("--" + key.replace("_", "-"), str(value)))]


def assess(cmd, code=0):
    proc = run(cmd, code)
    assert not proc.stderr, proc.stderr
    return json.loads(proc.stdout)


def independently_verify(repo, files):
    # Verify both target signers and both parent links without the TUF implementation.
    for role, child in (("timestamp", "snapshot"), ("snapshot", "targets"), ("targets", None)):
        record = json.loads(files[role])
        keys = set()
        for signature in record["signatures"]:
            key = signature["keyid"]
            assert key in repo.quorum[role]
            public = bytes.fromhex(repo.base["root"]["keys"][key]["keyval"]["public"])
            Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(signature["sig"]), repo_tools["raw"](record["signed"]))
            keys.add(key)
        assert keys == set(repo.quorum[role])
        if child:
            link = record["signed"]["meta"][child + ".json"]
            assert link["length"] == len(files[child]) and link["hashes"]["sha256"] == sha(files[child])


def collisions(cmd, paths, alias):
    for path in paths:
        original = sha(path.read_bytes())
        os.link(path, alias)
        try:
            extended = "\\\\?\\" + str(path)
            for args in (cmd, [*cmd[:3], "--help", *cmd[3:]],
                         [*cmd[:3], "--bad-option", *["=".join(cmd[i:i + 2]) for i in range(3, len(cmd), 2)]],
                         [*cmd[:3], "--help", "--target=" + extended]):
                for stream in ("stdout", "stderr"):
                    with alias.open("ab") as sink:
                        sinks = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        sinks[stream] = sink
                        proc = subprocess.run(args, timeout=30, **sinks)
                    assert proc.returncode == 2 and not proc.stdout and not proc.stderr and sha(path.read_bytes()) == original
        finally:
            alias.unlink()


def exercise(cli, reader_pin, fixture, root, previous):
    cases, data = capture(cli, fixture, root / "archived loads", (1, 2, 3, 4, 6, 9))
    repo = repo_tools["Repository"]()
    descriptor = dict(length=len(data), hashes=dict(sha256=sha(data), sha512=hashlib.sha512(data).hexdigest()))
    repo.base["targets"]["targets"] = {TARGET: descriptor}
    files = repo.files()
    independently_verify(repo, files)
    bundle = repo_tools["bundle"](files)
    metadata = root / "retained publisher evidence"
    metadata.write_bytes(bundle)
    root_pin = sha(files["root"])

    def cmd(event=1, **changes):
        return arguments(cli, reader_pin, cases[event], metadata, root_pin, **changes)

    expected = {1: "same_stream", 2: "same_stream", 3: "different_stream", 4: "different_stream",
                6: "comparison_unavailable", 9: "reference_not_retained"}
    for event, stream_status in expected.items():
        report = assess(cmd(event))
        path, pin, native = cases[event]
        facts = report["observation"]
        assert report["status"] == "matched" and report["reference_trust"] == "R-approved"
        assert report["target_comparison"]["signed_hashes"] == descriptor["hashes"]
        assert facts["line"] == event and facts["reference_bytes"] == len(data) and facts["stream_status"] == stream_status
        assert (facts["reference_sha256"], facts["reference_sha512"]) == (sha(data), hashlib.sha512(data).hexdigest())
        assert (facts["receipt_sha256"], facts["event_filetime"]) == (native["receipt_sha256"], native["edge"]["evidence"]["timestamp_filetime"])
        assert facts["original_event_sha256"] == native["edge"]["evidence"]["original_event_sha256"]
        assert report["signed_target_stream_edge"] == native["reference_stream"]["edge"]
        assert bool(report["signed_target_stream_edge"]) == (stream_status == "same_stream")
        assert report["trusted_root_sha256"] == root_pin and report["publisher_reference_sha256"] == sha(bundle)
        assert report["package_sha256"] == pin and facts["current_store_policy_sha256"] == sha((path.parent / "store.knprivacy").read_bytes())
    saved = run(cmd()).stdout
    assert run(cmd()).stdout == saved

    def retained(result, status, reason):
        assert (result["status"], result["reason"], result["reference_trust"]) == (status, reason, "R-retained"), result
        assert result["observation"]["reference_sha256"] == sha(data) and result["signed_target_stream_edge"] is None

    retained(assess(cmd(target="component.dll"), 1), "unresolved", "target_not_in_top_level")
    retained(assess(cmd(trusted_root_sha256="0" * 64), 1), "unresolved", "untrusted_root")
    retained(assess(cmd(minimum_root_version=2), 1), "unresolved", "root_version_below_minimum")
    retained(assess(cmd(verification_time="20250101T000000Z"), 1), "unresolved", "expired_metadata")
    retained(assess(cmd(publisher_reference_sha256="1" * 64), 1), "unresolved", "publisher_reference_pin_mismatch")
    retained(assess(cmd(publisher_reference=root / "absent file"), 1), "unresolved", "publisher_reference_unavailable")
    retained(assess(cmd(publisher_reference=cases[1][0], publisher_reference_sha256=cases[1][1]), 1),
             "unresolved", "publisher_input_roles_alias")
    logical = "windows/stable/file?edition"
    metadata.write_bytes(repo_tools["bundle"](repo.files({"targets": {"targets": {logical: descriptor}}})))
    output = root / "private result"
    with output.open("wb") as sink:
        proc = subprocess.run(cmd(target=logical), stdout=sink, stderr=subprocess.PIPE, timeout=30)
    assert proc.returncode == 0 and not proc.stderr and json.loads(output.read_bytes())["status"] == "matched"
    for sign_length, hashes, verdict in ((len(data), {"sha512": descriptor["hashes"]["sha512"]}, "matched"),
                                         (len(data), {"sha256": descriptor["hashes"]["sha256"]}, "matched"),
                                         (len(data), {**descriptor["hashes"], "sha512": "0" * 128}, "different"),
                                         (len(data), {**descriptor["hashes"], "sha256": "2" * 64}, "different"),
                                         (len(data) + 1, descriptor["hashes"], "different"),
                                         (len(data), {"sha1": "0" * 40}, "unresolved")):
        variant = {TARGET: dict(length=sign_length, hashes=hashes)}
        metadata.write_bytes(repo_tools["bundle"](repo.files({"targets": {"targets": variant}})))
        report = assess(cmd(), int(verdict == "unresolved"))
        assert report["status"] == verdict
        if verdict != "matched":
            retained(report, verdict, "differs_from_signed_target" if verdict == "different" else "unsupported_target_descriptor")
    signed = json.loads(files["targets"])
    signed["signatures"].pop()
    metadata.write_bytes(repo_tools["bundle"](dict(files, targets=repo_tools["raw"](signed))))
    retained(assess(cmd(), 1), "unresolved", "signature_threshold_failed")
    deleg = repo_tools["delegation"](repo, "windows", ["windows/stable/*"], terminating=True)
    body = repo_tools["role_body"]
    child = repo.sign("timestamp", body(repo, {TARGET: descriptor}))
    top = body(repo, {}, [deleg])
    metadata.write_bytes(repo_tools["delegated_release"](repo, top, {"windows": child}))
    report = assess(cmd())
    assert report["status"] == "matched" and report["target_comparison"]["delegation_search"]["status"] == "found"
    assert report["publisher_proof"]["delegated_role_checks"]
    metadata.write_bytes(repo_tools["delegated_release"](repo, top, {"windows": child}, retained={}))
    report = assess(cmd(), 1)
    assert report["status"] == "unresolved" and report["signed_target_stream_edge"] is None
    earlier = history.Observation("20240101T000000Z", bundle)
    metadata.write_bytes(history.pack(earlier, history.Observation(AT, bundle)))
    report = assess(cmd(previous_checkpoint_sha256=earlier.checkpoint(root_pin)))
    assert report["publisher_proof"]["publisher_history"]["transition"] == "unchanged"
    retained(assess(cmd(previous_checkpoint_sha256="b" * 64), 1), "unresolved", "previous_checkpoint_mismatch")
    metadata.write_bytes(bundle)
    for changes in (dict(package_sha256="0" * 64), dict(debugger_sha256="f" * 64)):
        r = assess(cmd(**changes), 1)
        assert r["status"] == "rejected" and "observation" not in r
    if previous:
        r = assess(cmd(debugger=previous, debugger_sha256=sha(previous.read_bytes())), 1)
        assert r["status"] == "rejected" and "observation" not in r
    path = cases[1][0]
    aliased_reader = root / "alias.exe"
    os.link(path, aliased_reader)
    try:
        r = assess(cmd(debugger=aliased_reader, debugger_sha256=cases[1][1]), 1)
        assert r["status"] == "rejected" and r["reason"] == "input_roles_alias"
    finally:
        aliased_reader.unlink()
    clone = root / "unprotected.kntimeline"
    shutil.copyfile(path, clone)
    assert assess(cmd(archive=clone), 1)["status"] == "rejected"
    tamper = path.parent / "changed.kntimeline"
    raw = bytearray(path.read_bytes())
    raw[-2] = ord("1") if raw[-2] == ord("0") else ord("0")
    tamper.write_bytes(raw)
    assert assess(cmd(archive=tamper, package_sha256=sha(raw)), 1)["status"] == "rejected"
    # A writable redirection must never target the installed reader used by another verification.
    disposable_reader = root / "redirection reader.exe"
    shutil.copyfile(cli, disposable_reader)
    probe = cmd(debugger=disposable_reader)
    with disposable_reader.open("ab"):
        assert assess(probe, 1)["status"] == "rejected"
    assert run(probe).stdout == saved
    collisions(probe, (path, path.parent / "store.knprivacy", metadata, disposable_reader), root / "redirected")
    assert run(cmd()).stdout == saved
    print("Passed Windows file, stream, native admission, publisher authority, history, delegation and output-alias controls.", flush=True)


def independent_reference(args, cli, reader_pin, fixture, root):
    data = args.external_file.read_bytes()
    cases, _ = capture(cli, fixture, root / "independent reference", (1, 9), encrypted=True, separate=data)
    root_pin = sha(args.external_root.read_bytes())
    metadata = root / "separate publisher envelope"
    shutil.copyfile(args.external_envelope, metadata)
    changes = dict(target=args.external_target, verification_time=args.external_verification_time)
    for event in cases:
        cmd = arguments(cli, reader_pin, cases[event], metadata, root_pin, **changes)
        report = assess(cmd)
        assert report["status"] == "matched" and report["reference_trust"] == "R-approved" and report["signed_target_stream_edge"] is None
        assert report["observation"]["stream_status"] == ("different_stream" if event == 1 else "reference_not_retained")
        assert report["observation"]["reference_sha512"] == hashlib.sha512(data).hexdigest()
        assert report["target_comparison"]["signed_length"] == len(data)
        assert run(cmd).stdout == run(cmd).stdout
    weak = root / "weak"
    archive["retained"]["initialize"](cli, weak, False)
    path, pin, native = cases[1]
    weak_case = weak / path.name
    weak_case.write_bytes(path.read_bytes())
    rejected = assess(arguments(cli, reader_pin, (weak_case, pin, native), metadata, root_pin, **changes), 1)
    assert rejected["status"] == "rejected" and "observation" not in rejected
    other, _ = capture(cli, fixture, root / "different signed target", (1,))
    r = assess(arguments(cli, reader_pin, other[1], metadata, root_pin, **changes))
    assert r["status"] == "different" and r["reference_trust"] == "R-retained" and r["signed_target_stream_edge"] is None
    print("Passed external target, independent root, historical evaluation, EFS and signed-target mismatch controls.", flush=True)


def maximum_reference(cli, reader_pin, fixture, root):
    data = bytes(64 << 20)
    cases, _ = capture(cli, fixture, root / "maximum reference", (1,), separate=data)
    repo = repo_tools["Repository"]()
    metadata = root / "maximum signed descriptor"
    for ending, verdict in ((b"\x00", "matched"), (b"\x01", "different")):
        observed = hashlib.sha512(memoryview(data)[:-1])
        observed.update(ending)
        entry = dict(length=len(data), hashes=dict(sha512=observed.hexdigest()))
        files = repo.files({"targets": {"targets": {TARGET: entry}}})
        metadata.write_bytes(repo_tools["bundle"](files))
        r = assess(arguments(cli, reader_pin, cases[1], metadata, sha(files["root"])))
        assert r["status"] == verdict and r["observation"]["reference_bytes"] == len(data)
        assert r["signed_target_stream_edge"] is None
    print("Passed 64 MiB whole-reference and final-byte SHA-512 controls.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--previous-cli", type=Path)
    parser.add_argument("--maximum-reference", action="store_true")
    for name in ("file", "root", "envelope", "target", "verification-time"):
        parser.add_argument("--external-" + name, type=Path if name in ("file", "root", "envelope") else str)
    args = parser.parse_args()
    external = [args.external_file, args.external_root, args.external_envelope, args.external_target, args.external_verification_time]
    if any(external) and not all(external):
        parser.error("supply all five external publisher study arguments together")
    cli, fixture = args.cli.resolve(strict=True), args.fixture.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="kn-timeline-publisher-") as disposable:
        root = Path(disposable)
        pin = sha(cli.read_bytes())
        exercise(cli, pin, fixture, root, args.previous_cli.resolve(strict=True) if args.previous_cli else None)
        if all(external):
            independent_reference(args, cli, pin, fixture, root)
        if args.maximum_reference:
            maximum_reference(cli, pin, fixture, root)
