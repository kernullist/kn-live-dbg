"""Exercise offline image and IRP claim checks against the native fixture producers."""
import argparse
import contextlib
import ctypes
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import threading


POLICY = "kn.disclosure_claim_policy.v1"
PROPOSAL = "kn.disclosure_claim_proposal.v1"
IMAGE = {
    "difference_in_compared_bytes": ["compared_bytes", "changed_bytes"],
    "recorded_extent_fully_compared": ["extent_bytes", "compared_bytes", "excluded_bytes", "unreadable_bytes", "unobserved_bytes"],
    "qualified_match_across_recorded_extent": ["extent_bytes", "compared_bytes", "changed_bytes", "reference_qualified"],
}
IRP = {
    "supplied_inventory_marked_complete": ["supplied_threads", "threads_visited", "qualified_replay", "complete_for_supplied_inventory"],
    "requests_retained": ["irps_inspected", "requests_retained"],
    "unstable_observations_recorded": ["unstable_observations"],
    "original_claims_omitted": ["recorded_claims/claims_possible", "recorded_claims/claims_emitted", "recorded_claims/claims_omitted"],
    "contradiction_in_emitted_claims": ["recorded_claims/claims_emitted", "recorded_claims/contradicted"],
}
VERDICT = {True: "supported", False: "refuted", None: "inconclusive"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(packet):
    return json.dumps(packet, separators=(",", ":")).encode()


def packet(report, claims):
    return dict(schema=PROPOSAL, policy=POLICY, manifest_sha256=report["manifest_sha256"],
                facts_sha256=report["facts_sha256"], claims=claims)


def verify_report(root, report, fields, expected):
    facts = (root / "facts.knshare").read_bytes()
    manifest = (root / "redaction.knredact").read_bytes()
    assert report["schema"] == "kn.disclosure_investigation.v1" and report["policy"] == POLICY
    assert report["facts"] == json.loads(facts) and report["facts_sha256"] == sha(facts)
    assert report["manifest_sha256"] == sha(manifest)
    assert report["proposal_sha256"] is None and report["all_verified"] is None and report["checks"] == []
    assert json.dumps(json.loads(manifest)["source_path"]) not in json.dumps(report)
    prefix = f"kn.disclosure_fact.v1\n{sha(manifest)}\n{sha(facts)}\n"
    ids = {}
    claims = []
    assert len(report["hypotheses"]) == len(fields) == len(expected)
    for row, (name, pointers), verdict in zip(report["hypotheses"], fields.items(), expected):
        assert row["claim"] == name and row["verdict"] == VERDICT[verdict], (name, row["verdict"], verdict)
        assert bool(row["missing_evidence"]) == (verdict is None)
        witnesses = []
        for key in pointers:
            value = report["facts"]
            for component in key.split("/"):
                value = value[component]
            pointer = "/" + key
            ids[pointer] = sha((prefix + pointer).encode())
            witnesses.append(ids[pointer])
        assert row["evidence_ids"] == witnesses
        claims.append(dict(claim=name, verdict=VERDICT[verdict] if verdict is not None else "supported", evidence_ids=witnesses))
    assert len(report["evidence"]) == len(ids)
    assert {entry["pointer"]: entry["id"] for entry in report["evidence"]} == ids
    return claims


def exercise(args, folder, env):
    inspect = runpy.run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]
    exe = folder / "KnLiveDbg.exe"
    shutil.copyfile(args.exe, exe)
    publisher = args.irp_publisher.resolve(strict=True)
    producer = args.previous_cli.resolve(strict=True) if args.previous_cli else exe
    calls = 0

    def run(*tail, expected=0, data=b"", cli=exe, stdin=None, stdout=subprocess.PIPE):
        nonlocal calls
        calls += 1
        p = subprocess.run([cli, *tail], cwd=folder, env=env, input=data if stdin is None else None, stdin=stdin,
                           stdout=stdout, stderr=subprocess.PIPE, timeout=60)
        assert p.returncode == expected, (tail[:3], p.returncode, p.stderr)
        if p.stdout or expected == 0:
            assert not p.stderr, (tail[:3], p.stderr)
        return p.stdout

    def check(root, proposal, results, *, formatted=None):
        raw = encode(proposal) if formatted is None else formatted
        accepted = all(result == "verified" for result in results)
        response = run("--offline", "ai", "check-claims", root, data=raw, expected=0 if accepted else 1)
        checked = json.loads(response)
        assert checked["proposal_sha256"] == sha(raw) and checked["all_verified"] is accepted
        assert [row["result"] for row in checked["checks"]] == results
        for row, submitted in zip(checked["checks"], proposal["claims"], strict=True):
            assert row["claim"] == submitted["claim"] and row["proposed_verdict"] == submitted["verdict"]
            assert row["evidence_ids"] == submitted["evidence_ids"]
        return response

    def prepare(source, name, family, *, efs=False):
        root = folder / name
        flags = [] if efs else ["/acl-only"]
        published = json.loads(run("--offline", "!kmon", "redact-" + family, source, root, *flags, "/json", cli=producer))
        assert published["status"] == "ready"
        if efs:
            for path in (root, *root.iterdir()):
                flags = ctypes.windll.kernel32.GetFileAttributesW(str(path))
                assert flags != -1 and flags & 0x4000
        return root

    def inspect_package(root, fields, expected):
        before = {path.name: sha(path.read_bytes()) for path in root.iterdir()}
        raw = run("--offline", "ai", "investigate", root)
        report = json.loads(raw)
        claims = verify_report(root, report, fields, expected)
        proposed = packet(report, claims)
        results = ["verified" if known is not None else "verdict_not_established" for known in expected]
        result = check(root, proposed, results)
        for record in (raw, encode(proposed), result):
            assert "private-evidence-bundle" in {r["rule"] for r in inspect("renamed.txt", record)}
        assert run("--offline", "ai", "investigate", root) == raw
        assert before == {path.name: sha(path.read_bytes()) for path in root.iterdir()}
        return proposed

    help_text = run("--help")
    for action in ("investigate", "check-claims"):
        assert f"--offline ai {action} <private-package>".encode() in help_text
        assert not run("--offline", "ai", action, expected=2)
    caps = json.loads(run("--mode", "offline", "--capabilities"))["capabilities"]
    assert [r["backend"] for r in caps if r["domain"] == "ai" and r["operation"] == "offline_claim_check"] == ["local_files"]

    # Fixed expectations from the retained native fixtures. An observed change
    # can refute a full match even when half the requested extent was missed.
    images = {
        "sweep_clean": (False, True, True), "sweep_modified": (True, True, False),
        "sweep_gap": (False, False, None), "sweep_modified_gap": (True, False, False),
        "sweep_excluded": (False, False, None), "unstable": (False, False, None),
        "guard": (None, None, None), "identity": (None, False, None),
    }
    cases = {}
    for name, verdicts in images.items():
        source = "image-sweeps/sweep-7-1.knsweep" if name.startswith("sweep_") else "image-reads/slice.knslice"
        root = prepare((args.slices / name / source).resolve(strict=True), name, "image", efs=args.efs and name == "guard")
        cases[name] = inspect_package(root, IMAGE, verdicts)

    for ref in args.irps.glob("irp-reference-*.knblob"):
        shutil.copyfile(ref, folder / ref.name)
    for number, recorded, expected in ((1, False, (True, True, False, None, None)),
                                       (8, False, (False, False, True, None, None)),
                                       (12, False, (False, True, False, None, None)),
                                       (20, True, (True, False, False, False, False)),
                                       (21, True, (True, True, False, True, True))):
        original = (args.irps / f"case-{number}.knirp").resolve(strict=True)
        owned = folder / original.name
        if recorded:
            run("--publish-irp", original, owned, cli=publisher)
        else:
            shutil.copyfile(original, owned)
        root = prepare(owned, f"irp-{number}", "irp")
        owned.unlink()
        fields = IRP.copy()
        if not recorded:
            fields["original_claims_omitted"] = fields["contradiction_in_emitted_claims"] = ["recorded_claims"]
        cases[root.name] = inspect_package(root, fields, expected)

    root = folder / "sweep_clean"
    base = cases[root.name]
    rows = base["claims"]
    first = rows[0]
    for formatted in (json.dumps(base, indent=2, sort_keys=True).encode(), encode(base).ljust(8192)):
        check(root, base, ["verified"] * len(rows), formatted=formatted)
    check(root, dict(base, claims=[dict(first, evidence_ids=first["evidence_ids"][::-1])]), ["verified"])
    check(root, dict(base, claims=[dict(first, verdict="supported"), rows[1]]), ["verdict_not_established", "verified"])
    check(root, dict(base, claims=[dict(first, evidence_ids=first["evidence_ids"][:1])]), ["missing_required_witness"])
    for foreign in (cases["sweep_modified"]["claims"][0]["evidence_ids"], rows[1]["evidence_ids"], ["f" * 64]):
        check(root, dict(base, claims=[dict(first, evidence_ids=foreign)]), ["citation_outside_decisive_evidence"])

    invalid = [dict(base, schema="wrong"), dict(base, policy="wrong"), dict(base, manifest_sha256="0" * 64),
               dict(base, facts_sha256="0" * 64), dict(base, command="unused"), dict(base, claims=[]),
               dict(base, claims=[first, first]), dict(base, claims=rows + [first]), cases["sweep_modified"],
               dict(base, claims=[first, dict(rows[1], command="unused")])]
    for row in (dict(first, command="unused"), dict(first, claim="whole_image_trusted"), cases["irp-1"]["claims"][0],
                dict(first, verdict="inconclusive"), dict(first, evidence_ids=[]), dict(first, evidence_ids=[42]),
                dict(first, evidence_ids=["0" * 63]), dict(first, evidence_ids=["a" * 64] * 2)):
        invalid.append(dict(base, claims=[row]))
    bad = [b"", b"\xff", b"\x00", encode(base)[:-1], encode(base) + b"{}", encode(base).ljust(8193),
           encode(base).replace(b'"policy":', b'"pol\\u0069cy":"extra","policy":'),
           encode(base).replace(b'"claim":', b'"claim":"other","claim":')]
    for raw in [*map(encode, invalid), *bad]:
        assert not run("--offline", "ai", "check-claims", root, data=raw, expected=2)

    proposal_file = folder / "proposal.json"
    proposal_file.write_bytes(encode(base))
    output = folder / "verified.json"
    with proposal_file.open("rb") as source, output.open("xb") as sink:
        run("--offline", "ai", "check-claims", root, stdin=source, stdout=sink)
    prior = output.read_bytes()
    assert json.loads(prior)["all_verified"] is True
    with output.open("ab") as sink:
        for action in ("investigate", "check-claims"):
            run("--offline", "ai", action, root, data=encode(base), stdout=sink, expected=1)
            run("--offline", "ai", action, root, "--mode", "offline", stdout=sink, expected=2)
    assert output.read_bytes() == prior
    target = folder / "empty.txt"
    target.touch()
    alias = folder / "alias.txt"
    os.link(target, alias)
    with alias.open("ab") as sink:
        for action in ("investigate", "check-claims"):
            run("--offline", "ai", action, root, data=encode(base), stdout=sink, expected=1)
    assert not target.read_bytes()
    api = ctypes.windll.kernel32
    for path in (proposal_file, root / "facts.knshare", root / "redaction.knredact"):
        with proposal_file.open("rb") as source:
            flags = api.GetFileAttributesW(str(path))
            assert flags != -1 and not flags & 0x1000
            assert api.SetFileAttributesW(str(path), flags | 0x1000)
            try:
                assert api.GetFileAttributesW(str(path)) & 0x1000
                assert not run("--offline", "ai", "check-claims", root, stdin=source,
                               expected=2 if path == proposal_file else 1)
            finally:
                assert api.SetFileAttributesW(str(path), flags)
    with (root / "inside.json").open("xb") as sink:
        for action in ("investigate", "check-claims"):
            run("--offline", "ai", action, root, data=encode(base), stdout=sink, expected=1)
    assert not (root / "inside.json").read_bytes()
    manifest = root / "redaction.knredact"
    saved = manifest.read_bytes()
    try:
        changed = json.loads(saved)
        changed["created_filetime"] = str(int(changed["created_filetime"]) + 1)
        manifest.write_bytes(encode(changed))
        assert not run("--offline", "ai", "check-claims", root, data=encode(base), expected=2)
        rebuilt = json.loads(run("--offline", "ai", "investigate", root))
        assert rebuilt["facts_sha256"] == base["facts_sha256"] and rebuilt["manifest_sha256"] != base["manifest_sha256"]
        check(root, packet(rebuilt, [first]), ["citation_outside_decisive_evidence"])
        manifest.write_bytes(saved[:-1])
        assert not run("--offline", "ai", "investigate", root, expected=1)
    finally:
        manifest.write_bytes(saved)
    check(root, base, ["verified"] * len(rows))
    assert not (folder / "KnOfflineModel.exe").exists()
    print(f"[disclosure.claims] packages={len(cases)} verdicts={sum(len(p['claims']) for p in cases.values())} "
          f"invalid={len(invalid) + len(bad)} calls={calls} efs={args.efs} previous_producer={bool(args.previous_cli)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "slices", "irps", "irp-publisher"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--previous-cli", type=Path, help="prepare packages with a previous release console")
    parser.add_argument("--efs", action="store_true", help="also require an encrypted native image package")
    args = parser.parse_args()
    requests = []

    class Receiver(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.command)
            self.send_error(404)

        do_POST = do_GET

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory(prefix="kn-claims-") as directory, \
            http.server.HTTPServer(("127.0.0.1", 0), Receiver) as server, contextlib.ExitStack() as stack:
        listener = threading.Thread(target=server.serve_forever)
        listener.start()
        stack.callback(listener.join)
        stack.callback(server.shutdown)
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith(
            ("KNLIVEDBG_", "KERNFORGE_", "OPENAI_", "OPENROUTER_", "DEEPSEEK_", "CODEX_"))}
        env.update(KNLIVEDBG_AI_REMOTE_POLICY="allow-remote", KNLIVEDBG_AI_PROVIDER="openrouter",
                   KNLIVEDBG_AI_BASE_URL=f"http://127.0.0.1:{server.server_port}", KNLIVEDBG_OPENROUTER_API_KEY="sk-replace-me")
        exercise(args, Path(directory), env)
        assert not requests
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as control:
            control.request("GET", "/control")
            assert control.getresponse().status == 404 and requests == ["GET"]
        print("Confirmed no provider requests and one successful listener control")


if __name__ == "__main__":
    main()
