"""Exercise Windows signing evidence on archived PE bytes after the source and capture stores are removed."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile

from owned_module_benchmark import sha
from windows_pe_trust import verify_reference, WinTrust


HERE = Path(__file__).resolve().parent
TOOL = HERE / "assess-timeline-publisher.py"


def pause_at_verification(argv):
    # Signal from inside the actual trust call, after the exclusive file contains the complete member.
    def pause(trust, info, embedded, revocation, proof):
        os_handle = info.file
        import ctypes
        from ctypes import wintypes
        from etl_reader_process import WindowsFiles
        attrs = (wintypes.DWORD * 2)()
        assert WindowsFiles().info(os_handle, 9, attrs, ctypes.sizeof(attrs))
        os.write(sys.stdout.fileno(), f"READY {os.getpid()} {attrs[0]}\n".encode("ascii"))
        sys.stdin.buffer.read(1)
        raise AssertionError("the parent should terminate this verifier")

    WinTrust.verify_signature = pause
    return runpy.run_path(str(TOOL))["main"](argv)


def interrupted(cmd, directory, encrypted):
    # The Windows venv launcher can spawn a second process. Terminate the actual handle owner.
    with subprocess.Popen([sys._base_executable, "-B", "-S", __file__, "--pause", *cmd[4:]],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child, ThreadPoolExecutor(1) as reader:
        try:
            notice = reader.submit(child.stdout.readline).result(timeout=30).split()
            assert len(notice) == 3 and notice[0] == b"READY" and child.poll() is None, "verifier did not reach WinTrust"
            assert int(notice[1]) == child.pid and bool(int(notice[2]) & stat.FILE_ATTRIBUTE_ENCRYPTED) == encrypted
            scratch, = directory.glob(".kn-signature-*.knstreamref")
            try:
                scratch.open("rb").close()
            except PermissionError:
                pass
            else:
                raise AssertionError("another reader opened the temporary image")
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=15)
    assert not list(directory.glob(".kn-signature-*")), "interrupted verification retained the PE"


def protected_outputs(cmd, paths, alias):
    for path in paths:
        before = sha(path.read_bytes())
        os.link(path, alias)
        try:
            for args in (cmd, [*cmd[:5], "--help", *cmd[5:]],
                         [*cmd[:5], "--bad-option", *["=".join(cmd[i:i + 2]) for i in range(5, len(cmd), 2)]]):
                for stream in ("stdout", "stderr"):
                    with alias.open("ab") as sink:
                        sinks = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        sinks[stream] = sink
                        proc = subprocess.run(args, timeout=30, **sinks)
                    assert proc.returncode == 2 and not proc.stdout and not proc.stderr and sha(path.read_bytes()) == before
        finally:
            alias.unlink()


def exercise(args, root):
    archive = runpy.run_path(str(HERE / "test-timeline-publisher.py"))
    run = archive["run"]
    reader_pin = sha(args.cli.read_bytes())
    catalog = root / "retained windows catalog.cat"
    shutil.copyfile(args.catalog, catalog)
    cat_pin = sha(catalog.read_bytes())
    system = Path(os.environ["SystemRoot"]) / "System32" / "version.dll"
    cases, pe = archive["capture"](args.cli, args.fixture, root / "catalog loads", (1, 2, 3, 4, 6, 9))
    embedded, second_pe = archive["capture"](args.cli, args.fixture, root / "embedded loads", (1, 2, 3, 9),
                                             encrypted=True, image=args.embedded)

    def command(case, signer, use_catalog=False, **changes):
        options = dict(debugger=args.cli, debugger_sha256=reader_pin, archive=case[0], package_sha256=case[1],
                       signer_sha256=signer, revocation="none")
        if use_catalog:
            options.update(catalog=catalog, catalog_sha256=cat_pin)
        options.update(changes)
        return [sys.executable, "-B", "-S", TOOL, "windows-signature",
                *(item for name, value in options.items() for item in ("--" + name.replace("_", "-"), str(value)))]

    def decide(cmd, status, reason=None):
        proc = run(cmd, int(status in ("unresolved", "rejected")))
        assert not proc.stderr
        result = json.loads(proc.stdout)
        assert result["schema"] == "kn.timeline_windows_signature.v1" and result["status"] == status, result
        if reason:
            assert result["reason"] == reason, result
        if status != "verified":
            assert result.get("signature_verified_stream_edge") is None
        return result

    for cohort, raw, expected, path, uses_catalog in ((cases, pe, args.catalog_signer, system, True),
                                                      (embedded, second_pe, args.embedded_signer, args.embedded, False)):
        for event, case in cohort.items():
            result = decide(command(case, expected, uses_catalog), "verified")
            proof = result["windows_publisher"]
            assert result["observation"]["reference_sha256"] == proof["reference_sha256"] == sha(raw)
            assert proof["reference_bytes"] == len(raw) and result["reference_trust"] == "R-retained"
            assert result["observation"]["original_event_sha256"] == case[2]["edge"]["evidence"]["original_event_sha256"]
            assert result["package_sha256"] == case[1] and result["signature_verified_stream_edge"] == case[2]["reference_stream"]["edge"]
            assert bool(result["signature_verified_stream_edge"]) == (event in (1, 2))
            assert result["trust_evaluated_at"] == "replay" and result["signature_scope"] == "authenticode_pe_image"
            assert (proof["signer_certificate_sha256"], proof["wintrust_status"]) == (expected, "0x00000000")
            assert (proof["signature_policy"]["kind"] == "catalog") == uses_catalog
            if uses_catalog:
                assert proof["catalog_sha256"] == cat_pin and len(proof["catalog_member_sha256"]) == 64
        case = cohort[1]
        different = decide(command(case, "0" * 64, uses_catalog), "different_signer", "signer_certificate_mismatch")
        assert different["windows_publisher"]["signer_certificate_sha256"] == expected
        policy = dict(different["windows_publisher"]["signature_policy"], signer_certificate_sha256=expected, revocation="cached_chain")
        direct = verify_reference(path, sha(raw), 64 << 20, catalog if uses_catalog else None, policy)
        replay = decide(command(case, expected, uses_catalog, revocation="cached_chain"),
                        "verified" if direct["status"] == "verified" else "unresolved", direct["status"])
        assert replay["windows_publisher"]["wintrust_status"] == direct["wintrust_status"]
        interrupted(command(case, expected, uses_catalog), case[0].parent, not uses_catalog)

    cmd = command(cases[1], args.catalog_signer, True)
    decide(command(cases[1], args.catalog_signer, True, catalog_sha256="0"*64), "unresolved", "catalog_digest_mismatch")
    decide(command(cases[1], args.catalog_signer, True, catalog=root / "absent"), "unresolved")
    decide(command(embedded[1], args.catalog_signer, True), "unresolved", "wintrust_rejected")
    decide(command(cases[1], args.catalog_signer, True, package_sha256="1"*64), "rejected", "native_package_digest_mismatch")
    decide(command(cases[1], args.catalog_signer, True, debugger_sha256="1"*64), "rejected", "debugger_pin_mismatch")
    invalid, _ = archive["capture"](args.cli, args.fixture, root / "non PE", (1,), separate=b"ordinary retained reference")
    decide(command(invalid[1], args.embedded_signer), "unresolved", "invalid_pe_reference")
    run(cmd[:-2], 2)
    run(cmd[:-4] + cmd[-2:], 2)
    # With the optional TUF packages absent, the original mode reports that dependency first.
    legacy = archive["arguments"](args.cli, reader_pin, cases[1], catalog, cat_pin, debugger=root / "not-an-executable.txt")
    missing = run([sys.executable, "-E", "-S", *legacy[1:]], 1)
    assert json.loads(missing.stdout)["reason"] == "publisher_verifier_unavailable"
    protected_outputs(cmd, (catalog, cases[1][0], cases[1][0].parent / "store.knprivacy"), root / "output alias")
    with ThreadPoolExecutor(max_workers=3) as pool:
        for result in pool.map(lambda c: decide(c, "verified"), (cmd, cmd, command(embedded[1], args.embedded_signer))):
            assert result["signature_verified_stream_edge"]
    for case in (cases[1], embedded[1], invalid[1]):
        assert not list(case[0].parent.glob(".kn-signature-*"))
        assert sha(case[0].read_bytes()) == case[1]
    assert sha(catalog.read_bytes()) == cat_pin
    print("Passed six catalog and four embedded PE events, signer, member and revocation controls, output protection and concurrent replay.")
    print("Both ACL and EFS temporary images were exclusive at WinTrust and removed when the verification process was killed.")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--pause"]:
        sys.exit(pause_at_verification(sys.argv[2:]))
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cli", "fixture", "catalog", "embedded"):
        parser.add_argument("--" + name, required=True, type=lambda p: Path(p).resolve(strict=True))
    for name in ("catalog-signer", "embedded-signer"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-archived-pe-signature-") as directory:
        exercise(args, Path(directory))
