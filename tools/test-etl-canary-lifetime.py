"""Verify live ETW writer lifetimes at the supervisor and native replay boundaries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
SIGNED = runpy.run_path(str(HERE / "test-etl-canary-supervision.py"))
REPLAY = SIGNED["REPLAY"]
digest, command, native = SIGNED["digest"], SIGNED["command"], SIGNED["native"]
SCHEMA = "kn.etl_canary_supervision.v2"
HEADER = dict(alg="ES256", typ=SCHEMA + "+jws")
REQUIRE = "--require-writer-lifetime"


# Test packages run on disposable captures only. Simulate a consistently
# wrong observer BEFORE the supervisor signs the launch, including fresh hashes.
EDIT_EXIT = b"""
        folder = local_path(args.output)
        report = folder / "writer.json"
        witness = folder / "writer-witness.json"
        data, row = json.loads(report.read_bytes()), json.loads(witness.read_bytes())
        tick = int(row["thread_exit_filetime"])
        tick += 1 if tick < int(row["process_exit_filetime"]) else -1
        assert int(row["thread_create_filetime"]) <= tick <= int(row["process_exit_filetime"])
        data["canary_placement"]["writer_lifetime"]["thread_exit_filetime"] = str(tick)
        report.write_bytes((json.dumps(data, separators=(",", ":")) + "\\n").encode("ascii"))
        row["canary_report_sha256"] = result["canary_report_sha256"] = sha(report.read_bytes())
        row["thread_exit_filetime"] = str(tick)
        witness.write_bytes(encoded(row))
        result["writer_witness_sha256"] = sha(witness.read_bytes())
"""


EDIT_RECHECK = b"""
        witness = local_path(args.output) / "writer-witness.json"
        row = json.loads(witness.read_bytes())
        field = "thread_create_filetime_at_exit"
        row[field] = str(int(row[field]) + 1)
        witness.write_bytes(encoded(row))
        result["writer_witness_sha256"] = sha(witness.read_bytes())
"""

EDIT_REPORT = b"""
        folder = local_path(args.output)
        report, witness = folder / "writer.json", folder / "writer-witness.json"
        data, row = json.loads(report.read_bytes()), json.loads(witness.read_bytes())
        assert data["canary_placement"]["writer_lifetime"]["writes_enclosed"] is True
        data["canary_placement"]["writer_lifetime"]["writes_enclosed"] = False
        report.write_bytes((json.dumps(data, separators=(",", ":")) + "\\n").encode("ascii"))
        row["canary_report_sha256"] = result["canary_report_sha256"] = sha(report.read_bytes())
        witness.write_bytes(encoded(row))
        result["writer_witness_sha256"] = sha(witness.read_bytes())
"""


def fault_packages(root, archive):
    edits = {"early-edit": EDIT_EXIT, "exit-recheck": EDIT_RECHECK, "late-report": EDIT_REPORT}
    for fault in (*edits, "wrong-tid", "wrong-session"):
        with zipfile.ZipFile(archive) as source, zipfile.ZipFile(root / (fault + ".pyz"), "x") as output:
            for name in source.namelist():
                data = source.read(name)
                if name == "__main__.py":
                    if fault in edits:
                        marker = b"        acquire(args, result)"
                        assert data.count(marker) == 1
                        data = data.replace(marker, marker + edits[fault])
                    else:
                        # Retain the controller's final status even if the
                        # observer could not release it through the gate.
                        marker = b"                    child.communicate(timeout=15)\n                except"
                        assert data.count(marker) == 1
                        data = data.replace(marker, b'                    aborted, _ = child.communicate(timeout=15)\n'
                                            b'                    local_path(command[2]).joinpath("aborted.json").write_bytes(aborted)\n'
                                            b'                except')
                        marker = b'row["writer_tid"], 0, int(child._handle), thread.value, session)'
                        assert data.count(marker) == 1
                        if fault == "wrong-tid":
                            data = data.replace(marker, marker.replace(b"],", b"] + 1,", 1))
                        else:
                            data = data.replace(marker, marker.replace(b"session)", b"bytes(reversed(session)))"))
                    compile(data, name, "exec")
                output.writestr(name, data)


LAUNCH = SIGNED["SETUP"] + r"""
    $attempts = foreach ($kind in 'wrong-tid','wrong-session','early-edit','exit-recheck','late-report','launch-only','normal','loss') {
        $a = $config.Clone()
        $a.OutputDirectory = Join-Path $root $kind
        $a.Challenge = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
        if ($kind -notin 'normal','loss') {
            $fault = if ($kind -eq 'launch-only') { 'early-edit' } else { $kind }
            $a.Package = Join-Path $root ($fault + '.pyz')
            $a.PackageSha256 = (Get-FileHash -LiteralPath $a.Package).Hash
        }
        $failure = ''
        try {
            $info = & $env:KN_CANARY_SCRIPT @a -VerifyWriterLifetime:($kind -ne 'launch-only') -ProbeLoss:($kind -eq 'loss')
        } catch { $failure = $_.Exception.Message }
        if ($kind -in 'early-edit','exit-recheck','late-report','wrong-tid','wrong-session') {
            if (!$failure -or (Test-Path -LiteralPath (Join-Path $a.OutputDirectory 'observer.jws'))) {
                throw "Signed a faulty $kind capture"
            }
            if ($kind -eq 'early-edit' -and $failure -ne 'Supervisor writer lifetime mismatch') {
                throw "Wrong refusal for $kind"
            }
            if ($kind -eq 'exit-recheck' -and $failure -ne 'Supervisor writer interval mismatch') {
                throw "Wrong refusal for $kind"
            }
            if ($kind -eq 'late-report' -and $failure -ne 'Supervisor replay refused') {
                throw "Wrong refusal for $kind"
            }
            continue
        }
        if ($failure) { throw $failure }
        @{kind=$kind; challenge=$a.Challenge; info=$info}
    }
    @{point=$pub; runs=$attempts} | ConvertTo-Json -Depth 6 -Compress
} finally { $key.Dispose() }
"""


def capture(root, exe):
    archive = SIGNED["package"](root)
    fault_packages(root, archive)
    python = Path(sys.executable)
    env = dict(os.environ, KN_CANARY_WORK=str(root), KN_CANARY_PYTHON=str(python), KN_CANARY_PYTHON_SHA=digest(python),
               KN_CANARY_PACKAGE_SHA=digest(archive), KN_CANARY_EXE=str(exe), KN_CANARY_EXE_SHA=digest(exe),
               KN_CANARY_CHALLENGE=secrets.token_hex(32), KN_CANARY_SCRIPT=str(HERE / "Invoke-EtlCanaryObservation.ps1"))
    result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", LAUNCH],
                            env=env, capture_output=True, timeout=240)
    assert not result.returncode, (result.returncode, result.stderr[:360])
    runs = json.loads(result.stdout.decode("utf-8-sig"))
    for fault in ("wrong-tid", "wrong-session"):
        folder = root / fault
        body = json.loads((folder / "aborted.json").read_bytes())
        assert body["stage"] == "writer_witness_gate" and body["status"] == "unavailable"
        assert body["canary_code"]["contexts_checked"] == 0 and body["writer_tid"] is None
        assert body["cleanup_query_win32"] == 4201 and body["stop_win32"] == body["unregister_win32"] == 0
        assert not (folder / "writer-witness.json").exists()
    print("Stopped both misbound sessions with zero writes and no signature")
    recheck = json.loads((root / "exit-recheck" / "writer-witness.json").read_bytes())
    assert int(recheck["thread_create_filetime_at_exit"]) == int(recheck["thread_create_filetime"]) + 1
    print("Refused an inconsistent creation time at exit before publication")
    changed = json.loads((root / "late-report" / "writer.json").read_bytes())
    assert changed["canary_placement"]["writer_lifetime"]["writes_enclosed"] is False
    print("Refused a changed controller verdict on final replay before signing")
    # The changed files still match one another. An unsigned refusal
    # would not prove that the supervisor caught the independent disagreement.
    folder = root / "early-edit"
    witness = folder / "writer-witness.json"
    edited = [*REPLAY["arguments"](next(folder.glob("*.etl")), folder / "writer.json", exe),
              "--writer-witness", witness, digest(witness)]
    assert json.loads(command(exe, *edited).stdout)["status"] == "matched"
    assert [r["kind"] for r in runs["runs"]] == ["launch-only", "normal", "loss"]
    args = []
    for run in runs["runs"]:
        folder = root / run["kind"]
        summary = run["info"]["Receipt"]
        lifetime = run["kind"] != "launch-only"
        assert summary["schema"] == ("kn.etl_canary_observation.v3" if lifetime else "kn.etl_canary_observation.v2")
        assert summary["status"] == "matched" and summary["observer_challenge"] == run["challenge"].lower()
        etl = folder / summary["etl_name"]
        report, witness, token = (folder / name for name in ("writer.json", "writer-witness.json", "observer.jws"))
        assert set(folder.iterdir()) == {etl, report, witness, token}
        assert digest(token) == run["info"]["StatementSha256"]
        package = archive if lifetime else root / "early-edit.pyz"
        args.append([*REPLAY["arguments"](etl, report, exe), "--writer-witness", witness, digest(witness),
                     "--observer-statement", token, digest(token), runs["point"], summary["observer_challenge"],
                     digest(python), digest(package)] + ([REQUIRE] if lifetime else []))
    return args


def read(reader, args, failure=None):
    proc = command(reader, *args, expected=1 if failure else 0)
    assert b"AddressSanitizer:" not in proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["schema"] == "kn.etl_canary_replay.v4"
    if failure:
        assert doc == dict(schema=doc["schema"], stage=failure, status="unavailable"), doc.get("stage")
        return
    assert doc["status"] == "matched" and doc["writer_lifetime_independently_verified"] is True
    proof = doc["writer_witness"]
    assert proof["writer_lifetime_source"] == "supervisor_held_handles" and proof["status"] == "matched"
    assert proof["observer_authenticated"] is True and proof["observer_runtime_attested"] is False
    assert proof["supervisor_signature_verified"] is True and proof["observer_statement_sha256"] == args[15]
    assert proof["supervisor_key_sha256"] == hashlib.sha256(bytes.fromhex(args[16])).hexdigest()
    # Compare every original field and delivered marker against the
    # three-file reader. A live lifetime must not qualify CPU execution.
    plain = json.loads(command(reader, *args[:10]).stdout)
    assert plain["writer_lifetime_independently_verified"] is False
    assert doc["execution_observed"] is doc["collector_authenticated"] is doc["cpu_sample"] is False
    assert doc["verified_level"] == "unqualified"
    assert doc == {**plain, "schema": doc["schema"], "writer_lifetime_independently_verified": True, "writer_witness": proof}
    return doc


def compare(root, exe, reader, args, openssl, typed):
    claims = SIGNED["verify_supervisor"](openssl, root, args, SCHEMA)
    row = claims["writer_lifetime"]
    report = json.loads(args[5].read_bytes())
    witness = json.loads(args[11].read_bytes())
    data = read(reader, args)
    proof = data["writer_witness"]
    assert row["source"] == proof["writer_lifetime_source"]
    life = report["canary_placement"]["writer_lifetime"]
    ready, end = "supervisor_writer_ready_qpc", "supervisor_writer_exit_observed_qpc"
    assert proof[ready] == row[ready] and proof[end] == row[end]
    ticks = [claims["supervisor_begin_qpc"], witness["witness_begin_qpc"], witness["witness_ready_qpc"], row[ready],
             life["writer_release_qpc"], life["writer_exit_observed_qpc"], witness["witness_end_qpc"], row[end],
             claims["supervisor_end_qpc"]]
    assert list(map(int, ticks)) == sorted(map(int, ticks))
    for key in set(row) - {"source", ready, end}:
        assert row[key] == witness[key]
    counts = REPLAY["canary"]["check_run"](exe, args[5].parent, report, typed)
    REPLAY["compare"](json.loads(command(reader, *args[:10]).stdout), report, exe, args[5], counts)
    return claims, data, counts


def challenge(root, reader, args, claims, openssl):
    signer = SIGNED["SIGNED"]["Signer"](openssl, root / "independent")
    path = root / "variant.jws"

    def verify(payload, header=HEADER, failure="supervisor_mismatch", source=args):
        path.write_bytes(signer.token(payload, header))
        read(reader, [*source[:14], path, digest(path), signer.point, *source[17:]], failure)

    verify(claims, failure=None)
    r = claims["writer_lifetime"]
    w = json.loads(args[11].read_bytes())
    life = json.loads(args[5].read_bytes())["canary_placement"]["writer_lifetime"]
    variants = dict(source="observer", writer_pid=r["writer_pid"] + 1, writer_tid=r["writer_tid"] + 1,
                    thread_owner_pid=r["thread_owner_pid"] + 1, image_identity_matched=False,
                    process_wait_before=0, thread_wait_before=0, process_wait_after=258, thread_wait_after=258,
                    process_exit_code=1, thread_exit_code=1,
                    supervisor_writer_ready_qpc=str(int(life["writer_release_qpc"]) + 1),
                    supervisor_writer_exit_observed_qpc=str(int(w["witness_end_qpc"]) - 1))
    for key in ("process_create_filetime", "thread_create_filetime", "thread_exit_filetime", "process_exit_filetime"):
        variants[key] = str(int(r[key]) + 1)
    assert variants.keys() == r.keys()
    for field, value in variants.items():
        assert value != r[field]
        verify({**claims, "writer_lifetime": {**r, field: value}})
    for row in (None, {**r, "extra": 0}, {k: v for k, v in r.items() if k != "writer_pid"},
                {**r, "supervisor_writer_ready_qpc": str(int(w["witness_ready_qpc"]) - 1)},
                {**r, "supervisor_writer_exit_observed_qpc": str(int(claims["supervisor_end_qpc"]) + 1)}):
        verify({**claims, "writer_lifetime": row})
    verify(native(claims).replace(b'"writer_lifetime":{', b'"writer_lifetime":{"process_exit_code":0,'))
    verify({k: v for k, v in claims.items() if k != "writer_lifetime"})
    verify({**claims, "schema": SIGNED["SCHEMA"]})
    verify(claims, SIGNED["HEADER"])
    print(f"Refused all {len(variants)} signed lifetime edits, both clock boundaries, malformed claims and version mixing")

    # A signed set of recomputed hashes is insufficient if the time no
    # longer agrees with the supervisor's own handle queries.
    edited = args.copy()
    report = json.loads(args[5].read_bytes())
    tick = int(w["thread_exit_filetime"])
    tick += 1 if tick < int(w["process_exit_filetime"]) else -1
    report["canary_placement"]["writer_lifetime"]["thread_exit_filetime"] = w["thread_exit_filetime"] = str(tick)
    edited[5], edited[11] = root / "changed.json", root / "changed-witness.json"
    edited[5].write_bytes(native(report))
    edited[6] = w["canary_report_sha256"] = digest(edited[5])
    edited[11].write_bytes(native(w))
    edited[12] = digest(edited[11])
    assert json.loads(command(reader, *edited[:13]).stdout)["status"] == "matched"
    verify({**claims, "canary_report_sha256": edited[6], "writer_witness_sha256": edited[12]}, source=edited)
    print("Refused a signed hash update for jointly edited reports retaining the actual thread exit observation")


def run(root, exe, reader, openssl, typed):
    earlier, normal, loss = capture(root, exe)
    previous = SIGNED["read"](reader, earlier)
    assert previous["writer_lifetime_independently_verified"] is False
    read(reader, [*earlier, REQUIRE], "supervisor_mismatch")
    SIGNED["read"](reader, normal[:-1], "supervisor_mismatch")
    print("Jointly edited times before signing passed launch-only replay and were refused by the live supervisor")
    counts = []
    for args in (normal, loss):
        claims, data, count = compare(root, exe, reader, args, openssl, typed)
        counts.append(count)
        assert not json.loads(command(reader, *args[:13]).stdout)["writer_lifetime_independently_verified"]
    print("OpenSSL checked both signed lifetimes and retained marker counts:", counts, "TraceEvent:", bool(typed))
    challenge(root, reader, loss, claims, openssl)
    read(reader, [*normal[:14], *loss[14:]], "supervisor_mismatch")
    for malformed in (normal + [REQUIRE], normal[:13] + [REQUIRE], normal[:-1] + ["--unknown"]):
        assert not command(reader, *malformed, expected=2).stdout
    if reader == exe:
        assert REQUIRE.encode() in command(exe, "--help").stdout
        for mode in ("offline", "observe"):
            assert json.loads(command(exe, "--mode", mode, *normal, expected=5).stdout)["schema"] == "kn.launch_authority.v1"
        link = root / "alias"
        os.link(loss[14], link)
        for stream, argv in (("stdout", loss), ("stderr", loss + [REQUIRE])):
            with link.open("r+b") as sink:
                io = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink}
                proc = subprocess.run([exe, *argv], timeout=30, **io)
                assert proc.returncode == 2 and not proc.stdout and not proc.stderr
            assert digest(link) == loss[15]
        print("Checked help, restricted modes and hard-linked output on success and argument failure")
    # A concurrent launch can deny writes to the shared executable even
    # before the reader starts. Use an independent, byte-identical image
    # so the observed sharing violation measures only the replay lease.
    held = loss.copy()
    held[8] = root / "preserved-writer.exe"
    shutil.copyfile(loss[8], held[8])
    assert digest(held[8]) == held[9] and not os.path.samefile(held[8], loss[8])
    for disconnect in (False, True):
        REPLAY["publication"]([reader, *held], data, [held[n] for n in (1, 5, 8, 11, 14)], disconnect)
    assert read(reader, loss) == data
    print("Verified five held inputs, release on success and disconnect, and successful signed lifetime replay")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--trace-event", type=Path)
    parser.add_argument("--reader-harness", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-etw-lifetime-") as directory:
        run(Path(directory).resolve(), options.exe.resolve(), (options.reader_harness or options.exe).resolve(),
            options.openssl.resolve(), options.trace_event.resolve() if options.trace_event else None)


if __name__ == "__main__":
    main()
