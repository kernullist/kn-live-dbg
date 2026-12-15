"""Supervised Windows ETW capture, independent OpenSSL signatures and native replay."""
import argparse
import base64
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
REPLAY = runpy.run_path(str(HERE / "test-etl-canary-replay.py"))
SIGNED = runpy.run_path(str(HERE / "test-etl-capture-statement.py"))
command, digest, native = REPLAY["command"], REPLAY["digest"], REPLAY["native"]
SCHEMA = "kn.etl_canary_supervision.v1"
HEADER = dict(alg="ES256", typ=SCHEMA + "+jws")


# Keep the live private key in this PowerShell process. Only public material
# and receipts travel back to the independent test reader.
SETUP = r"""
$ErrorActionPreference='Stop'
$root=$env:KN_CANARY_WORK
$key=[Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
try {
    $point=$key.ExportParameters($false).Q
    $pub='04'+[Convert]::ToHexString($point.X)+[Convert]::ToHexString($point.Y)
    $config=@{
        PythonExe=$env:KN_CANARY_PYTHON
        PythonSha256=$env:KN_CANARY_PYTHON_SHA
        Package=(Join-Path $root 'observer app.pyz')
        PackageSha256=$env:KN_CANARY_PACKAGE_SHA
        WriterExe=$env:KN_CANARY_EXE
        WriterSha256=$env:KN_CANARY_EXE_SHA
        Challenge=$env:KN_CANARY_CHALLENGE
        SigningKey=$key
        OutputDirectory=(Join-Path $root 'unused')
    }
"""
LAUNCH = SETUP + r"""
    foreach ($field in 'PythonSha256','PackageSha256','WriterSha256','Challenge') {
        $bad=$config.Clone()
        $bad[$field]='0'*64
        $refused=$false
        try { $null=& $env:KN_CANARY_SCRIPT @bad } catch { $refused=$true }
        if (!$refused -or (Test-Path -LiteralPath $bad.OutputDirectory)) {throw "unexpected launch for $field"}
    }
    $bad=$config.Clone()
    $bad.Package=Join-Path $root 'junction\observer app.pyz'
    $refused=$false
    try { $null=& $env:KN_CANARY_SCRIPT @bad } catch { $refused=$true }
    if (!$refused -or (Test-Path -LiteralPath $bad.OutputDirectory)) {throw 'junction was accepted'}
    $bad=$config.Clone()
    $bad.Package=Join-Path $root 'interrupted.pyz'
    $bad.PackageSha256=(Get-FileHash -LiteralPath $bad.Package).Hash
    $bad.OutputDirectory=Join-Path $root 'interrupted'
    $refused=$false
    try { $null=& $env:KN_CANARY_SCRIPT @bad } catch { $refused=$true }
    if (!$refused -or !(Test-Path -LiteralPath (Join-Path $bad.OutputDirectory 'witness-backup.json')) -or
        (Test-Path -LiteralPath (Join-Path $bad.OutputDirectory 'observer.jws'))) {
        throw 'supervisor must refuse a missing witness at publication'
    }
    $runs=foreach ($index in 0,1) {
        $config.OutputDirectory=Join-Path $root "case $index"
        if ($index) { $config.Challenge=$env:KN_CANARY_SECOND }
        $info=& $env:KN_CANARY_SCRIPT @config -ProbeLoss:([bool]$index)
        $refused=$false
        try { $null=& $env:KN_CANARY_SCRIPT @config } catch { $refused=$true }
        if (!$refused) {throw 'existing capture replaced'}
        $info
    }
    @{point=$pub; runs=$runs} | ConvertTo-Json -Depth 5 -Compress
} finally { $key.Dispose() }
"""


def package(root):
    paths = [root / name for name in ("observer app.pyz", "rebuilt.pyz")]
    for path in paths:
        args = (sys.executable, "-B", HERE / "pack-etl-canary-observer.py", "--output", path)
        pin = json.loads(command(*args).stdout)["observer_package_sha256"]
        assert digest(path) == pin
        assert not command(*args, expected=2).stdout and digest(path) == pin
    assert paths[0].read_bytes() == paths[1].read_bytes()
    with zipfile.ZipFile(paths[0]) as bundle, zipfile.ZipFile(root / "interrupted.pyz", "x") as interrupted:
        assert bundle.namelist() == ["__main__.py", "etl_reader_process.py", "saved_etl_comparison.py",
                                     "owned_module_benchmark.py"]
        for name in bundle.namelist():
            expected = "record-etl-canary.py" if name == "__main__.py" else name
            assert bundle.read(name) == (HERE / expected).read_bytes()
            data = bundle.read(name)
            if name == "__main__.py":
                # Move our own temporary witness after the recorder closes its
                # handles, before the supervisor can accept the launch receipt.
                marker = b"        acquire(args, result)"
                assert data.count(marker) == 1
                data = data.replace(marker, marker + b'\n        local_path(args.output).joinpath("writer-witness.json").rename('
                                    b'local_path(args.output).joinpath("witness-backup.json"))')
            interrupted.writestr(name, data)
    return paths[0]


def signed_runs(root, exe, challenges):
    archive = package(root)
    # An existing directory junction to the same package must fail.
    sub = root / "other"
    sub.mkdir()
    shutil.copyfile(archive, sub / archive.name)
    subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", "junction", "other"], cwd=root,
                   capture_output=True, check=True, timeout=10)
    python = Path(sys.executable)
    env = dict(os.environ, KN_CANARY_WORK=str(root), KN_CANARY_PYTHON=str(python), KN_CANARY_PYTHON_SHA=digest(python),
               KN_CANARY_PACKAGE_SHA=digest(archive), KN_CANARY_EXE=str(exe), KN_CANARY_EXE_SHA=digest(exe),
               KN_CANARY_CHALLENGE=challenges[0], KN_CANARY_SECOND=challenges[1],
               KN_CANARY_SCRIPT=str(HERE / "Invoke-EtlCanaryObservation.ps1"))
    result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", LAUNCH],
                            env=env, capture_output=True, timeout=240)
    assert not result.returncode, (result.returncode, result.stderr[:360])
    receipt = json.loads(result.stdout.decode("utf-8-sig"))
    runs = []
    for index, run in enumerate(receipt["runs"]):
        folder = root / f"case {index}"
        summary = run["Receipt"]
        assert summary["schema"] == "kn.etl_canary_observation.v2" and summary["status"] == "matched"
        assert summary["observer_challenge"] == challenges[index]
        etl = folder / summary["etl_name"]
        report, witness, token = (folder / name for name in ("writer.json", "writer-witness.json", "observer.jws"))
        assert set(folder.iterdir()) == {etl, report, witness, token}
        assert digest(token) == run["StatementSha256"]
        assert summary["writer_witness_sha256"] == digest(witness)
        runs.append([*REPLAY["arguments"](etl, report, exe), "--writer-witness", witness, digest(witness),
                     "--observer-statement", token, digest(token), receipt["point"], challenges[index],
                     digest(python), digest(archive)])
    assert len(runs) == 2
    print("Verified deterministic packaging, launch pins, junction rejection, interrupted publication and retry guards")
    return runs


def der_integer(raw):
    value = raw.lstrip(b"\x00") or b"\x00"
    if value[0] & 128:
        value = b"\x00" + value
    return bytes([2, len(value)]) + value


def verify_supervisor(openssl, root, args, schema=SCHEMA):
    # Convert the fixed-width JWS signature for a separate DER verifier.
    spki = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200" + args[16])
    public = root / "point.der"
    public.write_bytes(spki)
    token = args[14].read_bytes()
    h, p, s = token.split(b".")
    header, payload, raw = [base64.urlsafe_b64decode(b + b"=" * (-len(b) % 4)) for b in (h, p, s)]
    assert json.loads(header) == dict(alg="ES256", typ=schema + "+jws") and len(raw) == 64
    sig = der_integer(raw[:32]) + der_integer(raw[32:])
    signature = root / "proof.der"
    signature.write_bytes(bytes([48, len(sig)]) + sig)
    message = root / "message"
    message.write_bytes(h + b"." + p)
    assert b"Verified OK" in command(openssl, "dgst", "-sha256", "-keyform", "DER", "-verify", public,
                                     "-signature", signature, message).stdout
    body = json.loads(payload)
    observer = json.loads(args[11].read_bytes())
    assert body["schema"] == schema and body["role"] == "canary_supervisor"
    assert body["observer_pid"] == observer["observer_pid"]
    assert body["observer_create_filetime"] == observer["observer_create_filetime"]
    assert int(body["observer_exit_filetime"]) >= int(observer["process_exit_filetime"])
    assert body["observer_exit_code"] == 0
    assert int(body["supervisor_begin_qpc"]) <= int(observer["witness_begin_qpc"])
    assert int(body["supervisor_end_qpc"]) >= int(observer["witness_end_qpc"])
    for key, pos in (("observer_challenge", 17), ("observer_python_sha256", 18), ("observer_package_sha256", 19),
                     ("etl_sha256", 3), ("canary_report_sha256", 6), ("exe_sha256", 9), ("writer_witness_sha256", 12)):
        assert body[key] == args[pos]
    return body


def read(exe, args, error=None):
    result = command(exe, *args, expected=1 if error else 0)
    assert b"AddressSanitizer:" not in result.stderr
    doc = json.loads(result.stdout)
    assert doc["schema"] == "kn.etl_canary_replay.v3"
    if error:
        assert doc == dict(schema=doc["schema"], status="unavailable", stage=error), doc.get("stage")
        return
    assert doc["status"] == "matched" and doc["verified_level"] == "unqualified"
    assert doc["execution_observed"] is doc["collector_authenticated"] is doc["cpu_sample"] is False
    proof = doc["writer_witness"]
    assert proof["status"] == "matched" and proof["observer_authenticated"] is proof["supervisor_signature_verified"] is True
    assert proof["observer_authentication"] == "supervisor_signed_launch" and proof["observer_runtime_attested"] is False
    assert proof["supervisor_key_sha256"] == hashlib.sha256(bytes.fromhex(args[16])).hexdigest()
    for key, pos in (("observer_statement_sha256", 15), ("observer_python_sha256", 18), ("observer_package_sha256", 19)):
        assert proof[key] == args[pos]
    return doc


def edits(claims, witness):
    changed = dict(schema="kn.etl_capture_statement.v1", role="capture_controller",
                   observer_challenge="0" * 64, observer_python_sha256="0" * 64, observer_package_sha256="0" * 64,
                   session_id=claims["provider_id"], provider_id=claims["session_id"], etl_sha256="0" * 64,
                   exe_sha256="0" * 64, canary_report_sha256="0" * 64, writer_witness_sha256="0" * 64,
                   observer_pid=0, observer_create_filetime="1", observer_exit_filetime="1", observer_exit_code=1,
                   qpc_frequency="1", supervisor_begin_qpc=str(int(witness["witness_begin_qpc"]) + 1),
                   supervisor_end_qpc=str(int(witness["witness_end_qpc"]) - 1))
    assert claims.keys() == changed.keys()
    for key, value in changed.items():
        assert claims[key] != value
        yield {**claims, key: value}
    yield {**claims, "extra": 0}
    yield {**claims, "observer_exit_filetime": str(2**63)}
    yield {**claims, "supervisor_end_qpc": str(2**63)}
    yield {**claims, "supervisor_begin_qpc": "0"}
    yield {k: v for k, v in claims.items() if k != "provider_id"}
    yield b'{"observer_exit_code":0,' + native(claims)[1:]


def challenge(reader, args, other, signer, claims, root):
    def token_check(token, point, error="supervisor_mismatch"):
        path = root / "variant.jws"
        path.write_bytes(token)
        return read(reader, [*args[:14], path, digest(path), point, *args[17:]], error)

    # Verify signatures produced independently of the live supervisor.
    token_check(signer.token(claims, HEADER), signer.point, None)
    for index, changed in enumerate(edits(claims, json.loads(args[11].read_bytes())), 1):
        token_check(signer.token(changed, HEADER), signer.point)
    for header in (dict(HEADER, alg="none"), SIGNED["HEADER"], dict(HEADER, jwk=signer.point),
                   b'{"alg":"ES256",' + native(HEADER)[1:]):
        token_check(signer.token(claims, header), signer.point)
    print(f"Refused {index} separately signed edits including all {len(claims)} claims and four wrong headers")
    original = args[14].read_bytes()
    token_check(original, signer.point)
    h, p, s = original.split(b".")
    for bad in (original + b".", original + b"\0", h + b"=." + p + b"." + s,
                original[:-1], h + b"." + p + b"." + SIGNED["b64"](bytes(64))):
        token_check(bad, args[16])
    token_check(b"x" * 8193, args[16], "supervisor_input")
    read(reader, [*args[:14], *other[14:]], "supervisor_mismatch")
    for pos in (15, 17, 18, 19):
        invalid = args.copy()
        invalid[pos] = "f" * 64
        read(reader, invalid, "supervisor_input" if pos == 15 else "supervisor_mismatch")
    with args[14].open("r+b"):
        read(reader, args, "supervisor_input")
    read(reader, [*args[:14], root / "absent", *args[15:]], "supervisor_input")
    for malformed in (args[:-1], args + args[13:], args[:10] + args[13:], [*args[:17], "0" * 64, *args[18:]],
                      [*args[:16], "00" * 65, *args[17:]]):
        assert not command(reader, *malformed, expected=2).stdout

    # A different ordered thread exit can match the unsigned comparison
    # after both files are edited. Re-pinning them cannot update a signature.
    changed = args.copy()
    report = json.loads(args[5].read_bytes())
    row = json.loads(args[11].read_bytes())
    exit_time = int(row["thread_exit_filetime"])
    delta = 1 if exit_time < int(row["process_exit_filetime"]) else -1
    assert int(row["thread_create_filetime"]) <= exit_time + delta <= int(row["process_exit_filetime"])
    report["canary_placement"]["writer_lifetime"]["thread_exit_filetime"] = str(exit_time + delta)
    row["thread_exit_filetime"] = str(exit_time + delta)
    changed[5] = root / "writer-edited.json"
    changed[5].write_bytes(native(report))
    row["canary_report_sha256"] = changed[6] = digest(changed[5])
    changed[11] = root / "observation-edited.json"
    changed[11].write_bytes(native(row))
    changed[12] = digest(changed[11])
    unsigned = json.loads(command(reader, *changed[:13]).stdout)
    assert unsigned["status"] == "matched" and unsigned["writer_witness"]["observer_authenticated"] is False
    read(reader, changed, "supervisor_mismatch")
    print("Jointly edited exit times passed unsigned replay and failed signed replay")


def run(root, exe, reader, openssl, typed):
    control, loss = signed_runs(root, exe, [secrets.token_hex(32), secrets.token_hex(32)])
    counts = []
    for args in (control, loss):
        claims = verify_supervisor(openssl, root, args)
        expected = read(reader, args)
        report = json.loads(args[5].read_bytes())
        count = REPLAY["canary"]["check_run"](exe, args[5].parent, report, typed)
        counts.append(count)
        REPLAY["compare"](expected, report, exe, args[5], count)
        for key in ("supervisor_begin_qpc", "supervisor_end_qpc", "observer_exit_filetime"):
            assert expected["writer_witness"][key] == claims[key]
        assert not json.loads(command(reader, *args[:13]).stdout)["writer_witness"]["observer_authenticated"]
    print("OpenSSL verified the live signatures and the retained markers:", counts, "TraceEvent:", bool(typed))
    signer = SIGNED["Signer"](openssl, root / "test-signer")
    challenge(reader, loss, control, signer, claims, root)
    if exe == reader:
        link = root / "alias"
        os.link(loss[14], link)
        for stream, argv in (("stdout", loss), ("stderr", loss[:-1])):
            with link.open("r+b") as sink:
                io = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink}
                proc = subprocess.run([reader, *argv], timeout=30, **io)
                assert proc.returncode == 2 and not proc.stdout and not proc.stderr
            assert digest(link) == loss[15]
        shutil.copyfile(loss[14], root / "other" / "same.jws")
        read(exe, [*loss[:14], root / "junction" / "same.jws", *loss[15:]], "supervisor_input")
        for mode in ("offline", "observe"):
            assert json.loads(command(exe, "--mode", mode, *loss, expected=5).stdout)["schema"] == "kn.launch_authority.v1"
    for disconnect in (False, True):
        REPLAY["publication"]([reader, *loss], expected, [loss[n] for n in (1, 5, 8, 11, 14)], disconnect)
    assert read(reader, loss) == expected
    print("Verified all five source leases on output and disconnect and reopened the original signed run")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--trace-event", type=Path)
    parser.add_argument("--reader-harness", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-etw-signed-") as directory:
        run(Path(directory).resolve(), options.exe.resolve(), (options.reader_harness or options.exe).resolve(),
            options.openssl.resolve(), options.trace_event.resolve() if options.trace_event else None)


if __name__ == "__main__":
    main()
