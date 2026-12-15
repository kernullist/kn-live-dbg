"""Live and offline checks of signed managed samples using a disposable Ed25519 key."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


TOOL = [sys.executable, "-B", Path(__file__).with_name("managed-samples.py")]
DOMAIN = b"kn.managed_supervision.v1\0"


def wire(value):
    return (json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


def pin(data):
    return hashlib.sha256(data).hexdigest()


def run(args, status):
    trial = subprocess.run([*TOOL, *args], capture_output=True, timeout=135)
    assert not trial.stderr
    result = json.loads(trial.stdout)
    assert result["status"] in status and trial.returncode == int(result["status"] != "matched"), (
        trial.returncode, result["status"], result.get("stage"))
    if result["status"] == "unavailable":
        assert set(result) == {"stage", "status", "schema"}
    else:
        assert result["schema"] == "kn.managed_sample_replay.v3"
        for field in ("target_lifetime_verified", "collector_launch_verified", "supervisor_signature_verified"):
            assert result[field] is True
        for field in ("collector_authenticated", "runtime_attested", "execution_observed", "cpu_sample",
                      "runtime_mapping_verified"):
            assert result[field] is False
        assert result["verified_level"] == "unqualified"
        if result["status"] == "partial":
            assert all(row["method_offset"] is None for row in result["samples"])
    return result, trial.stdout


def refuse(args):
    return run(args, ("unavailable",))[0]["stage"]


def independent_verification(root, openssl, public, envelope):
    pub, message, signature = root / "public.pem", root / "message.bin", root / "signature.bin"
    assert public.public_bytes_raw().hex() == envelope["public_key"]
    pub.write_bytes(public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    signature.write_bytes(bytes.fromhex(envelope["signature"]))
    data = DOMAIN + wire(envelope["body"])
    for text, code in ((data, 0), (data + b" ", 1)):
        message.write_bytes(text)
        trial = subprocess.run([openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub,
                                "-in", message, "-sigfile", signature], capture_output=True, timeout=20)
        assert trial.returncode == code


def replay(trace, receipt, jit=None):
    args = ["replay", "--trace", trace, "--sha256", pin(trace.read_bytes()),
            "--receipt", receipt, "--receipt-sha256", pin(receipt.read_bytes())]
    if jit is not None:
        args.extend(("--jit-trace", jit, "--jit-sha256", pin(jit.read_bytes())))
    return args


def changes(root, original, raw, key, policy, jit):
    trace, receipt = root / "edited.nettrace", root / "edited.knmanaged"
    trace.write_bytes(raw)

    def attempt(envelope, *, resign=False, expected=("unavailable",)):
        if resign:
            envelope["signature"] = key.sign(DOMAIN + wire(envelope["body"])).hex()
        receipt.write_bytes(wire(envelope))
        result = run([*replay(trace, receipt, jit), *policy], expected)[0]
        if result["status"] == "unavailable":
            assert result["stage"] == "comparison"
        return result

    for name in ("schema", "signature", "public_key"):
        trial = deepcopy(original)
        trial[name] = "0" * len(trial[name])
        attempt(trial)
    altered = deepcopy(original)
    altered["body"]["run"]["controller"]["thread_exited"] -= 1
    # A refreshed receipt pin cannot replace a valid signature. Even if an
    # authorized key signs conflicting sources, the reader must reject them.
    attempt(altered)
    attempt(altered, resign=True)
    altered["body"]["supervisor_target"]["thread_exited"] -= 1
    attempt(altered)
    for name in ("target_pid", "target_tid", "process_created", "thread_created", "thread_exited",
                 "process_exited", "process_exit_code", "thread_exit_code", "supervisor_ready_qpc", "supervisor_end_qpc"):
        trial = deepcopy(original)
        live = trial["body"]["supervisor_target"]
        live[name] = 1 if name.endswith("_qpc") else live[name] + 1
        attempt(trial, resign=True)
    for name in ("collector_sha256", "supervisor_key_sha256", "supervisor_challenge"):
        trial = deepcopy(original)
        trial["body"][name] = "0" * 64
        attempt(trial, resign=True)
    trial = deepcopy(original)
    trial["body"]["run"]["collector_sha256"] = "0" * 64
    attempt(trial, resign=True)
    trial = deepcopy(original)
    trial["body"]["supervisor_target"]["process_exit_code"] = False
    attempt(trial, resign=True)
    trial = deepcopy(original)
    trial["body"]["supervisor_target"]["unrecognized"] = 1
    attempt(trial, resign=True)
    trial = deepcopy(original)
    del trial["body"]["supervisor_target"]["target_tid"]
    attempt(trial, resign=True)

    nonce = original["body"]["supervisor_challenge"].encode("utf-16le")
    assert raw.count(nonce) == 1
    swapped = raw.replace(nonce, ("0" * 64).encode("utf-16le"))
    trace.write_bytes(swapped)
    trial = deepcopy(original)
    trial["body"]["run"]["controller"]["nettrace_sha256"] = pin(swapped)
    attempt(trial, resign=True)
    trace.write_bytes(raw)
    trial = deepcopy(original)
    trial["body"]["run"]["controller"]["traceevent"]["events_lost"] = 1
    partial = attempt(trial, resign=True, expected=("partial",))
    assert partial["events_lost"] == 1 and partial["supervisor_signature_verified"]
    receipt.write_bytes(wire(original["body"]["run"]))
    stripped = replay(trace, receipt, jit)
    assert refuse(stripped) == refuse([*stripped, *policy]) == "comparison"
    print("Checked signature, independently re-signed disagreements, marker substitution, loss and downgrade")


def exercise(root, collector, openssl, key, pem, verify_code):
    public = key.public_key()
    challenge = secrets.token_hex(32)
    policy = ["--collector-sha256", pin(collector.read_bytes()), "--supervisor-key-sha256",
              pin(public.public_bytes_raw()), "--challenge", challenge]
    folder = root / "signed samples"
    base = ["capture", "--collector", collector, "--output", folder, "--signing-key", pem]
    capture = [*base, *policy]
    if verify_code:
        capture.append("--verify-code")
    if not verify_code:
        for wrong in (policy[:-2], [*policy[:-1], "0" * 64], [*policy[:3], "0" * 64, *policy[4:]]):
            refuse([*base, *wrong])
            assert not folder.exists()
        wrong_key = root / "invalid.pem"
        wrong_key.write_bytes(b"Not a key")
        assert refuse([*base[:-1], wrong_key, *policy]) == "signing_key"
        assert not folder.exists()
    result, expected = run(capture, ("matched", "partial") if verify_code else ("matched",))
    assert refuse(capture) == "output_directory"
    moved = root / "retained"
    folder.rename(moved)
    trace, receipt = moved / "capture.nettrace", moved / "controller.knmanaged"
    jit = moved / "jit.nettrace" if verify_code else None
    assert set(moved.iterdir()) == ({trace, receipt, jit} if verify_code else {trace, receipt})
    unsigned_args = replay(trace, receipt, jit)
    command = [*unsigned_args, *policy]
    assert run(command, (result["status"],))[1] == expected
    assert result["supervisor_challenge"] == challenge and result["supervisor_key_sha256"] == policy[3]
    assert result["collector_sha256"] == policy[1] and result["managed_receipt_sha256"] == pin(receipt.read_bytes())
    envelope = json.loads(receipt.read_bytes())
    assert envelope["schema"] == "kn.managed_sample_run.v3"
    independent_verification(root, openssl, public, envelope)
    body = envelope["body"]
    live, control = body["supervisor_target"], body["run"]["controller"]
    if result["status"] == "partial":
        assert verify_code and result["code_window_status"] == "mapping_changed"
        reads = control["code_window"]["reads"]
        assert len(reads) == 4 and len({r["region_size"] for r in reads}) > 1
        assert len({r["jit_code_hex"] for r in reads}) == 1 and result["sample_relations"]["mapping_changed"] > 0
        assert all(row["code_read_pair"] is None for row in result["samples"])
    for name in ("target_pid", "target_tid", "process_created", "process_exited", "thread_created", "thread_exited"):
        assert live[name] == control[name]
    assert control["launch_qpc"] <= result["supervisor_ready_qpc"] <= control["session_start_qpc"]
    assert control["release_qpc"] <= result["supervisor_marker_qpc"] <= control["marker_limits"][0]
    assert result["supervisor_end_qpc"] >= body["run"]["collector_end_qpc"]
    assert live["process_exit_code"] == live["thread_exit_code"] == 0
    assert refuse(unsigned_args) == "comparison"
    if verify_code:
        assert refuse([*replay(trace, receipt), *policy]) == "comparison"
    for i in (0, 2, 4):
        assert refuse([*unsigned_args, *policy[:i], *policy[i+2:]]) == "inputs"
        wrong = policy.copy()
        wrong[i+1] = secrets.token_hex(32)
        assert refuse([*unsigned_args, *wrong]) == "comparison"
    changes(root, envelope, trace.read_bytes(), key, policy, jit)
    assert run(command, (result["status"],))[1] == expected
    print("Signed code mode" if verify_code else "Signed basic mode", result["status"],
          result.get("code_window_status"), "verified by OpenSSL and relocated replay")


def gate(collector):
    for mode in ("--collect-supervised", "--collect-code-supervised"):
        # A response sent in advance cannot match the per-launch ticket.
        trial = subprocess.run([collector, mode], input=b"0" * 32 + b"1" * 64 + b"\n",
                               capture_output=True, timeout=35)
        assert trial.returncode == 1 and trial.stderr.strip() == b"supervisor_gate"
        assert len(trial.stdout) == 44 and trial.stdout[:4] == b"KMS1"
    print("Rejected both pre-sent releases")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", type=Path, required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    collector = args.collector.absolute()
    gate(collector)
    with tempfile.TemporaryDirectory(prefix="kn-eventpipe-") as folder:
        root = Path(folder)
        pem = root / "one-use.pem"
        key = Ed25519PrivateKey.generate()
        pem.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        for code in (False, True):
            work = root / ("code" if code else "basic")
            work.mkdir()
            exercise(work, collector, args.openssl.absolute(), key, pem, code)


if __name__ == "__main__":
    main()
