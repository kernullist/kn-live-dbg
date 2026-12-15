"""Exercise a supervised arithmetic workload, two code observers and signed replay."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import secrets
import struct
import subprocess
import sys
import tempfile
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
from managed_sample_trace import Cursor, PROFILER, Recording, compressed
from managed_sample_unload import UnloadRecording

CLI = TOOLS / "managed-samples.py"
blocks = runpy.run_path(str(TOOLS / "test-managed-unload.py"))["blocks"]
DOMAIN = b"kn.managed_supervision.v5\0"


def pin(data):
    return hashlib.sha256(data).hexdigest()


def wire(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode("ascii")


def invoke(args, *expected):
    out = subprocess.run([sys.executable, "-B", CLI, *args], capture_output=True, timeout=140)
    assert not out.stderr, out.stderr[:120]
    doc = json.loads(out.stdout)
    assert doc["status"] in expected, (doc["status"], doc.get("stage"))
    assert out.returncode == int(doc["status"] != "matched")
    assert doc["schema"] == "kn.managed_sample_replay.v7"
    if doc["status"] == "unavailable":
        assert set(doc) == {"schema", "status", "stage"}
    else:
        assert doc["supervisor_signature_verified"] and doc["target_lifetime_verified"] and doc["collector_launch_verified"]
        assert doc["profile_kind"] == "eventpipe_thread_time" and doc["verified_level"] == "unqualified"
        assert not any(doc[k] for k in ("execution_observed", "cpu_sample", "runtime_mapping_verified",
                                        "execution_independently_verified", "sample_time_bytes_verified",
                                        "collector_authenticated", "runtime_attested"))
        private = doc["arithmetic_etl"]
        assert private["status"] == "partial" and not private["bracketed_reuse_pairs"] and private["gaps"]["no_cpu_samples"]
    return doc, out.stdout


def replay(root, policy):
    args = ["replay", *policy]
    for name, flag, digest in (("capture.nettrace", "--trace", "--sha256"),
                               ("controller.knmanaged", "--receipt", "--receipt-sha256"),
                               ("arithmetic.knmanaged", "--arithmetic", "--arithmetic-sha256"),
                               ("arithmetic.etl", "--etl", "--etl-sha256")):
        path = root / name
        args.extend((flag, path, digest, pin(path.read_bytes())))
    return args


def intervals(raw, result):
    # Compare the physical stack slots and sample ordinals directly with
    # the report. An ID in a later interval may resolve to another body.
    points, stacks = [], {}
    samples = {s["ordinal"]: s for s in result["samples"]}
    ordinal = 0
    lower = result["nettrace_begin_qpc"]
    high = lower
    for tag, _, block in blocks(raw):
        if tag == b"StackBlock":
            first, count = block.values("II")
            for index in range(first, first+count):
                stack = block.take(block.u32())
                assert index not in stacks
                stacks[index] = (int.from_bytes(stack[:8], "little") if stack else None, len(stack)//8)
        if tag == b"EventBlock":
            for _, seq, emitter, _, tid, stack, tick, _ in compressed(block):
                ordinal += 1
                assert lower <= tick
                high = max(high, tick)
                if ordinal not in samples:
                    continue
                row = samples.pop(ordinal)
                assert (row["capture_sequence"], row["capture_tid"], row["tid"], row["tick"], row["stack_interval"]) == (
                    seq, emitter, tid, tick, len(points)+1)
                assert row["stack_id"] == stack and (row["leaf_pc"], row["depth"]) == (
                    stacks[stack] if stack else (None, 0))
        if tag == b"SPBlock":
            bound = block.values("Q")[0]
            assert bound > lower and bound >= high
            points.append(bound)
            lower = bound
            stacks.clear()
    assert not samples and points == result["sequence_point_ticks"] and ordinal == result["nettrace_records"]


def verify_live(folder, doc, key):
    raw = (folder / "capture.nettrace").read_bytes()
    etl = (folder / "arithmetic.etl").read_bytes()
    receipt = json.loads((folder / "controller.knmanaged").read_bytes())
    assert receipt["schema"] == "kn.managed_sample_run.v7"
    key.public_key().verify(bytes.fromhex(receipt["signature"]), DOMAIN+wire(receipt["body"]))
    control = receipt["body"]["run"]["controller"]
    w = control["code_window"]
    run = uuid.UUID(hex=w["run_id"])
    assert control["nettrace_sha256"] == pin(raw)
    assert run.hex == doc["arithmetic_etl"]["run_id"]
    assert w["arithmetic_etl_sha256"] == pin(etl) == doc["arithmetic_etl"]["etl_sha256"]
    assert w["collector_pid"] != w["target_pid"]
    assert len(w["generations"]) == 6
    assert doc["matching_observer_reads"] == 12
    intervals(raw, doc)
    bundle = Cursor((folder / "arithmetic.knmanaged").read_bytes())
    assert bundle.take(4) == b"KJA1"
    samples = {s["ordinal"]: s for s in doc["samples"] if s["method_generation"] is not None}
    seen = 0
    for i, (observed, g) in enumerate(zip(w["generations"], doc["method_generations"], strict=True)):
        for task in ("entry", "exit"):
            assert pin(bundle.take(bundle.u32())) == observed[task]["trace_sha256"]
        actor = run.bytes_le + struct.pack("<III", i+1, w["target_pid"], w["target_tid"])
        assert etl.count(b"KAW2"+actor) == 1
        start, stop = struct.unpack_from("<qq", etl, etl.index(b"KAW2"+actor)+32)
        assert (start, stop) == (g["work_begin_qpc"], g["work_end_qpc"])
        method = g["method"]
        for phase, label in enumerate(("initial", "final"), 1):
            tag = b"KAC1"+actor+struct.pack("<I", phase)
            assert etl.count(tag) == 1
            data = etl[etl.index(tag):][:168]
            assert struct.unpack_from("<QQQI", data, 36) == (
                method["method_id"], method["module_id"], method["start_address"], method["size"])
            parent = observed[label]
            assert pin(bytes.fromhex(parent["jit_code_hex"])) == data[136:].hex() == parent["jit_code_sha256"]
            assert struct.unpack_from("<QQQIIII", data, 96) == tuple(parent[k] for k in (
                "allocation", "region", "region_size", "initial_protect", "state", "protect", "type"))
            first, last = struct.unpack_from("<qq", data, 80)
            if phase == 1:
                assert parent["end_qpc"] < first < last < start
            else:
                assert stop < first < last < parent["begin_qpc"]
        current = [s for s in samples.values() if s["method_generation"] == i]
        assert len(current) == g["arithmetic_thread_samples"]
        for sample in current:
            assert sample["tid"] == w["target_tid"] and start < sample["tick"] < stop
            assert 0 <= sample["leaf_pc"] - method["start_address"] == sample["method_offset"] < method["size"]
        seen += len(current)
    assert not bundle.remaining() and seen == len(samples)
    pairs = doc["thread_reuse_pairs"]
    assert len(pairs) == doc["arithmetic_etl"]["observed_reused_starts"]
    for pair in pairs:
        if pair["sampled_digest_change"]:
            a, b = pair["before_generation"], pair["after_generation"]
            assert samples[pair["first_eventpipe_ordinal"]]["method_generation"] == a
            assert samples[pair["second_eventpipe_ordinal"]]["method_generation"] == b
            assert w["generations"][a]["initial"]["jit_code_hex"] != w["generations"][b]["initial"]["jit_code_hex"]
    print(doc["status"], "sequence points", len(doc["sequence_point_ticks"]), "all samples", doc["sample_count"],
          "in method", seen, "sampled changes", sum(p["sampled_digest_change"] for p in pairs),
          "of", len(pairs), "issues", doc["unload_issues"], flush=True)


def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("accepted invalid interval")


def point_checks():
    def point(stamp, seq):
        return Cursor(struct.pack("<QIQI", stamp, 1, 20, seq))

    def sample(seq, tick):
        return (1, seq, 20, 0, 10, 1, tick, struct.pack("<I", 1))

    def stack(pc):
        return Cursor(struct.pack("<IIIQ", 1, 1, 8, pc))

    old = Recording()
    assert old.max_samples == 4096 and old.max_points == 1
    session = UnloadRecording("1"*32)
    session.start = 100
    session.metadata[1] = PROFILER, 0, 0
    session.stacks(stack(123))
    session.event(sample(1, 110))
    session.finish(point(120, 3))
    assert session.gaps == 2
    reject(lambda: deepcopy(session).event(sample(4, 130)))
    session.stacks(stack(456))
    reject(lambda: deepcopy(session).event(sample(3, 130)))
    reject(lambda: deepcopy(session).event(sample(4, 119)))
    session.event(sample(4, 130))
    reject(lambda: deepcopy(session).finish(point(129, 4)))
    reject(lambda: deepcopy(session).finish(point(135, 3)))
    session.finish(point(135, 4))
    assert session.gaps == 2 and [(s["stack_interval"], s["leaf_pc"]) for s in session.samples] == [(1, 123), (2, 456)]
    session.stacks(stack(789))
    session.samples.extend([None]*(16384-len(session.samples)))
    reject(lambda: session.event(sample(5, 140)))
    print("Sequence gaps, stale stack references, clock boundaries and sample limit checked")


def faults(folder, other, policy, key, baseline):
    trace, receipt = folder / "capture.nettrace", folder / "controller.knmanaged"
    etl, archive = folder / "arithmetic.etl", folder / "arithmetic.knmanaged"
    original = json.loads(receipt.read_bytes())
    raw, data, bundle = trace.read_bytes(), etl.read_bytes(), archive.read_bytes()
    base = original["body"]["run"]["controller"]["code_window"]
    commitment = pin(wire(base)[:-1]).encode("utf-16le")
    assert raw.count(commitment) == 1
    args = replay(folder, policy)
    for bad in (args[:-4], args[:-2], [*args, "--etl", etl], [*args, "--unload", archive],
                [*args, "--jit-trace", trace]):
        invoke(bad, "unavailable")
    for option in ("--sha256", "--receipt-sha256", "--arithmetic-sha256", "--etl-sha256", "--exe-sha256",
                   "--supervisor-key-sha256", "--challenge", "--collector-sha256"):
        bad = list(args)
        bad[bad.index(option)+1] = "0"*64
        invoke(bad, "unavailable")
    for malformed in (bundle[:-1], bundle+b"!", b"KJU1"+bundle[4:], (other / archive.name).read_bytes()):
        archive.write_bytes(malformed)
        invoke(replay(folder, policy), "unavailable")
    archive.write_bytes(bundle)

    def attempt(payload=data, alter=None, *, issue=None, domain=DOMAIN, primary=raw, control=False):
        # Renew every outer hash including the target's commitment and sign
        # again. The mismatch must be caught by the evidence comparison.
        envelope = deepcopy(original)
        controller = envelope["body"]["run"]["controller"]
        w = controller["code_window"]
        w["arithmetic_etl_sha256"] = pin(payload)
        if alter:
            alter(controller, w)
        changed = primary.replace(commitment, pin(wire(w)[:-1]).encode("utf-16le"))
        controller["nettrace_sha256"] = pin(changed)
        envelope["signature"] = key.sign(domain+wire(envelope["body"])).hex()
        receipt.write_bytes(wire(envelope))
        etl.write_bytes(payload)
        trace.write_bytes(changed)
        expected = "matched" if control else "partial" if issue else "unavailable"
        doc, output = invoke(replay(folder, policy), expected)
        if issue:
            assert issue in doc["unload_issues"] and not doc["unload_witness"]
            assert not any(s["method_offset"] is not None for s in doc["samples"])
            assert not any(p["sampled_digest_change"] for p in doc["thread_reuse_pairs"])
        if control:
            assert output == baseline

    attempt(domain=b"kn.managed_supervision.v4\0")
    attempt((other / etl.name).read_bytes())
    attempt(data[:128])
    attempt(alter=lambda c, w: w.update(run_id="1"*32))
    attempt(alter=lambda c, w: w["generations"][0].update(warmup=0))
    attempt(alter=lambda c, w: c["traceevent"].update(events_lost=1), issue="recording_loss")
    tag = b"KAC1"+uuid.UUID(hex=base["run_id"]).bytes_le+struct.pack("<I", 1)
    assert data.count(tag) == 2
    offsets = [data.index(tag), data.rindex(tag)]
    assert {struct.unpack_from("<I", data, i+32)[0] for i in offsets} == {1, 2}
    for offset, issue in ((136, "observer_hash_disagreement"), (112, "observer_region_disagreement")):
        changed = bytearray(data)
        for index in offsets:
            if offset == 136:
                changed[index+offset] ^= 1
            else:
                old, = struct.unpack_from("<Q", data, index+offset)
                struct.pack_into("<Q", changed, index+offset, old+4096)
        attempt(bytes(changed), issue=issue)
    position = next(i for i in offsets if struct.unpack_from("<I", data, i+32)[0] == 1)
    changed = bytearray(data)
    struct.pack_into("<Q", changed, position+80, base["generations"][0]["initial"]["end_qpc"])
    attempt(bytes(changed))
    changed = bytearray(data)
    changed[position+4] ^= 1
    attempt(bytes(changed), issue="missing_child_read")
    last = [offset for tag, offset, _ in blocks(raw) if tag == b"SPBlock"][-1]
    changed = bytearray(raw)
    struct.pack_into("<Q", changed, last, 1)
    attempt(primary=bytes(changed))
    attempt(control=True)
    print("Rejected mixed captures, bad pins, wrong signature domain and clock conflicts. Withheld divergent reads and loss.")


def test(root, app, native):
    key = Ed25519PrivateKey.generate()
    pem = root / "test.pem"
    pem.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    base = ["--collector-sha256", pin(app.read_bytes()), "--supervisor-key-sha256", pin(key.public_key().public_bytes_raw()),
            "--exe", native, "--exe-sha256", pin(native.read_bytes())]
    capture = ["capture", "--track-arithmetic", "--collector", app, "--signing-key", pem, "--output"]
    refused = root / "refused"
    invoke([*capture, refused, *base[:-1], "0"*64, "--challenge", secrets.token_hex(32)], "unavailable")
    assert not refused.exists()
    runs = []
    for i in range(3):
        folder = root / ("trial"+str(i))
        policy = [*base, "--challenge", secrets.token_hex(32)]
        args = [*capture, folder, *policy]
        doc, output = invoke(args, "matched", "partial")
        verify_live(folder, doc, key)
        assert invoke(args, "unavailable")[0]["stage"] == "output_directory"
        saved = folder.rename(root / ("saved"+str(i)))
        assert invoke(replay(saved, policy), doc["status"])[1] == output
        runs.append((saved, doc["status"], policy, output))
    assert any(status == "matched" for _, status, _, _ in runs)
    index = next(i for i, run in enumerate(runs) if run[1] == "matched")
    folder, _, policy, baseline = runs[index]
    faults(folder, runs[(index+1)%3][0], policy, key, baseline)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    point_checks()
    with tempfile.TemporaryDirectory(prefix="kn-managed-arithmetic-") as scratch:
        test(Path(scratch), args.collector.resolve(strict=True), args.exe.resolve(strict=True))
