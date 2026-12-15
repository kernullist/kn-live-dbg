"""Exercise sampled dynamic method retirement and aliasing in a supervised child."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from managed_sample_trace import Cursor, PREFIX, compressed, object_type


DOMAIN = b"kn.managed_supervision.v4\0"
CLI = Path(__file__).with_name("managed-samples.py")


def pin(data):
    return hashlib.sha256(data).hexdigest()


def wire(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode("ascii")


def invoke(args, *expected):
    result = subprocess.run([sys.executable, "-B", CLI, *args], capture_output=True, timeout=125)
    assert not result.stderr
    doc = json.loads(result.stdout)
    assert doc["status"] in expected, (doc["status"], doc.get("stage"))
    assert result.returncode == int(doc["status"] != "matched")
    if doc["status"] == "unavailable":
        assert set(doc) == {"schema", "status", "stage"}
    else:
        assert doc["schema"] == "kn.managed_sample_replay.v6"
        assert doc["target_lifetime_verified"] and doc["supervisor_signature_verified"] and doc["collector_launch_verified"]
        assert doc["verified_level"] == "unqualified" and not any(doc[k] for k in (
            "execution_observed", "cpu_sample", "collector_authenticated", "runtime_attested", "runtime_mapping_verified"))
    return doc, result.stdout


def replay(root, policy):
    args = ["replay", *policy]
    for name, flag, digest in (("capture.nettrace", "--trace", "--sha256"),
                               ("controller.knmanaged", "--receipt", "--receipt-sha256"),
                               ("unload.knmanaged", "--unload", "--unload-sha256")):
        path = root / name
        args.extend((flag, path, digest, pin(path.read_bytes())))
    return args


def frames(raw):
    assert raw[:4] == b"KJU1"
    data = Cursor(raw[4:])
    result = [data.take(data.u32()) for _ in range(8)]
    assert not data.remaining()
    return result


def archive(parts):
    return b"KJU1" + b"".join(struct.pack("<I", len(f)) + f for f in parts)


def blocks(raw):
    stream = Cursor(raw)
    assert stream.take(len(PREFIX)) == PREFIX and object_type(stream) == b"Trace"
    stream.take(49)
    while stream.remaining() > 1:
        tag, size = object_type(stream), stream.u32()
        stream.take(-stream.pos % 4)
        yield tag, stream.pos, Cursor(stream.take(size))
        assert stream.take(1) == b"\6"


def events(raw):
    # Check reported ordinals directly, without the production method decoder.
    runtime, rows = {}, {}
    for tag, _, block in blocks(raw):
        if tag == b"MetadataBlock":
            for item in compressed(block):
                m = Cursor(item[-1])
                key = m.u32()
                if m.wide() == "Microsoft-Windows-DotNETRuntime":
                    runtime[key] = m.u32()
        if tag == b"EventBlock":
            for key, seq, writer, _, tid, _, tick, payload in compressed(block):
                rows[len(rows) + 1] = runtime.get(key), seq, writer, tid, tick, payload
    return rows


def check_live(root, result, public):
    raw = (root / "capture.nettrace").read_bytes()
    bundle = (root / "unload.knmanaged").read_bytes()
    receipt = (root / "controller.knmanaged").read_bytes()
    signed = json.loads(receipt)
    assert signed["schema"] == "kn.managed_sample_run.v6"
    public.verify(bytes.fromhex(signed["signature"]), DOMAIN + wire(signed["body"]))
    controller = signed["body"]["run"]["controller"]
    assert pin(raw) == result["nettrace_sha256"] and pin(receipt) == result["managed_receipt_sha256"]
    assert pin(bundle) == result["unload_archive_sha256"]
    parts, records = frames(bundle), events(raw)
    observed = result["method_generations"]
    rows = controller["code_window"]["generations"]
    assert len(observed) == len(rows) == 4 and len(records) == result["nettrace_records"]
    for i, (g, row) in enumerate(zip(observed, rows)):
        entry, end = parts[2*i:2*i+2]
        assert pin(entry) == row["entry"]["trace_sha256"] and pin(end) == row["exit"]["trace_sha256"]
        before, after = events(entry), events(end)
        m = g["method"]
        assert m["method_id"] != result["sibling_method"]["method_id"]
        assert m["module_id"] == result["sibling_method"]["module_id"]
        assert g["name"] == "KnSample_%016x_%d" % (controller["challenge"], i)
        assert row["initial"]["end_qpc"] <= g["work_begin_qpc"] < g["work_end_qpc"] <= row["final"]["begin_qpc"]
        assert row["final"]["end_qpc"] <= g["unload_begin_qpc"] < g["unload_end_qpc"] < row["retired"]["begin_qpc"]
        for prefix, source, retirement in (("", records, records), ("auxiliary_", before, after)):
            start, load, unload = [g[prefix + field] for field in ("jit", "load", "unload")]
            assert start["tick"] < load["tick"] < row["initial"]["begin_qpc"]
            assert start["tid"] == load["tid"] == result["target_tid"]
            assert unload and unload["tid"] != result["target_tid"]
            assert g["unload_begin_qpc"] < unload["tick"] < g["unload_end_qpc"]
            assert load["payload_sha256"] == unload["payload_sha256"] == g["load"]["payload_sha256"]
            for table, r, expected in ((source, start, 145), (source, load, 143), (retirement, unload, 144)):
                event, seq, writer, tid, tick, data = table[r["ordinal"]]
                assert expected == event == r["event_id"] and writer == tid == r["tid"]
                assert seq == r["writer_sequence"] and tick == r["tick"] and pin(data) == r["payload_sha256"]
                assert (g["name"] + "\0").encode("utf-16le") in data
                assert struct.unpack_from("<QQ", data) == (m["method_id"], m["module_id"])
                if event != 145:
                    assert struct.unpack_from("<QIII", data, 16) == (m["start_address"], m["size"], 0, g["flags"])
    by_id = {}
    for sample in result["samples"]:
        by_id[sample["ordinal"]] = sample
        expected = []
        if not result["unload_issues"] and sample["tid"] == result["target_tid"] and sample["leaf_pc"]:
            for i, g in enumerate(observed):
                delta = sample["leaf_pc"] - g["method"]["start_address"]
                if g["work_begin_qpc"] < sample["tick"] < g["work_end_qpc"] and 0 <= delta < g["method"]["size"]:
                    expected.append((i, delta))
        assert expected in ([], [(sample["method_generation"], sample["method_offset"])])
        if not expected:
            assert sample["method_generation"] is None and sample["method_offset"] is None
    assert len(by_id) == result["sample_count"]
    pair = result["unload_witness"]
    if result["status"] == "matched":
        assert pair and not result["unload_issues"]
        i = pair["before_generation"]
        left, right = observed[i:i+2]
        assert pair["after_generation"] == i+1
        for k in ("method_id", "module_id", "instance", "start_address"):
            assert left["method"][k] == right["method"][k]
        a, b = [by_id[pair[k]] for k in ("before_ordinal", "after_ordinal")]
        assert (a["method_generation"], b["method_generation"]) == (i, i+1)
        assert pair["same_leaf"] == (a["leaf_pc"] == b["leaf_pc"])
        length = min(left["method"]["size"], right["method"]["size"])
        assert length == pair["overlap_size"] > max(a["method_offset"], b["method_offset"])
        assert rows[i]["initial"]["jit_code_hex"][:2*length] != rows[i+1]["initial"]["jit_code_hex"][:2*length]
        assert a["tick"] < pair["latest_unload_qpc"] < pair["earliest_jit_qpc"] < b["tick"]
        assert pair["unload_ordinal"] == left["unload"]["ordinal"] and pair["reload_ordinal"] == right["load"]["ordinal"]
    else:
        assert pair is None
    print(result["status"], result["sample_count"], "samples", result["unload_issues"])


def swap_unload_order(raw, first, second):
    # Re-encode the same two events with their timestamps and payloads
    # intact, assigned to each other's sequence slots on the same writer.
    rows = events(raw)
    assert rows[first][0] == rows[second][0] == 144
    assert rows[first][2:4] == rows[second][2:4]
    swapped = {first: rows[second], second: rows[first]}

    def var(n):
        data = bytearray()
        while n >= 128:
            data.append(128 | (n & 127))
            n >>= 7
        data.append(n)
        return data

    src = Cursor(raw)
    src.take(len(PREFIX))
    assert object_type(src) == b"Trace"
    src.take(49)
    out, ordinal = bytearray(raw[:src.pos]), 0
    while src.remaining() > 1:
        start = src.pos
        tag = object_type(src)
        out.extend(raw[start:src.pos])
        n = src.u32()
        src.take(-src.pos % 4)
        data = src.take(n)
        if tag == b"EventBlock":
            items = list(compressed(Cursor(data)))
            if any(ordinal < pos <= ordinal+len(items) for pos in swapped):
                prev = sequence = 0
                ticks, buf = [], bytearray()
                for j, (key, seq, writer, cpu, tid, stack, tick, payload) in enumerate(items, ordinal+1):
                    if j in swapped:
                        tick, payload = swapped[j][-2:]
                    ticks.append(tick)
                    buf.append(0x8f)
                    for value in (key, (seq-sequence-1) % 2**32, writer, cpu, tid, stack, (tick-prev) % 2**64, len(payload)):
                        buf.extend(var(value))
                    buf.extend(payload)
                    prev, sequence = tick, seq
                data = struct.pack("<HHQQ", 20, 1, min(ticks), max(ticks)) + buf
            ordinal += len(items)
        out.extend(struct.pack("<I", len(data)))
        out.extend(bytes(-len(out) % 4))
        out.extend(data)
        out.extend(src.take(1))
    out.extend(src.take(1))
    changed = events(out)
    assert all(changed[k][:4] == v[:4] and changed[k][4:] == swapped.get(k, v)[4:] for k, v in rows.items())
    return bytes(out)


def faults(folder, policy, key, baseline):
    trace = folder / "capture.nettrace"
    receipt = folder / "controller.knmanaged"
    capsule = folder / "unload.knmanaged"
    original = json.loads(receipt.read_bytes())
    bundle, raw = capsule.read_bytes(), trace.read_bytes()
    original_parts = frames(bundle)
    control = original["body"]["run"]["controller"]
    marker = pin(wire(control["code_window"])[:-1]).encode("utf-16le")
    assert raw.count(marker) == 1
    args = replay(folder, policy)
    for bad in (args[:-4], args[:-2], replay(folder, []), [*args, "--jit-trace", capsule],
                [*args, "--reuse", capsule], [*args[:-4], "--reuse", capsule, "--reuse-sha256", pin(bundle)],
                [*args[:-4], "--versions", capsule, "--versions-sha256", pin(bundle)]):
        invoke(bad, "unavailable")
    for bad in (bundle[1:], bundle[:-1], bundle + b"\0", b"KJR1" + bundle[4:], b"KJU1" + b"\xff" * 4 + bundle[8:]):
        capsule.write_bytes(bad)
        assert invoke(replay(folder, policy), "unavailable")[0]["stage"] == "comparison"

    def attempt(change, issue=None, *, domain=DOMAIN, resign=True, positive=False, primary=raw):
        envelope, parts = deepcopy(original), list(original_parts)
        controller = envelope["body"]["run"]["controller"]
        window = controller["code_window"]
        change(controller, window["generations"], parts)
        for j, data in enumerate(parts):
            window["generations"][j//2][("entry", "exit")[j % 2]]["trace_sha256"] = pin(data)
        changed = primary.replace(marker, pin(wire(window)[:-1]).encode("utf-16le"))
        controller["nettrace_sha256"] = pin(changed)
        if resign:
            envelope["signature"] = key.sign(domain + wire(envelope["body"])).hex()
        trace.write_bytes(changed)
        capsule.write_bytes(archive(parts))
        receipt.write_bytes(wire(envelope))
        result, output = invoke(replay(folder, policy), "matched" if positive else "partial" if issue else "unavailable")
        if issue:
            assert result["unload_witness"] is None and issue in result["unload_issues"]
            assert all(s["method_generation"] is None and s["method_offset"] is None for s in result["samples"])
        elif positive:
            assert output == baseline
        else:
            assert result["stage"] == "comparison"

    attempt(lambda c, g, p: None, domain=b"kn.managed_supervision.v3\0")
    attempt(lambda c, g, p: g[0].update(collections=10), resign=False)
    attempt(lambda c, g, p: g[1].update(warmup=g[0]["warmup"]))
    attempt(lambda c, g, p: g[0]["retired"].update(begin_qpc=g[0]["final"]["begin_qpc"]))
    attempt(lambda c, g, p: c["traceevent"]["methods"].pop())
    attempt(lambda c, g, p: g[2]["exit"]["methods"][0]["method"].update(tid=c["target_tid"]))

    good = json.loads(baseline)
    i = good["unload_witness"]["before_generation"]
    index = 2*i + 1
    evidence = good["method_generations"][i]
    retirements = [g["unload"] for g in good["method_generations"]]
    left, right = next((a, b) for j, a in enumerate(retirements) for b in retirements[j+1:] if a["tid"] == b["tid"])
    backwards = swap_unload_order(raw, left["ordinal"], right["ordinal"])
    attempt(lambda c, g, p: None, "writer_clock_reversal", primary=backwards)
    unload = evidence["auxiliary_unload"]
    data = events(original_parts[index])[unload["ordinal"]][-1]
    assert original_parts[index].count(data) == 1

    def swap(c, generations, parts):
        generations[i]["exit"], generations[i+1]["exit"] = generations[i+1]["exit"], generations[i]["exit"]
        parts[index], parts[index+2] = parts[index+2], parts[index]
    attempt(swap)

    # The second session and its typed report can agree on the wrong
    # lifetime. Re-sign even the changed primary marker and raw digests.
    def replace_unload(c, generations, parts, field):
        rows = generations[i]["exit"]["methods"]
        assert len(rows) == 1 and rows[0]["payload_sha256"] == pin(data)
        if field == "missing":
            modified = data.replace("KnSample_".encode("utf-16le"), "XnSample_".encode("utf-16le"))
            rows.clear()
        else:
            new = bytearray(data)
            if field == "signature":
                where = data.index("pMT: ".encode("utf-16le")) + 10 + 12
                new[where] = ord("1") if data[where] == ord("0") else ord("0")
            else:
                where = {"method_id": 0, "module_id": 8, "start_address": 16, "size": 24}[field]
                new[where] ^= 1
            modified = bytes(new)
            if field != "signature":
                rows[0]["method"][field] ^= 1
            rows[0]["payload_sha256"] = pin(modified)
        assert modified != data
        parts[index] = parts[index].replace(data, modified)

    for field in ("method_id", "module_id", "start_address", "size", "signature", "missing"):
        attempt(lambda c, g, p: replace_unload(c, g, p, field), "missing_method_unload" if field == "missing" else None)

    def changed_code(c, generations, parts):
        obs = generations[i]["final"]
        code = bytearray.fromhex(obs["jit_code_hex"])
        code[-1] ^= 1
        obs.update(jit_code_hex=code.hex(), jit_code_sha256=pin(code))
    attempt(changed_code, "code_changed")
    attempt(lambda c, g, p: g[i]["final"].update(region_size=g[i]["final"]["region_size"]+4096), "mapping_changed")
    attempt(lambda c, g, p: c["traceevent"].update(events_lost=1), "recording_loss")

    def gap(c, g, parts):
        point, = [pos for tag, pos, _ in blocks(parts[j]) if tag == b"SPBlock"]
        frame = bytearray(parts[j])
        seq, = struct.unpack_from("<I", frame, point + 20)
        struct.pack_into("<I", frame, point + 20, seq+1)
        parts[j] = bytes(frame)
    for j in range(8):
        attempt(gap, "recording_loss")
        attempt(lambda c, g, p: g[j//2][("entry", "exit")[j % 2]].update(events_lost=1), "recording_loss")
    attempt(lambda c, g, p: None, positive=True)
    print("Verified stale and re-signed lifetimes, changed code and mapping, loss and restored replay")


def boundaries():
    from managed_sample_reuse import associate_samples, witness
    from managed_sample_unload import UnloadRecording, conflict, match_unload
    sessions = [UnloadRecording() for _ in range(3)]
    body = dict(method_id=1, module_id=2, start_address=65536, size=20, instance=3)
    sibling = dict(body, method_id=4, start_address=65580)
    previous = [dict(unload_begin_qpc=10, unload_end_qpc=20)]
    other = dict(body, method_id=5, module_id=6, token=0, tick=13, tid=7)
    sessions[0].others = [(144, 9, other, "digest")]
    for event, fields, digest in ((144, {}, "digest"), (143, {}, "digest"), (144, {}, "other"),
                                  (144, {"tick": 20}, "digest"), (144, {"tick": 10}, "digest"),
                                  (144, {"module_id": 2}, "digest"), (144, {"tid": 8}, "digest")):
        sessions[2].others = [(event, 9, dict(other, **fields), digest)]
        assert conflict(sessions, dict(method=body), sibling, 9, previous) == (
            event != 144 or bool(fields) or digest != "digest")
    sessions[2].others = []
    assert conflict(sessions, dict(method=body), sibling, 9, previous)

    start = dict(method=dict(body, tid=1, tick=2), payload_sha256="hash")
    for t in (10, 20, 21):
        end = dict(start, method=dict(body, tid=2, tick=t), event_id=144)
        try:
            match_unload([(end, "", 9, 2, 1)], (start,), 10, 20, set())
        except ValueError:
            pass
        else:
            raise AssertionError("accepted ambiguous unload boundary")
    data = sessions[0]
    data.start, data.end = 1, 100
    generations = [dict(index=i, method=dict(body), work_begin_qpc=10+20*i, work_end_qpc=20+20*i) for i in range(4)]
    data.samples = [dict(tid=1, tick=t, leaf_pc=65536, ordinal=j) for j, t in enumerate((10, 11, 20, 25, 30, 31, 40))]
    rows, hits = associate_samples(dict(target_tid=1), data, generations, [])
    assert [r["method_generation"] for r in rows] == [None, 0, None, None, None, 1, None]
    obs = [dict(initial=dict(jit_code_hex="11"*20)) for _ in generations]
    obs[0]["initial"]["jit_code_hex"] = "22"*20
    assert witness(generations, hits, obs, same_identity=True)[1]
    generations[0]["method"]["method_id"] += 1
    assert not witness(generations, hits, obs, same_identity=True)[1]


def test(root, exe):
    key = Ed25519PrivateKey.generate()
    pem = root / "test.pem"
    pem.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public = key.public_key()
    base = ["--collector-sha256", pin(exe.read_bytes()), "--supervisor-key-sha256", pin(public.public_bytes_raw())]
    capture = ["capture", "--track-unload", "--collector", exe, "--output"]
    out = root / "missing"
    invoke([*capture, out, *base, "--challenge", secrets.token_hex(32)], "unavailable")
    assert not out.exists()
    for i in range(4):
        policy = [*base, "--challenge", secrets.token_hex(32)]
        folder = root / str(i)
        args = [*capture, folder, "--signing-key", pem, *policy]
        result, output = invoke(args, "matched", "partial")
        check_live(folder, result, public)
        assert invoke(args, "unavailable")[0]["stage"] == "output_directory"
        saved = folder.rename(root / f"saved{i}")
        assert invoke(replay(saved, policy), result["status"])[1] == output
        if result["status"] == "matched":
            faults(saved, policy, key, output)
            return
    raise AssertionError("four runs without sampled reuse after method unload")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", type=Path, required=True)
    args = parser.parse_args()
    boundaries()
    with tempfile.TemporaryDirectory(prefix="kn-eventpipe-") as scratch:
        test(Path(scratch), args.collector.resolve(strict=True))
