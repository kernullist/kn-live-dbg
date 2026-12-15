"""Test collectible module retirements and address reuse with a disposable supervisor key."""
import argparse
from collections import Counter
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

from managed_sample_trace import Cursor, PREFIX, object_type


TOOL = [sys.executable, "-B", Path(__file__).with_name("managed-samples.py")]
DOMAIN = b"kn.managed_supervision.v3\0"


def pin(data):
    return hashlib.sha256(data).hexdigest()


def wire(obj):
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode("ascii")


def invoke(args, *expected):
    proc = subprocess.run([*TOOL, *args], capture_output=True, timeout=125)
    assert not proc.stderr
    result = json.loads(proc.stdout)
    assert result["status"] in expected and proc.returncode == int(result["status"] != "matched"), (
        result["status"], result.get("stage"), proc.returncode)
    if result["status"] == "unavailable":
        assert set(result) == {"schema", "status", "stage"}
    else:
        assert result["schema"] == "kn.managed_sample_replay.v5"
        for field in ("supervisor_signature_verified", "collector_launch_verified", "target_lifetime_verified"):
            assert result[field] is True
        for field in ("runtime_attested", "runtime_mapping_verified", "cpu_sample", "execution_observed",
                      "collector_authenticated"):
            assert result[field] is False
        assert result["verified_level"] == "unqualified"
    return result, proc.stdout


def replay(root, policy):
    args = ["replay", *policy]
    for name, flag, digest in (("capture.nettrace", "--trace", "--sha256"),
                               ("controller.knmanaged", "--receipt", "--receipt-sha256"),
                               ("reuse.knmanaged", "--reuse", "--reuse-sha256")):
        path = root / name
        args.extend((flag, path, digest, pin(path.read_bytes())))
    return args


def check_live(folder, result, public):
    envelope = json.loads((folder / "controller.knmanaged").read_bytes())
    assert envelope["schema"] == "kn.managed_sample_run.v5"
    public.verify(bytes.fromhex(envelope["signature"]), DOMAIN + wire(envelope["body"]))
    control = envelope["body"]["run"]["controller"]
    generations = control["code_window"]["generations"]
    assert len(generations) == len(result["method_generations"]) == 4
    archive = (folder / "reuse.knmanaged").read_bytes()
    assert archive.startswith(b"KJR1") and pin(archive) == result["reuse_archive_sha256"]
    cursor = 4
    previous = control["release_qpc"]
    for i, g in enumerate(generations):
        observed = result["method_generations"][i]
        assert observed["index"] == g["index"] == i
        assert g["name"] == ("First", "Second")[i % 2]
        declarations = []
        for section in ("entry", "exit"):
            size, = struct.unpack_from("<I", archive, cursor)
            cursor += 4
            trace = archive[cursor:cursor+size]
            cursor += size
            assert trace.startswith(b"Nettrace") and pin(trace) == g[section]["trace_sha256"]
            declarations.extend(r for r in g[section]["loader"] if r["owned"])
        assert [r["event_id"] for r in declarations] == [154, 152, 151, 153, 155]
        assert len({r["assembly_id"] for r in declarations}) == 1
        assert {r["module_id"] for r in declarations[1:4]} == {g["entry"]["body"]["module_id"]}
        assert declarations[0]["payload_sha256"] == declarations[-1]["payload_sha256"]
        assert declarations[1]["payload_sha256"] == declarations[-2]["payload_sha256"]
        assert previous <= declarations[0]["tick"] <= g["entry"]["body"]["tick"] <= g["initial"]["begin_qpc"]
        assert g["initial"]["end_qpc"] <= observed["work_begin_qpc"] < observed["work_end_qpc"]
        assert observed["work_end_qpc"] <= g["final"]["begin_qpc"] <= g["final"]["end_qpc"]
        assert g["final"]["end_qpc"] <= declarations[3]["tick"] <= declarations[4]["tick"] <= g["retired"]["begin_qpc"]
        previous = g["retired"]["end_qpc"]
        for part in ("initial", "final"):
            data = bytes.fromhex(g[part]["jit_code_hex"])
            assert pin(data) == g[part]["jit_code_sha256"]
        if not result["reuse_issues"]:
            assert g["initial"]["jit_code_hex"] == g["final"]["jit_code_hex"]
            assert g["retired"]["state"] in (0x10000, 0x2000)
    assert cursor == len(archive)
    assert result["sample_count"] == len(result["samples"])
    assert result["sample_relations"] == Counter(row["relation"] for row in result["samples"])
    aliases = 0
    for row in result["samples"]:
        expected = None, None
        eligible = []
        for i, g in enumerate(generations):
            body = g["entry"]["body"]
            offset = (row["leaf_pc"] or 0) - body["start_address"]
            if 0 <= offset < body["size"]:
                eligible.append(i)
                interval = result["method_generations"][i]
                if (row["tid"] == control["target_tid"] and not result["reuse_issues"] and
                        interval["work_begin_qpc"] < row["tick"] < interval["work_end_qpc"]):
                    assert expected == (None, None)
                    expected = i, offset
        assert (row["method_generation"], row["method_offset"]) == expected
        assert (row["relation"] == "reported_generation_range") == (expected[0] is not None)
        aliases += int(len(eligible) > 1 and expected[0] is not None)
    pair = result["reuse_witness"]
    if result["status"] == "matched":
        assert pair and aliases and not result["reuse_issues"] and result["reuse_status"] == "sampled_reuse"
        rows = {row["ordinal"]: row for row in result["samples"]}
        old, new = rows[pair["before_ordinal"]], rows[pair["after_ordinal"]]
        i = pair["before_generation"]
        assert (old["method_generation"], new["method_generation"]) == (i, i+1)
        assert old["tick"] < generations[i]["retired"]["begin_qpc"] < new["tick"]
        assert pair["same_leaf"] == (old["leaf_pc"] == new["leaf_pc"])
        pcs = [{r["leaf_pc"] for r in result["samples"] if r["method_generation"] == j} for j in range(4)]
        starts = [g["entry"]["body"]["start_address"] for g in generations]
        if any(starts[j] == starts[j+1] and pcs[j] & pcs[j+1] for j in range(3)):
            assert pair["same_leaf"]
        left, right = generations[i:i+2]
        assert left["entry"]["body"]["start_address"] == right["entry"]["body"]["start_address"]
        size = min(x["entry"]["body"]["size"] for x in (left, right))
        assert pair["overlap_size"] == size > max(old["method_offset"], new["method_offset"])
        assert left["initial"]["jit_code_hex"][:2*size] != right["initial"]["jit_code_hex"][:2*size]
    else:
        assert pair is None
    print(result["status"], "samples", result["sample_count"], "hits in reused ranges", aliases, result["reuse_issues"])


def replace_leaf(raw, stack, pc):
    stream = Cursor(raw)
    stream.take(len(PREFIX))
    assert object_type(stream) == b"Trace"
    stream.take(49)
    while stream.remaining() > 1:
        tag = object_type(stream)
        size = stream.u32()
        stream.take(-stream.pos % 4)
        start = stream.pos
        block = Cursor(stream.take(size))
        assert stream.take(1) == b"\6"
        if tag == b"StackBlock":
            first, count = block.values("II")
            for index in range(first, first + count):
                n = block.u32()
                if index == stack:
                    assert n >= 8
                    at = start + block.pos
                    return raw[:at] + struct.pack("<Q", pc) + raw[at+8:]
                block.take(n)
    raise AssertionError("sample stack not found")


def faults(root, policy, key, baseline):
    trace, report, archive = [root / n for n in ("capture.nettrace", "controller.knmanaged", "reuse.knmanaged")]
    raw, envelope, bundle = trace.read_bytes(), json.loads(report.read_bytes()), archive.read_bytes()
    control = envelope["body"]["run"]["controller"]
    marker = pin(wire(control["code_window"])[:-1]).encode("utf-16le")
    assert raw.count(marker) == 1
    args = replay(root, policy)
    for bad in (args[:-4], args[:-2], [*args, "--jit-trace", archive], replay(root, []),
                [*args, "--versions", archive], [*args[:-4], "--versions", archive, "--versions-sha256", pin(bundle)]):
        invoke(bad, "unavailable")
    for bad in (bundle[1:], bundle[:-1], bundle+b"\0", b"KJR1" + b"\xff" * 4 + bundle[8:]):
        archive.write_bytes(bad)
        assert invoke(replay(root, policy), "unavailable")[0]["stage"] == "comparison"
    archive.write_bytes(bundle)

    def attempt(mutate, *expected, domain=DOMAIN, data=raw, frames=bundle, resign=True):
        changed = deepcopy(envelope)
        c = changed["body"]["run"]["controller"]
        w = c["code_window"]
        mutate(c, w["generations"])
        updated = data.replace(marker, pin(wire(w)[:-1]).encode("utf-16le"))
        c["nettrace_sha256"] = pin(updated)
        if resign:
            changed["signature"] = key.sign(domain+wire(changed["body"])).hex()
        trace.write_bytes(updated)
        report.write_bytes(wire(changed))
        archive.write_bytes(frames)
        result, output = invoke(replay(root, policy), *(expected or ("unavailable",)))
        if result["status"] == "unavailable":
            assert result["stage"] == "comparison"
        return result, output

    attempt(lambda c, g: None, domain=b"kn.managed_supervision.v2\0")
    attempt(lambda c, g: g[1]["retired"].update(state=0x1000), resign=False)
    # Swap two real retirement streams and their complete controller rows.
    # The same method and even its numeric identifiers can repeat.
    cursor = 4
    sessions = []
    for _ in range(8):
        size, = struct.unpack_from("<I", bundle, cursor)
        sessions.append(bundle[cursor:cursor+4+size])
        cursor += 4 + size
    sessions[3], sessions[7] = sessions[7], sessions[3]

    def swap(c, g):
        g[1]["exit"], g[3]["exit"] = g[3]["exit"], g[1]["exit"]

    attempt(swap, frames=b"KJR1" + b"".join(sessions))
    for change in (
            lambda c, g: c.update(thread_exited=c["thread_exited"] - 1),
            lambda c, g: c["traceevent"]["loader"].pop(),
            lambda c, g: c["traceevent"]["methods"].reverse(),
            lambda c, g: g[1].update(index=True),
            lambda c, g: g[1].update(collections=0),
            lambda c, g: g[1].update(method_id=g[1]["method_id"] + 1),
            lambda c, g: g[1].update(name=g[0]["name"]),
            lambda c, g: g[1]["exit"]["loader"].clear(),
            lambda c, g: g[2]["entry"]["loader"][-1].update(owned=1),
            lambda c, g: g[2]["entry"]["body"].update(tick=g[2]["initial"]["end_qpc"]),
            lambda c, g: g[1].update(exit=g[3]["exit"]),
            lambda c, g: g[1].update(retired=g[3]["retired"]),
            lambda c, g: g[2]["retired"].update(begin_qpc=g[2]["final"]["begin_qpc"]),
            lambda c, g: g[1]["retired"].update(end_qpc=g[2]["initial"]["begin_qpc"]),
            lambda c, g: g[2]["retired"].update(region=g[2]["retired"]["region"] + 4096),
            lambda c, g: g[2]["initial"].update(jit_code_sha256="0"*64)):
        attempt(change)

    def partial(change, reason):
        result, _ = attempt(change, "partial")
        assert result["reuse_status"] == "unresolved_lifetime"
        assert reason in result["reuse_issues"] and result["reuse_witness"] is None
        assert all(s["method_generation"] is None and s["method_offset"] is None for s in result["samples"])

    def edit_code(c, g):
        obs = g[2]["final"]
        code = bytearray.fromhex(obs["jit_code_hex"])
        code[0] ^= 1
        obs.update(jit_code_hex=code.hex(), jit_code_sha256=pin(code))

    partial(edit_code, "code_changed")
    partial(lambda c, g: g[1]["final"].update(region_size=g[1]["initial"]["region_size"] + 4096), "mapping_changed")
    partial(lambda c, g: g[2]["retired"].update(state=0x1000), "release_unconfirmed")
    partial(lambda c, g: c["traceevent"].update(events_lost=1), "recording_loss")
    for i in range(4):
        for side in ("entry", "exit"):
            partial(lambda c, g: g[i][side].update(events_lost=1), "recording_loss")

    # A PC just beyond the shorter body is inside the longer one at the
    # same address. Change the raw stack AND the independent stack digest.
    good = json.loads(baseline)
    pair = good["reuse_witness"]
    smaller, larger = sorted((pair["before_generation"], pair["after_generation"]),
                             key=lambda i: good["method_generations"][i]["method"]["size"])
    first, second = [good["method_generations"][i]["method"] for i in (smaller, larger)]
    pc = first["start_address"] + first["size"]
    assert pc < second["start_address"] + second["size"]
    hit = next(s for s in good["samples"] if s["method_generation"] == smaller)
    modified = replace_leaf(raw, hit["stack_id"], pc)
    keys = sorted((row["tick"], row["tid"], row["sample_type"],
                   pc if row["stack_id"] == hit["stack_id"] else row["leaf_pc"] or 0) for row in good["samples"])
    digest = pin(b"".join(struct.pack("<qiiQ", *k) for k in keys))
    changed, _ = attempt(lambda c, g: c["traceevent"].update(sample_stacks_sha256=digest),
                         "partial", "matched", data=modified)
    row = next(s for s in changed["samples"] if s["ordinal"] == hit["ordinal"])
    assert row["relation"] == "outside_method" and row["method_generation"] is None and row["method_offset"] is None
    assert attempt(lambda c, g: None, "matched")[1] == baseline
    print("Verified cross-generation exclusion, stale and re-signed changes, release, code, mapping and loss")


def boundary_checks():
    from managed_sample_reuse import conflicting, ReuseRecording, witness

    body = dict(start_address=65536, size=20, method_id=1, module_id=2)
    loader = [dict(assembly_id=3)]
    recording = ReuseRecording()
    # An unloaded dynamic helper can precede a new module at the same
    # address. A tie, a later unload or an earlier load remains ambiguous.
    for event, tick in ((144, 99), (144, 100), (144, 101), (143, 99)):
        row = dict(body, method_id=4, module_id=5, tick=tick, token=0)
        recording.others = [(event, 1, row)]
        assert conflicting([recording], body, loader, 100) == ((event, tick) != (144, 99))
    generations = [dict(method=dict(body, start_address=65536+i*4096)) for i in range(4)]
    hits = [[], [], [], []]
    observations = [dict(initial=dict(jit_code_hex="11" * 20)) for _ in generations]
    assert witness(generations, hits, observations) == ("no_adjacent_reuse", None)
    generations[1]["method"]["start_address"] = 65536
    assert witness(generations, hits, observations) == ("same_overlap_bytes", None)
    observations[1]["initial"]["jit_code_hex"] = "22" * 20
    assert witness(generations, hits, observations) == ("insufficient_samples", None)


def test(root, exe):
    key = Ed25519PrivateKey.generate()
    pem = root / "test.pem"
    pem.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public = key.public_key()
    base = ["--collector-sha256", pin(exe.read_bytes()), "--supervisor-key-sha256", pin(public.public_bytes_raw())]
    capture = ["capture", "--track-reuse", "--collector", exe, "--output"]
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
    raise AssertionError("four runs without an observed address reuse and a pair of samples")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", type=Path, required=True)
    args = parser.parse_args()
    boundary_checks()
    with tempfile.TemporaryDirectory(prefix="kn-eventpipe-") as scratch:
        test(Path(scratch), args.collector.resolve(strict=True))
