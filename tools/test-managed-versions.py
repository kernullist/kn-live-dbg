"""Live paired JIT observations, an actual single-body control and independently signed replay faults."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat


TOOL = [sys.executable, "-B", Path(__file__).with_name("managed-samples.py")]
DOMAIN = b"kn.managed_supervision.v2\0"


def pin(data):
    return hashlib.sha256(data).hexdigest()


def wire(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode("ascii")


def run(args, expected, env=None):
    proc = subprocess.run([*TOOL, *args], capture_output=True, env=env, timeout=125)
    assert not proc.stderr
    result = json.loads(proc.stdout)
    assert result["status"] in expected and proc.returncode == int(result["status"] != "matched"), (
        result["status"], result.get("stage"), proc.returncode)
    if result["status"] == "unavailable":
        assert set(result) == {"schema", "stage", "status"}
    else:
        assert result["schema"] == "kn.managed_sample_replay.v4" and result["verified_level"] == "unqualified"
        for flag in ("collector_launch_verified", "supervisor_signature_verified", "target_lifetime_verified"):
            assert result[flag] is True
        for flag in ("execution_observed", "cpu_sample", "runtime_attested", "collector_authenticated",
                     "runtime_mapping_verified"):
            assert result[flag] is False
    return result, proc.stdout


def replay(root, policy):
    args = ["replay", *policy]
    for name, flag, digest in (("capture.nettrace", "--trace", "--sha256"),
                               ("controller.knmanaged", "--receipt", "--receipt-sha256"),
                               ("versions.knmanaged", "--versions", "--versions-sha256")):
        f = root / name
        args.extend((flag, f, digest, pin(f.read_bytes())))
    return args


def check_result(result, folder, public):
    envelope = json.loads((folder / "controller.knmanaged").read_bytes())
    assert envelope["schema"] == "kn.managed_sample_run.v4"
    public.verify(bytes.fromhex(envelope["signature"]), DOMAIN + wire(envelope["body"]))
    control = envelope["body"]["run"]["controller"]
    data = (folder / "versions.knmanaged").read_bytes()
    assert data[:4] == b"KJV1" and result["version_archive_sha256"] == pin(data)
    cursor = 4
    rounds = control["code_window"]["rounds"]
    assert len(rounds) == len(result["version_rounds"]) == 5 and len(result["workload_intervals"]) == 4
    reads, versions = [], {}
    for i, record in enumerate(rounds):
        length, = struct.unpack_from("<I", data, cursor)
        cursor += 4
        raw = data[cursor:cursor+length]
        cursor += length
        assert raw.startswith(b"Nettrace") and pin(raw) == record["trace_sha256"]
        assert record["slot"] == i and record["events_lost"] == 0
        for load in record["loads"]:
            assert load["rejit_id"] not in versions
            versions[load["rejit_id"]] = load
        grouped = {}
        for read in record["reads"]:
            version = read["rejit_id"]
            orig = versions[version]
            assert (read["start_address"], read["size"]) == (orig["start_address"], orig["size"])
            obs = read["observation"]
            assert pin(bytes.fromhex(obs["jit_code_hex"])) == obs["jit_code_sha256"]
            grouped[version] = {k: v for k, v in obs.items() if not k.endswith("_qpc")}
        assert grouped.keys() == versions.keys()
        reads.append(grouped)
    assert cursor == len(data)
    methods = control["traceevent"]["methods"]
    assert len(methods) == len(versions) == len(result["jit_versions"])
    assert result["sample_count"] == len(result["samples"])
    assert result["sample_relations"] == Counter(r["relation"] for r in result["samples"])
    hits = {}
    for row in result["samples"]:
        tick, pc = row["tick"], row["leaf_pc"] or 0
        expected = None, None, None
        for i, (begin, end) in enumerate(result["workload_intervals"]):
            if begin < tick < end and row["tid"] == control["target_tid"]:
                for body in methods:
                    key = body["rejit_id"]
                    offset = pc - body["start_address"]
                    if (key in reads[i] and reads[i][key] == reads[i+1][key] and
                            body["tick"] < tick and 0 <= offset < body["size"]):
                        expected = key, offset, [i, i + 1]
                        hits[key] = min(hits.get(key, tick), tick)
        assert (row["version_rejit_id"], row["method_offset"], row["code_read_pair"]) == expected
        assert (row["relation"] == "reported_version_range") == (expected[0] is not None)
    assert (result["status"] == "matched") == any(
        hits[a] < m["tick"] < hits[m["rejit_id"]] and
        hits[a] < versions[m["rejit_id"]]["tick"] < hits[m["rejit_id"]] and
        reads[-1][a]["jit_code_hex"] != reads[-1][m["rejit_id"]]["jit_code_hex"]
        for a in hits for m in methods if m["rejit_id"] in hits)
    evidence = result["version_witness"]
    if result["status"] == "matched":
        rows = {r["ordinal"]: r for r in result["samples"]}
        older, newer = rows[evidence["before_ordinal"]], rows[evidence["after_ordinal"]]
        key = newer["version_rejit_id"]
        load = next(m for m in methods if m["rejit_id"] == key)
        assert sorted((load["tick"], versions[key]["tick"])) == [evidence["first_load_qpc"], evidence["last_load_qpc"]]
        assert older["tick"] < evidence["first_load_qpc"] <= evidence["last_load_qpc"] < newer["tick"]
        assert reads[-1][older["version_rejit_id"]]["jit_code_hex"] != reads[-1][key]["jit_code_hex"]
    else:
        assert evidence is None
    print(result["version_status"], "loads", len(methods), "bracketed versions", len(hits), "samples", len(result["samples"]))


def check_clock_edges():
    from managed_sample_versions import transition

    hits = {0: (100, 9), 1: (200, 6)}
    bodies = {0: {"tick": 50}, 1: {"tick": 105}}
    readings = {i: dict(jit_code_sha256=pin(bytes([i]))) for i in hits}
    for tick in (99, 100, 101):
        rounds = [{"observations": readings, "loads": [{"rejit_id": 0, "tick": 51}, {"rejit_id": 1, "tick": tick}]}]
        reason, evidence = transition(hits, bodies, rounds)
        if tick <= 100:
            assert reason == "load_time_conflict" and evidence is None
        else:
            assert reason == "distinct_sampled_bodies" and evidence["before_ordinal"] == 9
            assert evidence["after_ordinal"] == 6


def faults(root, good, key, policy):
    trace, report, archive = [root / f for f in ("capture.nettrace", "controller.knmanaged", "versions.knmanaged")]
    raw, envelope, bundle = trace.read_bytes(), json.loads(report.read_bytes()), archive.read_bytes()
    original = envelope["body"]["run"]["controller"]["code_window"]
    marker = pin(wire(original)[:-1]).encode("utf-16le")
    assert raw.count(marker) == 1
    args = replay(root, policy)
    for bad in (args[:-4], args[:-2], [*args, "--jit-trace", archive], replay(root, []),
                [*args[:-4], "--jit-trace", archive, "--jit-sha256", pin(bundle)]):
        run(bad, ("unavailable",))
    for bad in (bundle[1:], bundle + b"\0", bundle[:-1], b"KJV1" + b"\xff" * 4 + bundle[8:]):
        archive.write_bytes(bad)
        assert run(replay(root, policy), ("unavailable",))[0]["stage"] == "comparison"
    archive.write_bytes(bundle)

    def attempt(mutate, status="unavailable", *, domain=DOMAIN, resign=True, edited=bundle, main=raw):
        changed = deepcopy(envelope)
        control = changed["body"]["run"]["controller"]
        window = control["code_window"]
        mutate(control, window, window["rounds"])
        data = main.replace(marker, pin(wire(window)[:-1]).encode("utf-16le"))
        control["nettrace_sha256"] = pin(data)
        if resign:
            changed["signature"] = key.sign(domain + wire(changed["body"])).hex()
        trace.write_bytes(data)
        archive.write_bytes(edited)
        report.write_bytes(wire(changed))
        checked, output = run(replay(root, policy), (status,))
        if status == "unavailable":
            assert checked["stage"] == "comparison"
        elif status == "partial":
            assert checked["version_witness"] is None
            assert all(s["method_offset"] is None and s["code_read_pair"] is None and s["version_rejit_id"] is None
                       for s in checked["samples"])
        return checked, output

    attempt(lambda c, w, r: None, domain=b"kn.managed_supervision.v1\0")
    attempt(lambda c, w, r: c["traceevent"].update(events_lost=1), resign=False)
    for mutate in (
            lambda c, w, r: w.update(target_tid=w["target_tid"] + 1),
            lambda c, w, r: w.update(ready_qpc=c["release_qpc"] + 1),
            lambda c, w, r: r[1].update(slot=True),
            lambda c, w, r: r[1].update(records=r[1]["records"] + 1),
            lambda c, w, r: r[1]["reads"].clear(),
            lambda c, w, r: r[-1]["reads"].reverse(),
            lambda c, w, r: r[0]["loads"][0].update(rejit_id=100),
            lambda c, w, r: r[-1]["reads"][0].update(rejit_id=False),
            lambda c, w, r: r[0]["reads"][0].update(size=0),
            lambda c, w, r: r[0]["reads"][0]["observation"].update(end_qpc=c["release_qpc"] + 1),
            lambda c, w, r: r[-1]["reads"][0]["observation"].update(begin_qpc=c["release_qpc"]),
            lambda c, w, r: r[2]["reads"][0]["observation"].update(jit_code_sha256="0" * 64),
            lambda c, w, r: c["traceevent"]["methods"][0].update(rejit_id=False),
            lambda c, w, r: c["traceevent"]["methods"].pop(),
            lambda c, w, r: c.update(thread_exited=c["thread_exited"] - 1)):
        attempt(mutate)

    # Cross-session discrepancies after updating both the archive and the
    # main marker. Flip a non-identity bit of the observed JIT flags.
    first = original["rounds"][0]["loads"][0]
    point = struct.pack("<QQQII", *(first[k] for k in ("method_id", "module_id", "start_address", "size", "token")))
    assert bundle.count(point) == 1
    pos = bundle.index(point) + len(point)
    edited = bundle[:pos] + bytes([bundle[pos] ^ 128]) + bundle[pos+1:]
    size, = struct.unpack_from("<I", edited, 4)
    attempt(lambda c, w, r: r[0].update(trace_sha256=pin(edited[8:8+size])), edited=edited)

    # Make two declarations alias in both streams and every corresponding
    # read. The per-version identity still agrees, but the leaf is ambiguous.
    methods = envelope["body"]["run"]["controller"]["traceevent"]["methods"]
    other = next(m for m in methods if m["rejit_id"] != first["rejit_id"])
    pattern = struct.pack("<QQQII", *(other[k] for k in ("method_id", "module_id", "start_address", "size", "token")))
    assert raw.count(pattern) == bundle.count(pattern) == 1
    base = first["start_address"]
    substitute = pattern[:16] + struct.pack("<Q", base) + pattern[24:]
    alias = bundle.replace(pattern, substitute)

    def overlap(c, w, rounds):
        offset = 4
        for record in rounds:
            n, = struct.unpack_from("<I", alias, offset)
            offset += 4
            record["trace_sha256"] = pin(alias[offset:offset+n])
            offset += n
            for row in record["loads"] + record["reads"]:
                if row["rejit_id"] == other["rejit_id"]:
                    row["start_address"] = base
                    if "observation" in row:
                        row["observation"].update(region=base & ~4095, region_size=8192, allocation=base & ~65535)
        for m in c["traceevent"]["methods"]:
            if m["rejit_id"] == other["rejit_id"]:
                m["start_address"] = base

    result, _ = attempt(overlap, "partial", edited=alias, main=raw.replace(pattern, substitute))
    assert result["version_status"] == "mapping_ambiguous"

    def replace_code(c, w, rounds):
        obs = rounds[-1]["reads"][0]["observation"]
        data = bytearray.fromhex(obs["jit_code_hex"])
        data[0] ^= 1
        obs.update(jit_code_hex=data.hex(), jit_code_sha256=pin(data))

    def mapping(c, w, rounds):
        obs = rounds[-1]["reads"][0]["observation"]
        obs["protect"] = 0x40 if obs["protect"] == 0x20 else 0x20

    assert attempt(replace_code, "partial")[0]["version_status"] == "code_changed"
    assert attempt(mapping, "partial")[0]["version_status"] == "mapping_changed"
    for where in range(5):
        loss = attempt(lambda c, w, r: r[where].update(events_lost=1), "partial")[0]
        assert loss["version_status"] == "recording_loss"
    assert attempt(lambda c, w, r: c["traceevent"].update(events_lost=1), "partial")[0]["version_status"] == "recording_loss"
    # A complete but differently ordered typed list still describes the same loads.
    assert attempt(lambda c, w, r: c["traceevent"]["methods"].reverse(), "matched")[0]["jit_versions"] == (
        json.loads(good)["jit_versions"])
    assert attempt(lambda c, w, r: None, "matched")[1] == good
    print("Compared domain separation, stale and re-signed changes, auxiliary flags, code, mapping and loss")


def test(root, exe):
    key = Ed25519PrivateKey.generate()
    pem = root / "key.pem"
    pem.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public = key.public_key()
    base = ["--collector-sha256", pin(exe.read_bytes()), "--supervisor-key-sha256", pin(public.public_bytes_raw())]
    capture = ["capture", "--track-versions", "--collector", exe, "--output"]
    out = root / "no_key"
    run([*capture, out, *base, "--challenge", secrets.token_hex(32)], ("unavailable",))
    assert not out.exists()
    success = None
    for i in range(5):
        single = i == 0
        dest = root / str(i)
        policy = [*base, "--challenge", secrets.token_hex(32)]
        args = [*capture, dest, "--signing-key", pem, *policy]
        result, output = run(args, ("partial",) if single else ("matched", "partial"),
                             dict(os.environ, DOTNET_TieredCompilation="0") if single else None)
        check_result(result, dest, public)
        assert run(args, ("unavailable",))[0]["stage"] == "output_directory"
        saved = dest.rename(root / f"saved{i}")
        assert run(replay(saved, policy), (result["status"],))[1] == output
        if single:
            assert result["version_status"] == "single_body" and len(result["jit_versions"]) == 1
        elif result["status"] == "matched":
            assert result["version_status"] == "distinct_sampled_bodies"
            success = saved, output, key, policy
            break
        else:
            assert result["version_status"] == "insufficient_samples"
    assert success, "no paired samples across distinct live code bodies in four attempts"
    faults(*success)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", required=True, type=Path)
    args = parser.parse_args()
    check_clock_edges()
    with tempfile.TemporaryDirectory(prefix="kn-eventpipe-") as scratch:
        test(Path(scratch), args.collector.resolve(strict=True))
