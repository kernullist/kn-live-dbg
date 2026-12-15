"""Join controlled CPU samples and replay separate Windows ETLs from signed arithmetic runs."""
import argparse
from collections import Counter
from copy import deepcopy
import ctypes
from dataclasses import replace
import json
from pathlib import Path
import runpy
import secrets
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import etl_clr_windows as aw
from etl_reader_process import WindowsFiles, file_hash
from managed_sample_arithmetic import thread_pairs
from managed_sample_profile import actor_bounds, compare_profile
from managed_sample_reuse import associate_samples

arithmetic = runpy.run_path(str(TOOLS / "test-managed-arithmetic.py"))
windows = runpy.run_path(str(TOOLS / "test-etl-clr-windows.py"))
pin, reject = arithmetic["pin"], windows["rejected"]


def controls():
    """Six artificial generations. Sample indices and ticks differ across sources."""
    events, source, native = windows["controlled_code"]()
    events.width = 8
    private = deepcopy(events)
    private.samples.clear()
    private.processes.clear()
    private.threads.clear()
    private.switches.clear()
    private.thread_count = private.process_count = private.switch_count = 0
    blank = deepcopy(source)
    blank["decoded_samples"] = blank["sample_switch_source"]["decoded_switches"] = 0
    blank["process_source"]["decoded_events"] = blank["thread_source"]["decoded_events"] = 0
    control = dict(target_pid=10, target_tid=20, launch_qpc=0, supervisor_ready_qpc=3, session_start_qpc=4,
                   stopped_qpc=6999, exit_observed_qpc=7002, qpc_frequency=1000)
    signed = aw.analyze(private, blank, None, require_code=True)
    signed.update(etl_sha256="1"*64, reader_sha256="3"*64, tracerpt_sha256="4"*64)
    generations, samples, checkpoints = [], [], []
    for w in events.windows:
        serial = w.serial
        info = dict(start_address=0x20000, size=60)
        reads = [dict(jit_code_sha256=bytes([serial]).hex()*32) for _ in range(2)]
        t = serial*1000
        checkpoints.extend([[0, 0, t+k, t+k] for k in (-4, 11, 11, 545, 548, 560)])
        generations.append(dict(index=serial-1, method=info, reads=reads, work_begin_qpc=w.begin, work_end_qpc=w.end,
                                jit=dict(tick=t+1), auxiliary_jit=dict(tick=t+2),
                                load=dict(tick=t+8), auxiliary_load=dict(tick=t+9)))
        samples.append(dict(ordinal=serial*10, tick=w.begin+50, tid=20, leaf_pc=0x20018))
    main = SimpleNamespace(samples=samples, start=10, end=6800)
    rows, _ = associate_samples(control, main, generations, [])
    result = dict(method_generations=generations, status="matched", matching_observer_reads=12, samples=rows,
                  arithmetic_etl=signed, unload_issues=[])
    result["thread_reuse_pairs"] = thread_pairs(result, signed)

    def join(profile=events, origin=source, settings=control, managed=result):
        report = aw.analyze(profile, origin, native, require_code=True)
        report.update(source_clock=origin["clock"], etl_sha256="2"*64,
                      reader_sha256="3"*64, tracerpt_sha256="4"*64)
        return compare_profile(settings, managed, private, profile, report, checkpoints)

    complete = join()
    assert complete["status"] == "matched" and not complete["gaps"]
    assert complete["matching_arithmetic_events"] == 36
    assert complete["signed_reused_starts"] == len(complete["matched_profile_pairs"]) == 5
    assert complete["profile_actor_bounds"]["thread_end_qpc"] == 7000
    for i, pair in enumerate(complete["matched_profile_pairs"], 1):
        for serial, p in ((i, pair["before"]), (i+1, pair["after"])):
            assert p["method_generation"] == serial-1 and p["cpu_profile_ordinal"] == serial
            assert p["eventpipe_ordinal"] == serial*10 and p["jit_code_sha256"] == f"{serial:02x}"*32
            assert (p["cpu_method_offset"], p["eventpipe_method_offset"]) == (16, 24)
            assert p["cpu_sample_qpc"]-p["eventpipe_qpc"] == 30
    assert not complete["merged_etl_signed"] and not complete["producer_authenticated"]

    def withheld(doc, gap):
        assert doc["status"] == "partial" and doc["gaps"][gap] and not doc["matched_profile_pairs"]
        assert doc["signed_reused_starts"] == 5

    for key, tick in (("launch_qpc", 1), ("supervisor_ready_qpc", 2), ("session_start_qpc", 2),
                      ("stopped_qpc", 7000), ("exit_observed_qpc", 7001)):
        withheld(join(settings=dict(control, **{key: tick})), "unconfirmed_profile_lifetimes")
    changed = deepcopy(events)
    changed.threads[20].insert(1, (3, 3, 1, 10))
    assert actor_bounds(dict(control, supervisor_ready_qpc=4), changed) is None
    changed = deepcopy(events)
    changed.processes[10].append((702, 7002, 1, 10))
    withheld(join(changed), "unconfirmed_profile_lifetimes")
    changed.processes[10][-1] = (702, 7003, 1, 10)
    assert join(changed)["status"] == "matched"
    for key in ("processes", "threads"):
        changed = deepcopy(events)
        points = next(iter(getattr(changed, key).values()))
        points.insert(1, (550, 5500, 1, 10))
        withheld(join(changed), "unconfirmed_profile_lifetimes")
    for bad, gap in ((dict(source, loss_marker_records=1), "incomplete_source"),
                     (dict(source, unsupported_profile_records=1), "unsupported_records"),
                     (dict(source, clock=dict(source["clock"], kind="system")), "clock_unqualified")):
        withheld(join(origin=bad), gap)
    withheld(join(managed=dict(result, status="partial", unload_issues=["recording_loss"])),
             "unresolved_signed_observations")
    changed = deepcopy(events)
    del changed.code_reads[5, 2]
    withheld(join(changed), "incomplete_common_events")
    changed = deepcopy(events)
    changed.samples[2] = replace(changed.samples[2], ip=0x20050)
    partial = join(changed)
    assert partial["status"] == "partial" and partial["gaps"]["missing_scheduled_sample"] == 2
    assert len(partial["matched_profile_pairs"]) == 3
    missing = deepcopy(result)
    missing["samples"] = rows[1:]
    missing["thread_reuse_pairs"] = thread_pairs(missing, signed)
    partial = join(managed=missing)
    assert partial["status"] == "partial" and partial["gaps"]["missing_sampled_digest_change"] == 1
    assert len(partial["matched_profile_pairs"]) == 4
    changed = deepcopy(events)
    changed.methods[1][0] = replace(changed.methods[1][0], tick=1003)
    shifted = join(changed)
    assert shifted["status"] == "matched" and shifted["profile_clock_checked"]
    assert shifted["shifted_event_timestamps"] == 1 and shifted["max_event_delta_qpc"] == 3
    changed.code_reads[1, 2] = replace(changed.code_reads[1, 2], tick=1545)
    reject(lambda: join(changed))
    for delta in (dict(tick=996), dict(tick=1008), dict(properties=(1, (("MethodILSize", "2"),)))):
        changed = deepcopy(events)
        changed.methods[1][0] = replace(changed.methods[1][0], **delta)
        reject(lambda: join(changed))
    for delta in (dict(tick=1020), dict(tid=21), dict(leaf_pc=0x2003c), dict(method_generation=2)):
        changed = deepcopy(result)
        changed["samples"][0].update(delta)
        reject(lambda: join(managed=changed))
    reject(lambda: join(settings=dict(control, qpc_frequency=999)))
    print("Controlled CPU and thread samples: 5/5 joined, 3/5 and 4/5 partial, conflict and loss controls passed")


def replay(args, expected):
    run = subprocess.run([sys.executable, "-B", arithmetic["CLI"], *args], capture_output=True, timeout=180)
    assert run.returncode == int(expected != "matched") and not run.stderr, run.stderr[:120]
    doc = json.loads(run.stdout)
    assert doc["schema"] == "kn.managed_sample_replay.v8" and doc["status"] == expected, doc.get("stage")
    if expected == "unavailable":
        assert set(doc) == {"schema", "stage", "status"}
    return doc


def profile_args(path):
    return ["--merged-etl", path, "--merged-etl-sha256", pin(path.read_bytes())]


def faults(root, args, etl, other, run_id):
    flags = profile_args(etl)
    for tail in (flags[:2], flags[2:], flags+flags, flags[:-1]+["0"*64], profile_args(other),
                 profile_args(etl.parent / "arithmetic.etl")):
        replay(args+tail, "unavailable")
    # A new pin for a copy still cannot supply the second source.
    alias = root / "copy.etl"
    alias.write_bytes((etl.parent / "arithmetic.etl").read_bytes())
    replay(args+profile_args(alias), "unavailable")
    collision = args.copy()
    collision[args.index("--challenge")+1] = "4"*64
    assert replay(collision+flags, "unavailable")["stage"] == "comparison"
    replay([*args[:args.index("--arithmetic")], *flags], "unavailable")

    blob = etl.read_bytes()
    first = uuid.UUID(hex=run_id).bytes_le+struct.pack("<I", 1)
    marker = b"KAW2"+first
    code = b"KAC1"+first
    assert blob.count(marker) == 1 and blob.count(code) == 2
    changed = bytearray(blob)
    calls = blob.index(marker)+56
    struct.pack_into("<q", changed, calls, struct.unpack_from("<q", blob, calls)[0]+1)
    variants = [changed]
    changed = bytearray(blob)
    for offset in (blob.index(code), blob.rindex(code)):
        changed[offset+136] ^= 1
    variants.append(changed)
    for variant in variants:
        alias.write_bytes(variant)
        # The unsigned file remains locally consistent, even with a new digest
        # on both sides. Only the comparison against the signed file rejects it.
        cli = SimpleNamespace(etl=alias, sha256=pin(variant), run_id=run_id, require_code=True,
                              exe=args[args.index("--exe")+1], exe_sha256=args[args.index("--exe-sha256")+1])
        alone = windows["CHECK"]["inspect"](cli)
        assert len(alone["arithmetic_windows"]) == 6 and alone["recorded_code_reads"] == 12
        assert "window_hash_changed" not in alone["gaps"]
        assert replay(args+profile_args(alias), "unavailable")["stage"] == "comparison"


def live(root, app, exe, merge):
    key = Ed25519PrivateKey.generate()
    pem = root / "test.pem"
    pem.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    policy = ["--collector-sha256", pin(app.read_bytes()), "--supervisor-key-sha256", pin(key.public_key().public_bytes_raw()),
              "--exe", exe, "--exe-sha256", pin(exe.read_bytes())]
    base = ["capture", "--track-arithmetic", "--collector", app, "--signing-key", pem, "--output"]
    runs, counts = [], Counter()
    for i in range(3):
        folder = root / f"run{i}"
        pins = policy+["--challenge", secrets.token_hex(32)]
        signed, baseline = arithmetic["invoke"]([*base, folder, *pins], "matched", "partial")
        etl = folder / "rewrapped.etl"
        inputs = (ctypes.c_wchar_p*1)(str(folder / "arithmetic.etl"))
        assert merge(str(etl), inputs, 1, 0) == 0
        args = arithmetic["replay"](folder, pins)
        doc = replay(args+profile_args(etl), "partial")
        assert doc["managed_status"] == signed["status"] and doc["arithmetic_etl"] == signed["arithmetic_etl"]
        assert doc["supervisor_signature_verified"] and doc["samples"] == signed["samples"]
        assert not doc["execution_independently_verified"] and not doc["sample_time_bytes_verified"]
        assert doc["verified_level"] == "unqualified" and not doc["cpu_sample"]
        profile, comparison = doc["merged_etl"], doc["merged_profile"]
        assert profile["etl_sha256"] == pin(etl.read_bytes()) != signed["arithmetic_etl"]["etl_sha256"]
        assert not profile["recorded_samples"] and profile["recorded_code_reads"] == 12
        assert not comparison["merged_etl_signed"] and not comparison["producer_authenticated"]
        assert comparison["status"] == "partial" and comparison["matching_arithmetic_events"] == 36
        assert comparison["profile_clock_checked"] and not comparison["shifted_event_timestamps"]
        assert comparison["max_event_delta_qpc"] == 0
        assert comparison["gaps"]["no_cpu_samples"] and comparison["gaps"]["unconfirmed_profile_lifetimes"]
        assert comparison["signed_reused_starts"] == signed["arithmetic_etl"]["observed_reused_starts"]
        assert not comparison["matched_profile_pairs"] and comparison["profile_actor_bounds"] is None
        shifted = sum(a["window_marker_record"] != b["window_marker_record"] for a, b in
                      zip(profile["arithmetic_windows"], doc["arithmetic_etl"]["arithmetic_windows"], strict=True))
        assert shifted and arithmetic["invoke"](args, signed["status"])[1] == baseline
        assert replay(args+profile_args(etl), "partial") == doc
        counts.update(runs=1, matched=int(signed["status"] == "matched"), events=36, shifted_windows=shifted,
                      reused=comparison["signed_reused_starts"])
        runs.append((args, etl, profile["run_id"]))
    assert counts["matched"]
    print("Signed Windows runs with a separately saved copy and no CPU samples:", dict(counts))
    faults(root, runs[0][0], runs[0][1], runs[1][1], runs[0][2])
    print("Replayed v7 and v8 with the same inputs, rejected unexpected inputs, foreign run and repinned changes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("collector", "exe", "merge-dll"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--merge-dll-sha256", required=True)
    args = parser.parse_args()
    controls()
    dll = args.merge_dll.resolve(strict=True)
    with WindowsFiles().hold(dll) as stream, tempfile.TemporaryDirectory(prefix="kn-managed-profile-") as scratch:
        if file_hash(stream) != args.merge_dll_sha256.lower():
            raise ValueError("unexpected merge library")
        merge = ctypes.WinDLL(str(dll)).CreateMergedTraceFile
        merge.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_wchar_p), ctypes.c_int, ctypes.c_uint32]
        merge.restype = ctypes.c_uint32
        live(Path(scratch), args.collector.resolve(strict=True), args.exe.resolve(strict=True), merge)
