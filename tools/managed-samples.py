"""Capture a private managed workload or replay its NetTrace and observer receipt."""
import argparse
from contextlib import ExitStack
import ctypes
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from typing import Callable, NamedTuple

from etl_reader_process import WindowsFiles, check_running_image, clock_reader, file_hash, own_reader_lifetime
import managed_sample_supervision as supervision
import managed_sample_arithmetic as arithmetic
from managed_sample_profile import PROFILE_RESULT
import managed_sample_reuse as reuse
import managed_sample_unload as unload
import managed_sample_versions as versions
from managed_sample_trace import MAX_TRACE, analyze, positive
from owned_module_benchmark import check, encoded, fields, publish_new, sha
from saved_etl_comparison import MAX_ETL, digest, local_path, outputs_safe, write_result


MAX_REPORT = 128 << 10
SCHEMA = "kn.managed_sample_run.v1"
RESULT = "kn.managed_sample_replay.v1"
CODE_SCHEMA = "kn.managed_sample_run.v2"
CODE_RESULT = "kn.managed_sample_replay.v2"
FRAME = struct.Struct("<4sI")


class Track(NamedTuple):
    magic: bytes
    limit: int
    run: str
    result: str
    analyze: Callable


TRACKS = {
    "versions": Track(b"KNE3", versions.MAX_BUNDLE, versions.RUN, versions.RESULT, versions.analyze_versions),
    "reuse": Track(b"KNE4", reuse.MAX_BUNDLE, reuse.RUN, reuse.RESULT, reuse.analyze_reuse),
    "unload": Track(b"KNE5", unload.MAX_BUNDLE, unload.RUN, unload.RESULT, unload.analyze_unload),
    "arithmetic": Track(b"KNE6", arithmetic.MAX_BUNDLE, arithmetic.RUN, arithmetic.RESULT, arithmetic.analyze_arithmetic),
}


def parse(data):
    def unique(pairs):
        obj = dict(pairs)
        check(len(obj) == len(pairs), "duplicate field")
        return obj

    check(0 < len(data) <= MAX_REPORT, "receipt size")
    return json.loads(data.decode("ascii"), object_pairs_hook=unique)


def capture(files, image, exe, folder, pin, failure, verify_code, trust, track):
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    tick = clock_reader(api, "QueryPerformanceCounter", True)
    frequency = clock_reader(api, "QueryPerformanceFrequency", True)()
    own_reader_lifetime()
    failure["stage"] = "collector_start"
    begin = tick()
    live = None
    etl = None
    with tempfile.TemporaryDirectory(prefix="worker-", dir=folder) as work:
        command = f"--collect-{track}" if track else "--collect-code" if verify_code else "--collect"
        if trust:
            command += "-supervised"
        with ExitStack() as handles, subprocess.Popen(
                [exe, command], executable=exe, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as child:
            failure["stage"] = "collector_identity"
            try:
                check_running_image(files, child, image)
                original = files.process_identity(child.pid, process_handle=int(child._handle))
                check(original is not None, "collector identity unavailable")
                reply = None
                if trust:
                    failure["stage"] = "supervisor_gate"
                    observer = supervision.TargetObservation(files, tick)
                    reply = observer.bind(handles, child, image, trust["supervisor_challenge"])
                failure["stage"] = "collector_exit"
                data, error = child.communicate(input=reply, timeout=90)
                if child.returncode or error:
                    if error.strip() in (b"target_launch", b"target_identity", b"session_start", b"recording",
                                         b"session_drain", b"target_exit", b"traceevent", b"transfer", b"jit_prepare",
                                         b"jit_method", b"code_begin", b"code_checkpoint", b"code_end", b"supervisor_gate",
                                         b"version_session", b"version_work", b"version_drain", b"version_loads",
                                         b"version_reads", b"code_commitment", b"reuse_start", b"reuse_session",
                                         b"reuse_load", b"reuse_read", b"reuse_run", b"reuse_unload", b"reuse_drain",
                                         b"reuse_query", b"unload_start", b"unload_session", b"unload_load",
                                         b"unload_read", b"unload_run", b"unload_unload", b"unload_drain", b"unload_query",
                                         b"arithmetic_start", b"arithmetic_session", b"arithmetic_load", b"arithmetic_read",
                                         b"arithmetic_run", b"arithmetic_unload", b"arithmetic_drain", b"arithmetic_query",
                                         b"arithmetic_etl"):
                        failure["stage"] = error.strip().decode("ascii")
                    raise ValueError("collector failed")
                final = files.final_process_times(child)
                end = tick()
                check(final["win32"] == 0 and final["created_100ns"] == original["process_created"] and
                      file_hash(image) == pin, "collector changed")
                if trust:
                    failure["stage"] = "supervisor_exit"
                    live = observer.finish()
                if track == "arithmetic":
                    failure["stage"] = "arithmetic_etl"
                    with files.hold(Path(work) / "arithmetic.etl") as stream:
                        etl = stream.read(arithmetic.MAX_ETL + 1)
                        check(0 < len(etl) <= arithmetic.MAX_ETL, "arithmetic ETL size")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=10)
    failure["stage"] = "transfer"
    magic, size = FRAME.unpack_from(data)
    check(magic == (TRACKS[track].magic if track else b"KNE2" if verify_code else b"KNE1") and 0 < size <= MAX_TRACE and
          len(data) > FRAME.size + size, "collector frame")
    raw = data[FRAME.size:FRAME.size + size]
    tail = data[FRAME.size + size:]
    jit_trace = None
    if verify_code:
        size, = struct.unpack_from("<I", tail)
        check(0 < size <= (TRACKS[track].limit if track else MAX_TRACE) and len(tail) > 4 + size, "JIT frame")
        jit_trace, tail = tail[4:4+size], tail[4+size:]
    controller = parse(tail)
    receipt = dict(schema=TRACKS[track].run if track else CODE_SCHEMA if verify_code else SCHEMA,
                   collector_sha256=pin, collector_pid=child.pid,
                   collector_created=int(final["created_100ns"]), collector_exited=int(final["exited_100ns"]),
                   collector_begin_qpc=begin, collector_end_qpc=end, qpc_frequency=frequency, controller=controller)
    return raw, receipt, jit_trace, live, etl


def compare(raw, receipt, jit_trace, trust, track, reader=None, profile=None):
    fields(receipt, "schema collector_sha256 collector_pid collector_created collector_exited collector_begin_qpc "
           "collector_end_qpc qpc_frequency controller", "collector receipt")
    expected = TRACKS[track].run if track else CODE_SCHEMA if jit_trace is not None else SCHEMA
    check(receipt["schema"] == expected, "invalid collector receipt")
    control = receipt["controller"]
    if track:
        check(trust and jit_trace, "signed archive required")
        extra = (reader, profile) if track == "arithmetic" else ()
        evidence = TRACKS[track].analyze(raw, control, jit_trace, trust["supervisor_challenge"], *extra)
    else:
        evidence = analyze(raw, control, jit_trace, trust["supervisor_challenge"] if trust else None)
    check(positive(receipt["collector_pid"]) == control["collector_pid"] and
          positive(receipt["qpc_frequency"]) == control["qpc_frequency"] and
          positive(receipt["collector_created"]) <= control["process_created"] <= control["process_exited"] <=
          positive(receipt["collector_exited"]) and
          positive(receipt["collector_begin_qpc"]) <= control["launch_qpc"] <= control["exit_observed_qpc"] <=
          positive(receipt["collector_end_qpc"]), "collector bounds")
    return evidence


def replay(raw, report, jit_trace=None, trust=None, track=None, reader=None, merged=None):
    receipt = parse(report)
    check(encoded(receipt) == report, "noncanonical receipt")
    schema = CODE_RESULT if jit_trace is not None else RESULT
    if trust:
        receipt, live = supervision.open_signed(receipt, trust, track)
        schema = TRACKS[track].result if track else supervision.RESULT
    profile = None
    if merged is not None:
        check(track == "arithmetic" and trust, "signed arithmetic replay required")
        profile = merged, live["supervisor_ready_qpc"]
        schema = PROFILE_RESULT
    evidence = compare(raw, receipt, jit_trace, trust, track, reader, profile)
    if trust:
        supervision.check_lifetime(receipt, live)
        evidence.update(supervisor_signature_verified=True, collector_launch_verified=True,
                        target_lifetime_verified=True, runtime_attested=False,
                        supervisor_key_sha256=trust["supervisor_key_sha256"],
                        supervisor_challenge=trust["supervisor_challenge"],
                        supervisor_ready_qpc=live["supervisor_ready_qpc"], supervisor_end_qpc=live["supervisor_end_qpc"])
    control = receipt["controller"]
    return dict(schema=schema,
                nettrace_sha256=sha(raw), managed_receipt_sha256=sha(report),
                collector_sha256=digest(receipt["collector_sha256"]), collector_pid=control["collector_pid"],
                collector_created=receipt["collector_created"], collector_exited=receipt["collector_exited"],
                target_pid=control["target_pid"], target_tid=control["target_tid"], qpc_frequency=control["qpc_frequency"],
                target_process_created=control["process_created"], target_process_exited=control["process_exited"],
                target_thread_created=control["thread_created"], target_thread_exited=control["thread_exited"],
                marker_limits=control["marker_limits"], **evidence)


def read_held(stack, files, path, limit, pin):
    stream = stack.enter_context(files.hold(path))
    check(outputs_safe([], stream) and 0 < os.fstat(stream.fileno()).st_size <= limit, "invalid file")
    raw = stream.read(limit + 1)
    check(0 < len(raw) <= limit and sha(raw) == pin, "pin mismatch")
    return stream, raw


def execute(args, failure, track):
    files = WindowsFiles()
    held = set()
    reader = merged = None
    with_etl = track == "arithmetic"
    extra = (args.exe, args.exe_sha256) + ((args.etl, args.etl_sha256) if args.mode == "replay" else ())
    check(all(extra) if with_etl else all(value is None for value in extra), "wrong arithmetic ETL inputs")
    verify_code = bool(track) or (args.verify_code if args.mode == "capture" else
                                  args.jit_trace is not None or args.jit_sha256 is not None)
    trust = None
    if track or failure["schema"] == supervision.RESULT:
        trust = supervision.policy(args.collector_sha256, args.supervisor_key_sha256, args.challenge)
    jit_trace = None
    with ExitStack() as stack:
        if with_etl:
            # Refuse an unapproved reader before starting the managed process.
            native = local_path(args.exe)
            files.parents(stack, native.parent, held)
            image_reader = stack.enter_context(files.hold(native))
            check(0 < os.fstat(image_reader.fileno()).st_size <= 256 << 20 and
                  file_hash(image_reader) == digest(args.exe_sha256.lower()), "ETL reader mismatch")
        if args.mode == "capture":
            exe, folder = local_path(args.collector), local_path(args.output)
            pin = digest(args.collector_sha256.lower())
            check(exe.name.lower() == "managedsamples.exe", "unexpected collector")
            files.parents(stack, exe.parent, held)
            image = stack.enter_context(files.hold(exe))
            check(0 < os.fstat(image.fileno()).st_size <= 64 << 20 and file_hash(image) == pin, "collector mismatch")
            if trust:
                failure["stage"] = "signing_key"
                check(args.signing_key, "missing signing key")
                key_path = local_path(args.signing_key)
                files.parents(stack, key_path.parent, held)
                with files.hold(key_path) as stream:
                    key = supervision.load_key(stream, trust)
            failure["stage"] = "output_directory"
            files.parents(stack, folder.parent, held)
            folder.mkdir()
            files.parents(stack, folder, held)
            raw, run, jit_trace, live, etl = capture(files, image, exe, folder, pin, failure, verify_code, trust, track)
            failure["stage"] = "publication"
            trace, receipt = folder / "capture.nettrace", folder / "controller.knmanaged"
            trace_pin = publish_new(trace, lambda stream: stream.write(raw))
            check(trace_pin == sha(raw), "trace publication")
            if verify_code:
                jit = folder / (f"{track}.knmanaged" if track else "jit.nettrace")
                jit_pin = publish_new(jit, lambda stream: stream.write(jit_trace))
                check(jit_pin == sha(jit_trace), "preparation publication")
            if with_etl:
                source_etl = folder / "arithmetic.etl"
                etl_pin = publish_new(source_etl, lambda stream: stream.write(etl))
                check(etl_pin == sha(etl), "ETL publication")
        else:
            trace, receipt = local_path(args.trace), local_path(args.receipt)
            trace_pin, report_pin = digest(args.sha256.lower()), digest(args.receipt_sha256.lower())
            for path in (trace, receipt):
                files.parents(stack, path.parent, held)
            if verify_code:
                if track:
                    check(args.jit_trace is None and args.jit_sha256 is None, "conflicting JIT inputs")
                    path, pin = getattr(args, track), getattr(args, track + "_sha256")
                    check(path and pin, "missing archive input")
                    jit, jit_pin = local_path(path), digest(pin.lower())
                else:
                    check(args.jit_trace and args.jit_sha256, "missing preparation input")
                    jit, jit_pin = local_path(args.jit_trace), digest(args.jit_sha256.lower())
                files.parents(stack, jit.parent, held)
            if with_etl:
                source_etl, etl_pin = local_path(args.etl), digest(args.etl_sha256.lower())
                files.parents(stack, source_etl.parent, held)
        if with_etl:
            failure["stage"] = "arithmetic_etl"
            etl_stream, _ = read_held(stack, files, source_etl, arithmetic.MAX_ETL, etl_pin)
            reader = arithmetic.read_etl(source_etl, etl_pin, str(native), args.exe_sha256)
            if args.mode == "replay" and args.merged_etl is not None:
                failure["stage"] = "merged_etl"
                path, merged_pin = local_path(args.merged_etl), digest(args.merged_etl_sha256.lower())
                check(merged_pin != etl_pin, "expected a separate merged ETL")
                files.parents(stack, path.parent, held)
                profile = stack.enter_context(files.hold(path))
                check(outputs_safe([], profile) and 0 < os.fstat(profile.fileno()).st_size <= MAX_ETL and
                      file_hash(profile) == merged_pin, "merged ETL mismatch")
                merged = arithmetic.read_etl(path, merged_pin, str(native), args.exe_sha256)
        source, raw = read_held(stack, files, trace, MAX_TRACE, trace_pin)
        if verify_code:
            preparation, jit_trace = read_held(stack, files, jit, TRACKS[track].limit if track else MAX_TRACE, jit_pin)
        if args.mode == "capture":
            if trust:
                failure["stage"] = "supervisor_comparison"
                compare(raw, run, jit_trace, trust, track, reader)
                report = supervision.seal(run, live, trust, key, track)
                failure["stage"] = "publication"
            else:
                report = encoded(run)
            report_pin = publish_new(receipt, lambda stream: stream.write(report))
            check(report_pin == sha(report), "receipt publication")
        observed, report = read_held(stack, files, receipt, MAX_REPORT, report_pin)
        failure["stage"] = "comparison"
        result = replay(raw, report, jit_trace, trust, track, reader, merged)
        if merged is not None:
            check(file_hash(profile) == merged_pin, "merged ETL changed")
        if with_etl:
            check(file_hash(etl_stream) == etl_pin, "arithmetic ETL changed")
        if verify_code:
            check(file_hash(preparation) == jit_pin, "preparation changed")
        check(file_hash(source) == trace_pin and file_hash(observed) == report_pin, "input changed")
        return write_result(encoded(result)) or (0 if result["status"] == "matched" else 1)


def main():
    # Never append even a usage error to a capture retained on a prior attempt.
    if any(s is not None and stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr)):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    record = modes.add_parser("capture", allow_abbrev=False)
    record.add_argument("--collector", required=True)
    record.add_argument("--collector-sha256", required=True)
    record.add_argument("--output", required=True, help="New directory under an existing private directory")
    code_mode = record.add_mutually_exclusive_group()
    code_mode.add_argument("--verify-code", action="store_true", help="Compare the owned method across three work intervals")
    code_mode.add_argument("--track-versions", action="store_true", help="Compare signed JIT versions of the owned method")
    code_mode.add_argument("--track-reuse", action="store_true", help="Verify signed collectible module lifetimes and address reuse")
    code_mode.add_argument("--track-unload", action="store_true", help="Compare sampled methods across individual dynamic method unloads")
    code_mode.add_argument("--track-arithmetic", action="store_true", help="Cross-check six calculations in EventPipe and ETW")
    record.add_argument("--signing-key", help="Local Ed25519 private PEM for a supervised launch")
    saved = modes.add_parser("replay", allow_abbrev=False)
    for flag in ("--trace", "--sha256", "--receipt", "--receipt-sha256"):
        saved.add_argument(flag, required=True)
    saved.add_argument("--jit-trace", help="Required with --jit-sha256 for a code comparison")
    saved.add_argument("--jit-sha256")
    saved.add_argument("--versions", help="Five JIT sessions for a signed version comparison")
    saved.add_argument("--versions-sha256")
    saved.add_argument("--reuse", help="Eight load and retirement sessions for a signed address reuse comparison")
    saved.add_argument("--reuse-sha256")
    saved.add_argument("--unload", help="Eight JIT and unload sessions for a signed dynamic method comparison")
    saved.add_argument("--unload-sha256")
    saved.add_argument("--arithmetic", help="Twelve JIT and unload sessions for the six arithmetic methods")
    saved.add_argument("--arithmetic-sha256")
    saved.add_argument("--etl", help="Private arithmetic ETL from this signed run")
    saved.add_argument("--etl-sha256")
    saved.add_argument("--merged-etl", help="Separate saved CPU and CLR profile for this signed arithmetic run")
    saved.add_argument("--merged-etl-sha256")
    saved.add_argument("--collector-sha256", help="Preapproved collector pin for supervised replay")
    for mode in (record, saved):
        mode.add_argument("--exe", help="Native ETL reader for arithmetic mode")
        mode.add_argument("--exe-sha256")
        mode.add_argument("--supervisor-key-sha256", help="SHA-256 of the approved raw Ed25519 public key")
        mode.add_argument("--challenge", help="Nonzero 32-byte supervisor challenge in hexadecimal")
    args = parser.parse_args()
    code = args.verify_code if args.mode == "capture" else args.jit_trace is not None or args.jit_sha256 is not None
    required = (args.signing_key if args.mode == "capture" else args.collector_sha256,
                args.supervisor_key_sha256, args.challenge)
    tracks = [name for name in TRACKS if (getattr(args, "track_" + name) if args.mode == "capture" else
              getattr(args, name) is not None or getattr(args, name + "_sha256") is not None)]
    # Conflicting inputs still have a versioned failure response.
    track = "arithmetic" if "arithmetic" in tracks else tracks[0] if tracks else None
    schema = TRACKS[track].result if track else supervision.RESULT if any(v is not None for v in required) else (
        CODE_RESULT if code else RESULT)
    profile = args.mode == "replay" and (args.merged_etl is not None or args.merged_etl_sha256 is not None)
    failure = dict(schema=PROFILE_RESULT if profile else schema, status="unavailable", stage="inputs")
    try:
        if profile:
            check(track == "arithmetic" and args.merged_etl and args.merged_etl_sha256, "missing profile inputs")
        check(len(tracks) <= 1, "conflicting archive inputs")
        if track == "arithmetic":
            flags = [arg.partition("=")[0] for arg in sys.argv[2:] if arg.startswith("--")]
            check(len(set(flags)) == len(flags), "repeated option")
        return execute(args, failure, track)
    except (OSError, ValueError, OverflowError, TypeError, KeyError, AttributeError, IndexError, ET.ParseError,
            RecursionError, ImportError, struct.error,
            subprocess.SubprocessError):
        return write_result(encoded(failure)) or 1


if __name__ == "__main__":
    raise SystemExit(main())
