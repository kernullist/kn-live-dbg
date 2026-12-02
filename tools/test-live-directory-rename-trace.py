"""Check a real rename trace against an independent typed Windows ETW consumer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from owned_module_benchmark import encoded, sha
from io_rename_trace_evidence import context, source_names
from saved_etl_comparison import outputs_safe


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def run(arguments, codes=(0,)):
    p = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=220)
    require(p.returncode in codes, "unexpected child exit " + str(p.returncode))
    return p.stdout


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_typed(typed, etl, note, ctx, index, report):
    raw = run([typed, etl, "--rename-threads", str(ctx["issuer"]["tid"]), str(note["actor_tid"])])
    rows = [json.loads(line) for line in raw.splitlines()]
    native = {(r["event"]["opcode"], int(r["event"]["raw_timestamp"]), r["event"]["issuing_tid"],
               r["event"]["payload_sha256"], r["open_path_sha256"]) for r in index["records"]}
    decoded = {(r["op"], r["tick"], r["tid"], r["digest"], r["name"]) for r in rows if r["op"] in (64, 77)}
    print("native file records", len(native), "typed file records", len(decoded),
          "shared records", len(native & decoded), flush=True)
    require(native == decoded and len(native) == len(index["records"]), "independent directory record disagreement")
    wake = report["kernel_wait"] or {}
    span = wake.get("span")
    if span:
        out, ready = int(span["qpc"][0])-1, int(span["qpc"][1])+1
        tid = ctx["issuer"]["tid"]
        require(sum(r["op"] == 36 and r["tick"] == out and r["oldTid"] == tid and r["state"] == 5 for r in rows) == 1,
                "independent switch-out mismatch")
        require(sum(r["op"] == 50 and r["tick"] == ready and r["tid"] == tid for r in rows) == 1,
                "independent ready mismatch")
        require(sum(r["op"] == 36 and r["tick"] == int(span["dispatch_qpc"]) and r["newTid"] == tid for r in rows) == 1,
                "independent dispatch mismatch")
    return len(decoded)


def trial(base, slot, exe, typed, denied):
    folder = base/("trace-"+str(slot))
    output = base/("report-"+str(slot)+".json")
    cli = [sys.executable, "-I", "-B", HERE/"measure-directory-rename-trace.py"]
    shared = ["--directory", folder, "--exe", exe, "--exe-sha256", pin(exe)]
    receipt = json.loads(run([*cli, "capture", *shared, "--slot", str(slot), "--wait-ms", "1600"], (1,) if denied else (0, 1)))
    note_path = folder/"session.json"
    note = json.loads(note_path.read_bytes())
    print("slot", slot, "start Win32", note["start_win32"], "final query Win32",
          (note["cleanup"] or {}).get("final_query_win32"), "rename", receipt["rename_relation"], flush=True)
    require(pin(note_path) == receipt["session_sha256"] and receipt["rename_relation"] == "matched_rename", "rename source incomplete")
    query = [*cli, "replay", *shared, "--session-sha256", receipt["session_sha256"]]
    wrote = json.loads(run([*query, "--output", output], (0, 1)))
    report = json.loads(output.read_bytes())
    require(wrote["report_sha256"] == pin(output) and report["request_generation"] == slot, "wrong original report")
    checked = json.loads(run([*query, "--check-report", wrote["report_sha256"]], (0, 1)))
    require(checked["status"] == "matched" and report["kernel_signaling_thread"] is None and report["kernel_dispatcher_object"] is None,
            "replay or unsupported kernel identity")
    cleanup = json.loads(run([*cli, "cleanup", "--directory", folder, "--owner-sha256", receipt["owner_sha256"]]))
    require(cleanup["query_win32"] == 4201 and cleanup["cleanup"] is None, "live session remains")
    require(not list(folder.glob("begin-*")) and not list(folder.glob("end-*")) and not list(folder.glob(".kn-rename-*")), "fixture residue")
    if denied:
        require(note["start_win32"] == 5 and report["relation"] == "kernel_trace_unavailable" and not list(folder.glob("*.etl")),
                "unqualified denied capture")
        return folder, report
    require(receipt["status"] == "captured", "kernel session or workload incomplete")
    etl = folder/("scheduler-"+note["session_id"]+".etl")
    require(pin(etl) == note["etl_sha256"] and note["cleanup"]["events_lost"] == note["cleanup"]["file_buffers_lost"] == 0,
            "trace digest or loss")
    pkg = json.loads((folder/"rename.json").read_bytes())
    _, ctx = context(pkg, note["capture_sha256"])
    index = json.loads(run([exe, "--etl-file-lifetime", etl, "--sha256", note["etl_sha256"], "--directory-threads",
                            str(ctx["issuer"]["tid"]), str(note["actor_tid"])], (0, 1)))
    print("slot", slot, "buffers", note["cleanup"]["buffers_written"], "index", index["source_status"],
          "unplaced", index["unplaced_records"], "issuer notifications", sum(r["event"]["opcode"] == 77 for r in index["records"]),
          "run", report["run_relation"], "wait", (report["kernel_wait"] or {}).get("status"),
          "packet", (report["kernel_request"] or {}).get("status"), flush=True)
    for key in ("open_marker", "close_marker"):
        marker = note[key]
        names = source_names(marker["names"])
        hits = [r for r in index["records"] if r["open_path_sha256"] in {d for _, d in names.values()}]
        print(key, "path matches", len(hits), "inside clock", sum(int(marker["before_qpc"]) <= int(r["event"]["raw_timestamp"]) <=
              int(marker["after_qpc"]) for r in hits), flush=True)
    for item in report["directory_readers"]:
        print("directory lifetime", item["lifetime"], "packet", item["packet"], "open", item["open_packet"],
              "boundaries", item["boundaries"], "path", item["open_path"], "unplaced", item["unplaced_packets"],
              "opaque", item["opaque_records"], flush=True)
    check_typed(typed, etl, note, ctx, index, report)
    require(report["run_relation"] == "same_run" and report["kernel_wait"]["status"] == "waiting_ready_dispatched", "same-run scheduler evidence")
    require(report["kernel_request"]["status"] == "completed_directory_notification", "same-run packet evidence")
    end = report["kernel_request"]["packet"]["completion"]
    typed_life = [json.loads(row) for row in run([typed, etl, "--file-lifetime",
                  "77@"+report["kernel_request"]["packet"]["issue"]["raw_timestamp"]]).splitlines()]
    require(any(r.get("opcode") == 76 and r.get("raw_timestamp") == end["raw_timestamp"] and r.get("ntstatus") == 0 and
                r.get("payload_sha256") == end["payload_sha256"] for r in typed_life), "independent terminal packet mismatch")
    return folder, report


def cross_run(base, trials, exe):
    first, second = [folder for folder, _ in trials]
    note = json.loads((first/"session.json").read_bytes())
    foreign = json.loads((second/"session.json").read_bytes())
    mixed = base/"mixed"
    mixed.mkdir()
    for path in [first/"owner.json", first/("scheduler-"+note["session_id"]+".etl"), second/"rename.json"]:
        os.link(path, mixed/path.name)
    note.update(capture_sha256=foreign["capture_sha256"], actor_pid=foreign["actor_pid"], actor_tid=foreign["actor_tid"],
                directory_names=foreign["directory_names"], close_marker=foreign["close_marker"])
    data = encoded(note)
    (mixed/"session.json").write_bytes(data)
    report_path = base/"mixed-report.json"
    command = [sys.executable, "-I", "-B", HERE/"measure-directory-rename-trace.py", "replay", "--exe", exe,
               "--exe-sha256", pin(exe), "--directory", mixed, "--session-sha256", sha(data), "--output", report_path]
    run(command, (1,))
    report = json.loads(report_path.read_bytes())
    require(report["run_relation"] != "same_run" and report["kernel_request"] is None and report["kernel_wait"] is None,
            "kernel evidence accepted from another run")


def historical(exe, typed, path):
    expected = "b4cf77219bacbe8b7ed9467e2b499962cc679373cf141eaae8c25c23bdc7fb23"
    require(pin(path) == expected, "unexpected historical input")
    command = [exe, "--etl-file-lifetime", path, "--sha256", expected, "--directory-threads", "15808", "15808"]
    index = json.loads(run(command))
    require(index["matching_records"] == 7 and index["unplaced_records"] == 0 and index["source_status"] == "read",
            "historical directory coverage")
    events = [r["event"] for r in index["records"] if r["event"]["opcode"] == 77]
    require(len(events) == 5 and any(r["record_ordinal"] == 549878 for r in events), "historical notifications")
    n = check_typed(typed, path, {"actor_tid":15808}, {"issuer":{"tid":15808}}, index, {"kernel_wait":None})
    require(n == 7, "historical file records")
    wrong = list(command)
    wrong[4] = "0"*64
    require(json.loads(run(wrong, (1,)))["source_status"] == "digest_mismatch", "wrong ETL digest")
    for invalid in ("0", "-1", "4294967296", "01"):
        require(not run([*command[:-1], invalid], (2,)), "invalid thread selector accepted")
    print("Seven original file records, typed paths and digests, and selector controls passed.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", required=True, type=Path)
    p.add_argument("--typed", type=Path)
    p.add_argument("--expect-denied", action="store_true")
    p.add_argument("--reference-etl", type=Path)
    p.add_argument("--keep", type=Path)
    args = p.parse_args()
    exe = args.exe.resolve(strict=True)
    typed = args.typed.resolve(strict=True) if args.typed else None
    if args.reference_etl:
        require(typed is not None, "independent ETW reader required")
        historical(exe, typed, args.reference_etl.resolve(strict=True))
        return
    require(args.expect_denied or typed is not None, "independent ETW reader required")
    def suite(base):
        trials = [trial(base, slot, exe, typed, args.expect_denied) for slot in (1, 2)]
        if not args.expect_denied:
            cross_run(base, trials, exe)
    if args.keep:
        args.keep.mkdir()
        suite(args.keep.resolve())
    else:
        with tempfile.TemporaryDirectory() as name:
            suite(Path(name))
    print("Both slots, pinned replay and owned session cleanup passed.")


if __name__ == "__main__":
    if not outputs_safe(sys.argv[1:]):
        raise SystemExit(2)
    try:
        main()
    except Failure as exc:
        print("Rename trace check failed:", exc, file=sys.stderr)
        raise SystemExit(1)
    except (ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
        print("Rename trace check failed with", type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)
