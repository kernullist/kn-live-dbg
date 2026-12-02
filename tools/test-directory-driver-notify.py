"""Check driver I/O events for an owned NTFS notification in both directory slots."""
from collections import Counter
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from io_rename_trace_evidence import DRIVER_FLAGS, DRIVER_SESSION, context, validate_note
from saved_etl_comparison import outputs_safe


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(arguments, codes=(0,)):
    child = subprocess.run(arguments, capture_output=True, timeout=220)
    require(child.returncode in codes, "unexpected child exit "+str(child.returncode))
    return json.loads(child.stdout)


def trial(base, exe, typed, slot, api, denied):
    folder = base/(api+"-"+str(slot))
    cli = [sys.executable, "-I", "-B", HERE/"measure-directory-rename-trace.py"]
    shared = ["--directory", folder, "--exe", exe, "--exe-sha256", pin(exe)]
    receipt = run([*cli, "capture", *shared, "--driver-notify", "--notification-api", api, "--slot", str(slot), "--wait-ms", "4000"],
                  (1,) if denied else (0, 1))
    note = json.loads((folder/"session.json").read_bytes())
    validate_note(note)
    require(pin(folder/"session.json") == receipt["session_sha256"] and note["schema"] == DRIVER_SESSION and
            note["enable_flags"] == DRIVER_FLAGS and note["notification_api"] == api, "capture plan mismatch")
    cases = note["watched_directories"]
    require(len(cases) == 2 and all(d["identity"]["id_win32"] == d["identity"]["name_win32"] == 0 for d in cases) and
            cases[0]["identity"]["file_id_info_hex"] != cases[1]["identity"]["file_id_info_hex"], "directory identity missing")
    live, ctx = context(json.loads((folder/"rename.json").read_bytes()), note["capture_sha256"])
    output = folder/"comparison.json"
    query = [*cli, "replay", *shared, "--session-sha256", receipt["session_sha256"]]
    written = run([*query, "--output", output], (0, 1))
    report = json.loads(output.read_bytes())
    require(ctx and live["request_generation"] == slot and written["report_sha256"] == pin(output), "wrong notification or report")
    require(run([*query, "--check-report", pin(output)], (0, 1))["status"] == "matched", "pinned replay differs")
    clean = run([*cli, "cleanup", "--directory", folder, "--owner-sha256", receipt["owner_sha256"]])
    require(clean["query_win32"] == 4201 and not list(folder.glob(".kn-rename-*")), "owned session or files remain")
    if denied:
        require(note["start_win32"] == 5 and report["run_evidence"] is None and not list(folder.glob("*.etl")), "denied capture has kernel evidence")
        print(api, "slot", slot, "StartTrace Win32 5, retained notification bytes", ctx["returned"], flush=True)
        return True
    counters = note["cleanup"] or {}
    print(api, "slot", slot, "start", note["start_win32"], "run", report["run_relation"], "buffers", counters.get("buffers_written"),
          "events lost", counters.get("events_lost"), "file buffers lost", counters.get("file_buffers_lost"), flush=True)
    require(receipt["status"] == "captured" and report["run_relation"] == "same_run" and counters["final_query_win32"] == 4201,
            "same-run loss-free capture unavailable")
    source = folder/("scheduler-"+note["session_id"]+".etl")
    marks = report["run_evidence"]
    page = run([typed, source, "--notify-driver-records", str(ctx["issuer"]["tid"]),
                marks["open_record"]["raw_timestamp"], marks["close_record"]["raw_timestamp"]])
    require(page["schema"] == "kn.traceevent_directory_driver.v1", "unexpected independent records")
    rows = page["rows"]
    wanted = 2 if api == "basic" else 3
    calls = [r for r in rows if r["op"] == 34 and r["minor"] == wanted]
    print("typed driver event counts for 34/35/37/52/53", page["counts"], "interval notifications basic/extended", page["notifications"],
          "issuer calls", page["issuerCalls"], "owned object events", dict(Counter(r["op"] for r in rows)), flush=True)
    print("opened directory objects", len({r["opening"] for r in calls}), "packet groups", len({r["group"] for r in calls}),
          "issuer PID and TID calls", sum((r["pid"], r["tid"]) == (ctx["issuer"]["pid"], ctx["issuer"]["tid"]) for r in calls),
          "dispatch versions and sizes", sorted({(r["version"], r["bytes"]) for r in calls}), flush=True)
    return len({r["opening"] for r in calls}) == 2


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", type=Path, required=True)
    p.add_argument("--typed", type=Path, required=True)
    p.add_argument("--expect-denied", action="store_true")
    args = p.parse_args()
    exe, typed = (x.resolve(strict=True) for x in (args.exe, args.typed))
    with tempfile.TemporaryDirectory() as tmp:
        results = [trial(Path(tmp), exe, typed, slot, api, args.expect_denied) for api in ("extended", "basic") for slot in (1, 2)]
        require(all(results), "driver dispatch unavailable for one or more watched directories")


if __name__ == "__main__":
    if not outputs_safe(sys.argv[1:]):
        raise SystemExit(2)
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as exc:
        print("Directory driver comparison failed:", str(exc) if type(exc) is ValueError else type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)
