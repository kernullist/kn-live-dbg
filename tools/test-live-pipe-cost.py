"""Validate paired pipe capture costs, original ETLs and issuer lifetimes on a private Windows runner."""
import argparse
import json
from pathlib import Path
import runpy
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles

TEST = runpy.run_path(str(HERE / "test-pipe-scheduler-cost.py"))
LIVE = runpy.run_path(str(HERE / "test-live-pipe-scheduler.py"))
pin, invoke = TEST["pin"], TEST["invoke"]


def check_trace(programs, folder, slot):
    exe, oracle, typed = programs
    session = folder / "session.knioschedule"
    raw = folder / "reads.knpipecontrol"
    note = json.loads(session.read_bytes())
    etl = folder / note["etl_file"]
    out = folder / "verified.json"
    receipt = LIVE["invoke"](LIVE["MEASURE"], [
        "--exe", exe, "--exe-sha256", pin(exe), "--etl", etl, "--etl-sha256", pin(etl),
        "--pipe-reads", raw, pin(raw), "--pipe-clock", session, pin(session), "--output", out], (0, 1))
    report = json.loads(out.read_bytes())
    assert receipt == slot["scheduler"] and receipt["report_sha256"] == pin(out)
    matches, _, width = LIVE["originals"](exe, oracle, typed, etl, report, note, json.loads(raw.read_bytes()))
    assert matches == receipt["trace_pipe_matched_samples"] and receipt["trace_pipe_clock_matched"]
    assert note["cleanup"]["final_query_win32"] == 4201
    assert note["cleanup"]["events_lost"] == note["cleanup"]["file_buffers_lost"] == 0
    print("Verified cost trace", matches, width, "loss 0", flush=True)


def study(base, programs, control):
    directory = base / "trials"
    exe = programs[0]
    reader = [] if control else ["--exe", exe, "--exe-sha256", pin(exe)]
    args = ["--control"] if control else reader
    mode = "plain" if control else "tracing"
    try:
        receipt = invoke("--capture", directory, "--pairs", 4, *args, "--details")
        second = invoke("--replay", directory, receipt["trace_pipe_study_sha256"], *reader,
                        "--check-report", receipt["trace_pipe_cost_sha256"], "--details")
        assert second == dict(receipt, matched=True) and receipt["control"] == control
        changes = TEST["independent"](directory, receipt)
        assert len(changes) == 4
        trials = json.loads((directory / "study.knioschedule").read_bytes())["trace_pipe_trials"]
        files = WindowsFiles()
        for pair, delta in zip(receipt["report"]["trace_pipe_cost_pairs"], changes, strict=True):
            for item in pair["attempts"].values():
                folder = directory / str(item["index"])
                worker = json.loads((folder / "reads.knpipecontrol").read_bytes())
                for pid, created in [trials[item["index"]]["controller"],
                                     (worker["trace_pipe_client"], worker["trace_launch_created"])]:
                    current = files.process_identity(pid)
                    assert current is None or current["process_created"] != created
                if item["traced"]:
                    check_trace(programs, folder, item)
            print("Cost pair", mode, pair["first"], receipt["trace_control_hz"],
                  *(delta[k] for k in ("capture_ticks", "issuer_ticks", "reads_ticks", "cpu_100ns",
                                        "peak_job_bytes", "read_bytes", "written_bytes", "etl_bytes")), flush=True)
        print("Cost pairs verified", mode, len(changes), flush=True)
    finally:
        for index in range(8):
            folder = directory / str(index)
            if (folder / "owner.json").is_file():
                result = LIVE["invoke"](LIVE["COLLECTOR"], ["--directory", folder, "--stop", pin(folder / "owner.json")])
                assert result["query_win32"] == 4201 and result["cleanup"] is None
                print("Cost logger absent 4201", flush=True)


def main():
    if not __debug__ or not TEST["CLI"]["COLLECT"]["safe"]():
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("exe", "oracle", "typed"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        programs = [p.resolve(strict=True) for p in (args.exe, args.oracle, args.typed)]
        for control in (True, False):
            with tempfile.TemporaryDirectory(prefix="kn-pipe-cost-") as path:
                study(Path(path), programs, control)
            assert not Path(path).exists()
        print("Private cost folders removed", flush=True)
    except Exception as exc:
        tb = exc.__traceback__
        positions = []
        while tb:
            positions.append(tb.tb_lineno)
            tb = tb.tb_next
        print("Pipe cost check failed", type(exc).__name__, positions, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
