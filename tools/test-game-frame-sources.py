"""Check graphics replay against six original PresentMon traces and deliberately inconsistent clocks."""
import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
import csv
import hashlib
import io
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from game_frame_session import marker_text
from hunt_game_frames import csv_rows, frame_metrics, raw_source, render_backend, trace_window


# SHA-256 of the ETL and original v1 CSV at PresentMon commit 95d0312ab564d89f4b98278a3501ba347259f6cb.
GOLD = (
    ("7127ed1325fd9d179604df2a7356dc3c4cb805cb15220175e34b4faf918a31be", "c44407ee31bf829f241a8e64d5e8f5e5209d042b312c46f2da0bd26e330a979f"),
    ("5a200b1d03eb2ee9f29a22ca9b0dee05d189087eaaabf80df43f3627804c4517", "847c8ce11556d6308278aab665fd706fa730afe4e6d6fdd7fd4edfbe0b625e8b"),
    ("71194538cf20cce3ada1febce98dd12e978920db00adee7fdd1af2886983faf3", "1c454ac79f69ff9229c7ab4410ae1a15ae984ce0cd9ee6b74099a0ec8b1cd825"),
    ("14a0894a662e961451f1e2a1e2f7bf7b36ebfe8641ba404112530f7ee74777f8", "f26570a25f7234076d8c80181e6b6bf40d7183d363e8f94569524c07d211c2d4"),
    ("0e752cd733ca5b03872405e3ae0329c7a2c303bbefdcea0052b252b1d3180da8", "1bf9b3dcc4fcab50e7962372b58a68f3a1d947e868917a97e494e0f7eb741da8"),
    ("001a0e76bde26a189e723b30a89187b596999a3c850d204ce5129e9a1d861744", "cdd209120d092989384533150e2a83fc00a7a685ee81d4c07906c724964f8eaa"),
)


def corpus(reader, directory):
    states = Counter()
    verified = unmatched = 0
    for i, (trace_pin, csv_pin) in enumerate(GOLD):
        trace, reference = (directory / f"test_case_{i}{suffix}" for suffix in (".etl", "_v1.csv"))
        with trace.open("rb") as source:
            assert hashlib.file_digest(source, "sha256").hexdigest() == trace_pin
        raw = reference.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == csv_pin
        csv_file = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""))
        by_pid = defaultdict(list)
        for row in csv_file:
            by_pid[int(row["ProcessID"])].append(row)
        for pid, rows in by_pid.items():
            result = subprocess.run([reader, trace, str(pid)], capture_output=True, timeout=50, check=True)
            source = raw_source(result.stdout)
            assert not result.stderr and source["clock"] == 1 and source["frequency"] == 10000000
            assert not any(source[k] for k in ("events_lost", "buffers_lost", "limited", "invalid_markers"))
            selected = io.StringIO(newline="")
            writer = csv.DictWriter(selected, csv_file.fieldnames)
            writer.writeheader()
            writer.writerows(rows)
            original = csv_rows(selected.getvalue().encode(), pid, display=True)
            metrics = frame_metrics(source, original, original, (0, 1 << 63))
            for stream in metrics["streams"]:
                verified += stream["verified"]
                unmatched += stream["unmatched"]
                states.update(stream["display_states"])
    assert (verified, unmatched) == (1387, 99), (verified, unmatched)
    assert states == {"vsync": 1233, "hsync": 17, "flip": 38, "reported_dropped": 99}, states
    print("Six original graphics traces:", verified, "verified,", unmatched, "unmatched;", dict(states))
    with tempfile.TemporaryDirectory() as td:
        private = Path(td) / "original.etl"
        alias = private.with_name("redirected.etl")
        shutil.copyfile(directory / "test_case_2.etl", private)
        os.link(private, alias)
        for name in ("stdout", "stderr"):
            with alias.open("r+b") as sink:
                result = subprocess.run([reader, private, "1300"], timeout=15, **{name: sink})
                assert result.returncode == 2 and sink.tell() == 0
        assert hashlib.sha256(private.read_bytes()).hexdigest() == GOLD[2][0]


def boundaries():
    line = b"INFO: Created renderer: direct3d11\r\n"
    assert render_backend(line) == "direct3d11" and render_backend(line[:-1]) is None
    assert render_backend(line + line) is None and render_backend(b"INFO: Created renderer: software\n") == "software"
    hz = 10000000
    game = dict(pid=500, created_100ns="222")
    pin, slot = "a" * 64, "01-observe"
    plan = dict(qpc_hz=str(hz), window_ms=100)
    marks = {p: dict(before=str(q-1), after=str(q+1), win32=0, live=True) for p, q in (("open", 300), ("close", 1000310))}
    source = dict(clock=1, frequency=hz, events_lost=0, buffers_lost=0, limited=0, invalid_markers=0,
                  markers=[(q, marker_text(pin, slot, 500, "222", p)) for p, q in (("open", 300), ("close", 1000310))])
    window = trace_window(plan, pin, slot, game, marks, source)[0]
    assert window == (301, 1000301)
    for key, value in (("clock", 2), ("frequency", hz+1), ("events_lost", 1), ("buffers_lost", 1), ("limited", 1),
                       ("invalid_markers", 1), ("markers", []), ("markers", source["markers"]*2)):
        assert trace_window(plan, pin, slot, game, marks, dict(source, **{key: value}))[0] is None
    for other_game, other_pin, other_slot in ((dict(game, created_100ns="223"), pin, slot), (game, "b"*64, slot),
                                             (game, pin, "02-idle")):
        assert trace_window(plan, other_pin, other_slot, other_game, marks, source)[0] is None
    for value in (dict(marks["close"], live=False), dict(marks["close"], before="1000299"),
                  dict(marks["close"], win32=5), dict(marks["close"], after="1000309")):
        assert trace_window(plan, pin, slot, game, dict(marks, close=value), source)[0] is None

    rows = []
    starts = [1000, 21000, 41000, 61000, 81000]
    original = []
    for tick in starts:
        original.extend((f"call,DXGI,42,90,{tick},98,0,0,1", f"call,DXGI,43,90,{tick+100},0,0,0,1"))
        rows.append((("DXGI", 98, tick), dict(PresentFlags="0", msInPresentAPI="0.01", msBetweenPresents="2",
                                              Dropped="0", msUntilDisplayed="0.5", PresentMode="Hardware: Legacy Flip")))
    original.extend(("endpoint,17,6000", "endpoint,180,26000", "endpoint,116,46000", "endpoint,273,66000",
                     "endpoint,382,66000", "endpoint,17,86000", "clock,1,10000000,0,0,0"))
    source = raw_source(("\n".join(original) + "\n").encode())
    scope = (starts[0], starts[-1])
    def measured(submitted, displays):
        return frame_metrics(source, submitted, displays, scope)
    good, = measured(rows, rows)["streams"]
    assert good["submission"] == dict(samples=4, median_ms=2, p95_ms=2)
    assert good["display_sync"] == dict(samples=1, median_ms=.5, p95_ms=.5)
    assert good["display_states"] == dict(vsync=1, queue=1, flip=1, time_unwitnessed=1, after_window=1)
    assert measured(rows[1:], rows)["source_calls_without_submission"] == 1
    assert measured(rows[1:], rows)["display_rows_without_submission"] == 1
    skipped, = measured(rows[:1] + rows[2:], [])["streams"]
    assert skipped["inconsistent_intervals"] == 1 and skipped["display_sync"]["samples"] == 0
    duplicate, = measured(rows + rows[:1], rows + rows[:1])["streams"]
    assert duplicate["unmatched"] == 1 and duplicate["display_states"]["ambiguous_display"] == 1
    changed = [(rows[0][0], dict(rows[0][1], msInPresentAPI="0.6"))] + rows[1:]
    assert measured(rows, changed)["streams"][0]["display_states"]["inconsistent_display"] == 1
    assert measured(changed, rows)["streams"][0]["unmatched"] == 1
    print("Verified clock, marker, crop, missing source, duplicate, queue and display attribution controls")


def decoder_controls(args):
    api = runpy.run_path(str(HERE / "measure-hunt-game-frames.py"))
    files = api["WindowsFiles"]()
    with ExitStack() as scope:
        decoders = api["pin_decoders"](args, files, scope, set())
        # Case 2 has a dropped frame and flips. Case 3 carries horizontal sync.
        for case, pid, expected in ((2, 1300, dict(vsync=54, reported_dropped=1, flip=2)),
                                    (3, 12980, dict(vsync=1, hsync=17))):
            trace = args.gold / f"test_case_{case}.etl"
            with files.hold(trace) as original:
                assert api["pin_etl"](original)["sha256"] == GOLD[case][0]
                source, submissions, displays = api["decode_frames"](decoders, trace, pid)
            rows = (args.gold / f"test_case_{case}_v1.csv").read_bytes()
            assert hashlib.sha256(rows).hexdigest() == GOLD[case][1]
            identities = {(r["Runtime"], int(r["SwapChainAddress"], 16), int(r["QPCTime"]))
                          for r in csv.DictReader(io.StringIO(rows.decode("utf-8-sig"))) if int(r["ProcessID"]) == pid}
            selected = [(key, row) for key, row in submissions if key in identities]
            result = frame_metrics(source, selected, displays, (0, 1 << 63))
            states = Counter()
            for stream in result["streams"]:
                states.update(stream["display_states"])
            assert states == expected, (case, states)
    print("Verified the production decoder passes against published frame identities and OS sync clocks in two traces")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-reader", required=True, type=Path)
    parser.add_argument("--gold", required=True, type=Path)
    parser.add_argument("--presentmon", type=Path, help="also check the production two-pass decoder against original ETLs")
    args = parser.parse_args()
    args.gold = args.gold.resolve(strict=True)
    corpus(args.source_reader.resolve(strict=True), args.gold)
    boundaries()
    if args.presentmon:
        decoder_controls(args)


if __name__ == "__main__":
    main()
