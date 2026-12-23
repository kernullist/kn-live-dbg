"""Check a built controller against session logs left by another console run."""

import argparse
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile


REFERENCE = b"[kmon.pipeline] reference="
STAGES = ("before_queue", "queue", "worker", "publish", "ready_to_take", "after_take")
RECHECK = ("open", "identity", "close", "reset")
ADMISSION = ("prepare", *RECHECK, "submit")
FIELDS = ("setup", "lookup", "wait", *STAGES, "sample_lag", "recheck", *ADMISSION, "to_wait")


def check_timing(line: bytes, lookup: str) -> None:
    prefix = REFERENCE + f"{lookup} outcome=loaded state=taken ".encode("ascii")
    fields = line[len(prefix):].split(b" ")
    if not line.startswith(prefix) or len(fields) != len(FIELDS):
        raise ValueError(f"unexpected {lookup} delivery")
    us = {}
    for name, field in zip(FIELDS, fields):
        if name == "recheck":
            if field != (b"recheck=skipped" if lookup == "initial" else b"recheck=different"):
                raise ValueError(f"unexpected {lookup} identity check")
            continue
        if lookup == "initial" and name in RECHECK:
            if field != f"{name}_us=-1".encode("ascii"):
                raise ValueError(f"unexpected initial {name} interval")
            continue
        match = re.fullmatch(name.encode("ascii") + rb"_us=(0|[1-9][0-9]{0,18})", field)
        if not match or int(match[1]) >= 2**63:
            raise ValueError(f"missing or invalid {lookup} {name} interval")
        us[name] = int(match[1])
    if sum(us[k] for k in STAGES) != us["lookup"]:
        raise ValueError(f"inconsistent {lookup} intervals")
    if sum(us[k] for k in ADMISSION if k in us) != us["before_queue"]:
        raise ValueError(f"inconsistent {lookup} admission")
    # The deadline starts when FindImageWork returns with a queued ticket.
    if us["before_queue"] + us["to_wait"] + us["wait"] != us["lookup"] or us["wait"] < us["after_take"]:
        raise ValueError(f"inconsistent {lookup} wait")


def check(exe: Path, trial: int = 1) -> None:
    with tempfile.TemporaryDirectory(prefix="kn-glob-") as scratch:
        root = Path(scratch)
        previous = root / "knlivedbg-glob-selftest"
        previous.mkdir()
        # The old fixture rewrote rotation zero and counted rotation 77.
        originals = {
            "kmon-events.4242.0.jsonl": b'{"rotation":0}\n',
            "kmon-events.4242.77.jsonl": b'{"rotation":77}\n',
        }
        for name, data in originals.items():
            (previous / name).write_bytes(data)
        before = {name: (previous / name).lstat() for name in originals}

        result = subprocess.run(
            [str(exe), "--self-test", "console"],
            env={**os.environ, "TEMP": scratch, "TMP": scratch},
            capture_output=True,
            check=False,
        )
        errors = []
        if not previous.is_dir() or set(previous.iterdir()) != {previous / name for name in originals}:
            errors.append("changed pre-existing directory entries")
        else:
            for name, expected in originals.items():
                path = previous / name
                after = path.lstat()
                if (not os.path.samestat(before[name], after)
                        or before[name].st_mtime_ns != after.st_mtime_ns
                        or path.read_bytes() != expected):
                    errors.append(f"changed pre-existing log {name}")

        out = result.stdout.splitlines()
        err = result.stderr.splitlines()
        timings = [line for line in err if line.startswith(REFERENCE)]
        if len(timings) != 2:
            errors.append("expected exactly two reference lookups")
        for lookup, line in zip(("initial", "reload"), timings):
            try:
                check_timing(line, lookup)
            except ValueError as exc:
                errors.append(str(exc))
        if out.count(b"[console.selftest] PASS kmon-classification") != 1:
            errors.append("missing successful classification check")
        passes = sum(line.startswith(b"[console.selftest] PASS ") for line in out)
        summary = f"[console.selftest] passed={passes} failed=0".encode("ascii")
        if out[-1:] != [summary] or any(line.startswith(b"[console.selftest] FAIL ") for line in err):
            errors.append("inconsistent console results")
        cleanup = [line for line in err if line.startswith(b"[kmon.pipeline] owned_fixture_cleanup=")]
        if cleanup != [b"[kmon.pipeline] owned_fixture_cleanup=passed"]:
            errors.append("missing pipeline cleanup confirmation")
        if any(line.startswith(b"[kmon.pipeline] failed_phase=") for line in err):
            errors.append("pipeline check failed")
        if result.returncode:
            errors.append(f"console exit {result.returncode}")
        if errors:
            for line in err:
                if line.startswith((b"[kmon.pipeline]", b"[console.selftest] FAIL")):
                    print(line.decode("utf-8", errors="replace"), file=sys.stderr)
            raise RuntimeError(f"trial={trial} " + ", ".join(errors))
        for line in timings:
            print(f"trial={trial}", line.decode("ascii"), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=1, help="number of separate console processes (1 to 100)")
    args = parser.parse_args()
    if not 1 <= args.runs <= 100:
        parser.error("--runs must be between 1 and 100")
    exe = args.exe.resolve(strict=True)
    failed = 0
    for trial in range(1, args.runs + 1):
        try:
            check(exe, trial)
        except RuntimeError as exc:
            failed += 1
            print(exc, file=sys.stderr)
    if failed:
        raise SystemExit(f"Failed {failed} of {args.runs} console trials.")
    print("Console classification passed and both previous rotations survived unchanged.")
