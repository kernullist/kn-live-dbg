"""Check a built controller against session logs left by another console run."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def check(exe: Path) -> None:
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
            raise SystemExit(", ".join(errors))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    check(parser.parse_args().exe.resolve(strict=True))
    print("Console classification passed and both previous rotations survived unchanged.")
