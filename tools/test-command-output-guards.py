"""Exercise command transcripts and offline artifact output with native Windows file handles."""

import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile


def check_transcripts(exe, root):
    cases = (
        ("both pipes", False, False, False),
        ("stdout file", True, False, False),
        ("stderr file", False, True, False),
        ("separate files", True, True, False),
        ("shared file", True, True, True),
    )
    passed = None
    for label, output_file, error_file, shared in cases:
        output_path = root / "stdout.log"
        error_path = root / "stderr.log"
        with ExitStack() as stack:
            out = stack.enter_context(output_path.open("wb")) if output_file else subprocess.PIPE
            err = subprocess.PIPE
            if shared:
                err = subprocess.STDOUT
            elif error_file:
                err = stack.enter_context(error_path.open("wb"))
            proc = subprocess.run([exe, "--self-test", "commands"], stdin=subprocess.DEVNULL,
                                  stdout=out, stderr=err, timeout=120)
        output = output_path.read_bytes() if output_file else proc.stdout
        summary = re.search(rb"\[commands\.selftest\] registered=\d+ passed=(\d+) failed=0", output)
        assert proc.returncode == 0 and summary, (label, proc.returncode)
        count = int(summary[1])
        assert count > 0 and (passed is None or passed == count), (label, count, passed)
        passed = count
    return len(cases), passed


def check_artifacts(exe, root):
    inputs = root / "inputs"
    outputs = root / "outputs"
    inputs.mkdir()
    outputs.mkdir()
    source = inputs / "fixture.knsource"
    original = b"owned output-guard fixture\r\n"
    source.write_bytes(original)
    reference = inputs / "fixture.bin"
    reference.write_bytes(original)
    digest = hashlib.sha256(original).hexdigest()
    alias = outputs / "input-link"
    os.link(source, alias)
    cases = (
        ("dump-image-iat", [source, digest, reference, digest, "FixtureTick"]),
        ("replay-image-source", [source, digest]),
        ("journal-image-source", [source, digest, inputs / "store", "7"]),
    )
    count = 0
    for command, args in cases:
        prefix = [exe, "--offline", "!kmon", command]
        usage = f"usage: !kmon {command} ".encode()
        for stream, extra in (("stdout", []), ("stderr", ["/bad"])):
            with alias.open("ab") as sink:
                channels = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink}
                proc = subprocess.run([*prefix, *args, *extra], stdin=subprocess.DEVNULL, timeout=30, **channels)
            assert proc.returncode == 2 and not proc.stdout and not proc.stderr, (command, stream)
            assert source.read_bytes() == original and alias.read_bytes() == original, (command, stream)
            count += 1
        proc = subprocess.run([*prefix, *args, "/bad"], capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        assert proc.returncode == 2 and not proc.stdout and proc.stderr.count(usage) == 1, command
        count += 1
        # All operands here denote ordinary local paths or simple tokens.
        # The invalid digest allows the usage line to reach a distinct file.
        bad_digest = [args[0], "invalid-digest", *args[2:]]
        separate = outputs / "diagnostic.log"
        with separate.open("wb") as sink:
            proc = subprocess.run([*prefix, *bad_digest], stdout=subprocess.PIPE, stderr=sink,
                                  stdin=subprocess.DEVNULL, timeout=30)
        assert proc.returncode == 2 and not proc.stdout and separate.read_bytes().count(usage) == 1, command
        count += 1
    assert source.read_bytes() == reference.read_bytes() == original
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    executable = parser.parse_args().exe.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="kn-command-output-") as directory:
        artifact_checks = check_artifacts(executable, Path(directory))
        configurations, checks = check_transcripts(executable, Path(directory))
    print(f"{artifact_checks} offline output checks passed; {checks} transcript checks passed in each of {configurations} stream configurations")
