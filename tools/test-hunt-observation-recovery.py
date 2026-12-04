"""Recover a witnessed hunt checkpoint after losing both the supervisor and its target generations."""
import argparse
import base64
from contextlib import ExitStack
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
TEST = runpy.run_path(str(HERE / "test-hunt-observation-latency.py"))
STUDY, REPLAY, run, pin = (TEST[k] for k in ("STUDY", "REPLAY", "run", "pin"))
kernel = TEST["kernel"]
kernel.GetProcessId.argtypes, kernel.GetProcessId.restype = [w.HANDLE], w.DWORD
kernel.GetProcessTimes.argtypes = [w.HANDLE] + [c.POINTER(w.FILETIME)] * 4
kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
kernel.CloseHandle.argtypes = [w.HANDLE]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def command(exe, tmp, name, targets, deadlines, pause):
    plan, package, journal = (tmp / (name + suffix) for suffix in ("-plan.json", "-package.json", "-journal"))
    args = [*STUDY, "register", "--reader-sha256", pin(exe), "--rounds", "2", "--pause-ms", str(pause), "--output", plan]
    for proc in targets:
        args.extend(["--target", *TEST["T"]["identity"](proc)])
    for ms in deadlines:
        args.extend(["--attempt-timeout-ms", str(ms)])
    plan_pin = run(args, 0)["plan_sha256"]
    assert plan_pin == pin(plan)
    return ([*STUDY, "capture", "--plan", plan, "--plan-sha256", plan_pin, "--exe", exe, "--output", package,
             "--journal", journal], package, journal, plan_pin)


def read(journal, plan_pin, head):
    return [*STUDY, "recover", "--journal", journal, "--plan-sha256", plan_pin, "--head-sha256", head]


def notice(proc, directory, sequence, kind, attempt):
    line = proc.stderr.readline().decode().strip().split()
    assert line[:4] == ["hunt-journal", str(sequence), kind, str(attempt)] and len(line) == 5, line[:4]
    data = (directory / f"checkpoint-{sequence:02d}.json").read_bytes()
    assert sha(data) == line[4]
    event = json.loads(data)
    assert (event["sequence"], event["kind"], event["attempt"]) == (sequence, kind, attempt)
    return line[4], event["payload"]


def interrupt(exe, tmp):
    with ExitStack() as targets:
        system = Path(os.environ["SystemRoot"]) / "System32/RuntimeBroker.exe"
        local = tmp / system.name
        shutil.copyfile(system, local)
        assert pin(local) == pin(system)
        controls = [targets.enter_context(TEST["T"]["child"](path)) for path in (local, system)]
        cmd, package, directory, plan_pin = command(exe, tmp, "interrupt", controls, [15000] * 3, 1800)
        heads = []
        with subprocess.Popen([*cmd, "--notify-attempt"], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                for seq, kind, index in [(0, "registered", 0), (1, "admitted", 1), (2, "started", 1), (3, "completed", 1)]:
                    head, data = notice(proc, directory, seq, kind, index)
                    heads.append(head)
                assert proc.stderr.readline().strip() == b"hunt-latency-attempt 1"
                original, = directory.glob("kn-hunt-latency-*/hunt-1.json")
                source_pin = pin(original)
                receipt = base64.b64decode(data["process"]["stdout"]["base64"], validate=True)
                assert json.loads(receipt)["source_sha256"] == source_pin == data["source"]["original_sha256"]
                for seq, kind in [(4, "admitted"), (5, "started")]:
                    head, started = notice(proc, directory, seq, kind, 2)
                    heads.append(head)
                handle = TEST["live_child_of"](proc.pid, exe)
                assert handle
                try:
                    assert kernel.GetProcessId(handle) == started["pid"] and started["image_binding"]["status"] == "matched"
                    times = [w.FILETIME() for _ in range(4)]
                    assert kernel.GetProcessTimes(handle, *(c.byref(t) for t in times))
                    assert int(started["creation_filetime"]) == (times[0].dwHighDateTime << 32 | times[0].dwLowDateTime)
                    assert kernel.WaitForSingleObject(handle, 0) == 258
                    proc.kill()
                    out, tail = proc.communicate(timeout=10)
                    assert not out and not tail and proc.returncode != 0
                    assert kernel.WaitForSingleObject(handle, 5000) == 0
                finally:
                    kernel.CloseHandle(handle)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(10)
        assert not package.exists()
        generations = [TEST["T"]["identity"](p) for p in controls]
    assert all(p.returncode is not None for p in controls)
    # Use only the published checkpoints and pre-interruption pins on restart.
    moved = tmp / "restored-journal"
    moved.mkdir()
    for event in directory.glob("checkpoint-*.json"):
        shutil.copyfile(event, moved / event.name)
    recover = read(moved, plan_pin, heads[-1])
    result = run(recover, 1)
    assert not result["complete"] and "reconstructed_package_sha256" not in result
    assert (result["planned_attempts"], result["completed_attempts"], result["replayable_sources"],
            result["verified_publication_receipts"]) == (3, 1, 1, 1)
    assert result["checkpointed_pair_recovery"] == dict(numerator=1, denominator=1, value=1)
    assert [a["checkpoint_state"] for a in result["attempts"]] == [
        "completed", "reader_started_outcome_unknown", "no_admission_at_checkpoint"]
    assert result["attempts"][1]["reader_start"] == started
    assert [[str(t["pid"]), t["creation_filetime"]] for t in result["targets"]] == generations
    hit, clean = result["targets"]
    assert hit["first_timed_publication"]["source_sha256"] == hit["first_finding"]["source_sha256"] == source_pin
    assert clean["attempts"][0] == "no_finding_in_sampled_rounds" and clean["state"] == "incomplete_observation"
    assert hit["unresolved_attempts"] == clean["unresolved_attempts"] == [2, 3]

    source, publication = tmp / "surviving-source.json", tmp / "surviving-receipt.json"
    assert run([*recover, "--get-source", "1", "--destination", source], 0)["original_sha256"] == source_pin == pin(source)
    assert run([*recover, "--get-publication", "1", "--destination", publication], 0)["original_sha256"] == sha(receipt)
    assert publication.read_bytes() == receipt
    independent = run([*REPLAY, source, "--sha256", source_pin, "--latency", "--publication", publication,
                       "--publication-sha256", sha(receipt)], 0)
    assert independent["report_publication_witnessed"] and independent["targets_with_finding"] == 1
    original_hit = independent["targets"][0]
    assert len(original_hit["first_finding"]["original_rows"]) == 2
    assert original_hit["finding_report_publication"]["since_enrollment"] == hit["first_timed_publication"]["since_enrollment"]
    for seq, expected in [(0, "no_admission_at_checkpoint"), (1, "admitted_outcome_unknown"), (2, "reader_started_outcome_unknown")]:
        at = run(read(moved, plan_pin, heads[seq]), 1)
        assert at["completed_attempts"] == at["targets_with_finding"] == 0
        assert at["checkpointed_pair_recovery"] == dict(numerator=0, denominator=0, value=None)
        assert at["attempts"][0]["checkpoint_state"] == expected
        assert all(t["unresolved_attempts"] == [1, 2, 3] for t in at["targets"])
    absent = tmp / "no-recovered-file"
    run([*recover, "--get-package", "--destination", absent], 2)
    for option, number, destination in [("--get-publication", "2", absent), ("--get-source", "3", absent),
                                        ("--get-publication", "1", source), ("--get-source", "1", moved / "checkpoint-06.json")]:
        run([*recover, option, number, "--destination", destination], 2)
    assert not absent.exists() and pin(source) == source_pin and not (moved / "checkpoint-06.json").exists()
    print("After supervisor and target exit, one of three registered attempts recovered its original and exact publication receipt."
          " A live reader in the second slot exited with its job; the third had no admission at the witnessed head.", flush=True)
    return moved, plan_pin, heads


def changed_chain(tmp, directory, seq, change):
    altered = tmp / change
    altered.mkdir()
    previous = None
    for n in range(seq + 1):
        path = directory / f"checkpoint-{n:02d}.json"
        event = json.loads(path.read_bytes())
        data = event["payload"]
        if n == 2 and change == "repeat-completed-reader":
            data["creation_filetime"] = None
        if n == 3:
            if change == "altered-start":
                data["process"]["process_times"]["created_100ns"] = "1"
            elif change == "missing-source":
                data["source"] = data["reopened_at"] = None
            elif change == "false-receipt":
                channel = data["process"]["stdout"]
                receipt = json.loads(base64.b64decode(channel["base64"]))
                receipt["publication"]["source_sha256"] = "0" * 64
                raw = json.dumps(receipt).encode()
                channel.update(base64=base64.b64encode(raw).decode(), byte_count=len(raw),
                               retained_sha256=sha(raw), original_sha256=sha(raw))
            elif change == "lost-receipt":
                proc = data["process"]
                proc["exit_code"] = 2
                proc["stdout"].update(base64="", byte_count=0, retained_sha256=sha(b""), original_sha256=sha(b""))
        if n == 4 and change == "false-deadline":
            data["timeout_ms"] += 1
        if n == 5 and change in ("repeat-reader", "repeat-completed-reader"):
            previous_start = json.loads((directory / "checkpoint-02.json").read_bytes())["payload"]
            data.update(pid=previous_start["pid"], creation_filetime=previous_start["creation_filetime"])
        event["previous_sha256"] = previous
        raw = json.dumps(event, separators=(",", ":")).encode()
        (altered / path.name).write_bytes(raw)
        previous = sha(raw)
    return altered, previous


def faults(tmp, directory, plan_pin, heads):
    for change in ("altered-start", "missing-source", "false-receipt", "false-deadline", "repeat-reader", "repeat-completed-reader"):
        changed, head = changed_chain(tmp, directory, 5, change)
        run(read(changed, plan_pin, head), 2)
    changed, head = changed_chain(tmp, directory, 3, "lost-receipt")
    result = run(read(changed, plan_pin, head), 1)
    assert result["replayable_sources"] == result["targets_with_finding"] == 1
    assert result["checkpointed_pair_recovery"] == dict(numerator=0, denominator=1, value=0)
    assert result["targets"][0]["first_timed_publication"] is None
    run(read(directory, "1" * 64, heads[-1]), 2)
    run(read(directory, plan_pin, "2" * 64), 2)
    truncated = tmp / "truncated"
    shutil.copytree(directory, truncated)
    (truncated / "checkpoint-05.json").unlink()
    run(read(truncated, plan_pin, heads[-1]), 2)
    assert run(read(truncated, plan_pin, heads[-2]), 1)["attempts"][1]["checkpoint_state"] == "admitted_outcome_unknown"
    (truncated / "checkpoint-01.json").write_bytes((directory / "checkpoint-04.json").read_bytes())
    run(read(truncated, plan_pin, heads[-2]), 2)
    later = directory / "checkpoint-05.json"
    alias = tmp / "output-alias"
    os.link(later, alias)
    before = later.read_bytes()
    for command_line in (read(directory, plan_pin, heads[0]), [*STUDY, "recover", f"--journal={directory}", "--help"]):
        with alias.open("ab") as sink:
            p = subprocess.run(command_line, stdout=sink, stderr=sink, timeout=10)
        assert p.returncode == 2 and later.read_bytes() == before
    print("Older witnessed prefixes replayed. Missing and resealed inconsistent records and redirected journal outputs were rejected.", flush=True)


def finished(exe, tmp):
    with TEST["T"]["child"]() as target:
        cmd, package, directory, plan_pin = command(exe, tmp, "finished", [target], [160, 10000], 800)
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first:
            notice(first, directory, 0, "registered", 0)
            header = directory / "checkpoint-00.json"
            try:
                with header.open("r+b"):
                    raise AssertionError("an acknowledged checkpoint was writable during capture")
            except PermissionError:
                pass
            try:
                header.unlink()
                raise AssertionError("an acknowledged checkpoint could be removed during capture")
            except PermissionError:
                pass
            # Competing captures have different final destinations and the same journal.
            other_package = tmp / "other-package"
            other = cmd.copy()
            other[other.index("--output") + 1] = other_package
            run(other, 2)
            out, err = first.communicate(timeout=25)
            assert first.returncode == 1 and not other_package.exists()
            last = err.splitlines()[-1].decode().split()
            assert last[:4] == ["hunt-journal", "6", "completed", "2"]
            capture = json.loads(out)
            assert last[4] == capture["journal_head_sha256"] and capture["package_sha256"] == pin(package)
        # A second capture starts from the same plan. Another writer wins its package
        # path after admission. Its completed checkpoints still have an independent head.
        separate = tmp / "separate-journal"
        other[other.index("--journal") + 1] = separate
        with subprocess.Popen(other, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as second:
            head, _ = notice(second, separate, 0, "registered", 0)
            assert head != pin(directory / "checkpoint-00.json")
            with other_package.open("xb") as out:
                out.write(b"previous publication")
            out, err = second.communicate(timeout=25)
            assert second.returncode == 2 and not out and other_package.read_bytes() == b"previous publication"
            done, = [line for line in err.splitlines() if line.startswith(b"hunt-journal 6 completed 2 ")]
            second_head = done.decode().split()[-1]
        run(read(separate, plan_pin, last[4]), 2)
        extract = read(separate, plan_pin, second_head)
        rebuilt = tmp / "reconstructed.json"
        receipt = run([*extract, "--get-package", "--destination", rebuilt], 0)
        assert receipt["artifact"] == "package" and receipt["original_sha256"] == pin(rebuilt)
        expected = run(extract, 1)
        assert expected["reconstructed_package_sha256"] == pin(rebuilt)
        reopened = run([*STUDY, "replay", "--package", rebuilt, "--sha256", pin(rebuilt), "--plan-sha256", plan_pin], 1)
        assert reopened["targets"] == expected["targets"]
    replay = run([*STUDY, "replay", "--package", package, "--sha256", pin(package), "--plan-sha256", plan_pin], 1)
    recovered = run(read(directory, plan_pin, last[4]), 1)
    assert recovered["reconstructed_package_sha256"] == pin(package)
    duplicate = tmp / "v1-copy.json"
    run([*read(directory, plan_pin, last[4]), "--get-package", "--destination", duplicate], 0)
    assert duplicate.read_bytes() == package.read_bytes()
    assert recovered["targets"] == replay["targets"] and recovered["completed_attempts"] == 2
    assert [e["status"] for e in recovered["attempts"]] == ["timed_out", "recorded"]
    assert all({k: entry[k] for k in old} == old for entry, old in zip(recovered["attempts"], replay["attempts"]))
    assert recovered["replayable_sources"] == recovered["verified_publication_receipts"] == 1
    run([*read(directory, plan_pin, last[4]), "--get-publication", "1", "--destination", tmp / "absent-receipt"], 2)
    print("A fully checkpointed study matched its original v1 package digest and replay, including the timeout. One writer owned the journal.", flush=True)


def launch_outcomes(exe, tmp):
    invalid = tmp / "unlaunchable.exe"
    invalid.write_bytes(b"not an executable")
    with TEST["T"]["child"]() as target:
        for program, code, expected in [(exe, 0, "recorded"), (invalid, 1, "launch_error")]:
            cmd, package, directory, plan_pin = command(program, tmp, expected, [target], [10000], 0)
            result = subprocess.run(cmd, capture_output=True, timeout=20)
            assert result.returncode == code
            receipt = json.loads(result.stdout)
            recovered = run(read(directory, plan_pin, receipt["journal_head_sha256"]), code)
            assert recovered["reconstructed_package_sha256"] == pin(package) == receipt["package_sha256"]
            row, = recovered["attempts"]
            assert row["checkpoint_state"] == "completed" and row["status"] == expected
            assert (row["reader_start"] is not None) == (code == 0)
            assert recovered["complete"] == (code == 0)
            assert recovered["checkpointed_pair_recovery"]["denominator"] == int(code == 0)
    print("A successful study and a real Windows launch failure both replayed with their original result.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    exe = parser.parse_args().exe.resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        directory, plan_pin, heads = interrupt(exe, root)
        faults(root, directory, plan_pin, heads)
        finished(exe, root)
        launch_outcomes(exe, root)
