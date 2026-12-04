"""Check the native publisher while the supervisor is still inside its witnessed reader-start callback."""
import argparse
import base64
import ctypes as c
from ctypes import wintypes as w
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TEST = runpy.run_path(str(HERE / "test-hunt-observation-recovery.py"))
STUDY, REPLAY, run, pin, kernel = (TEST[k] for k in ("STUDY", "REPLAY", "run", "pin", "kernel"))
CONTROL = TEST["TEST"]["T"]


def hold_supervisor(argv):
    sys.argv = [str(STUDY[-1]), *argv]
    api = runpy.run_path(sys.argv[0])
    writer = api["journal"].JournalWriter
    append = writer.append

    def checkpoint(self, kind, number, payload):
        append(self, kind, number, payload)
        if kind == "started" and number == 2:
            # The reader is a real independent process. The supervisor has yet to
            # wait for it or read either of its output streams.
            if sys.stdin.buffer.read(1) != b"x":
                raise RuntimeError("start barrier closed")
    writer.append = checkpoint
    return api["main"]()


def witness_pin(directory, admission):
    original = (directory / (admission + ".hunt-witness")).read_bytes()
    tag, bound, digest = original.decode("ascii").split()
    assert tag == "hunt-native-publication" and bound == admission
    assert original == f"{tag} {bound} {digest}\n".encode() and len(digest) == 64
    return digest


def interrupt(exe, tmp):
    witnesses = tmp / "independent witnesses"
    witnesses.mkdir()
    with ExitStack() as stack:
        system = Path(os.environ["SystemRoot"]) / "System32/RuntimeBroker.exe"
        local = tmp / system.name
        shutil.copyfile(system, local)
        assert pin(system) == pin(local)
        targets = [stack.enter_context(CONTROL["child"](p)) for p in (local, system)]
        command, package, journal, plan = TEST["command"](exe, tmp, "interrupted", targets, [15000] * 3, 1100)
        args = [sys.executable, "-I", "-B", __file__, "--hold-start", *command[len(STUDY):], "--native-witness-dir", witnesses]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as supervisor:
            try:
                heads = []
                for seq, (kind, n) in enumerate([("registered", 0), ("admitted", 1), ("started", 1), ("completed", 1),
                                                  ("admitted", 2), ("started", 2)]):
                    head, started = TEST["notice"](supervisor, journal, seq, kind, n)
                    heads.append(head)
                handle = TEST["TEST"]["live_child_of"](supervisor.pid, exe)
                assert handle
                try:
                    assert kernel.GetProcessId(handle) == started["pid"] and kernel.WaitForSingleObject(handle, 0) == 258
                    assert kernel.WaitForSingleObject(handle, 12000) == 0
                    times = [w.FILETIME() for _ in range(4)]
                    assert kernel.GetProcessTimes(handle, *(c.byref(t) for t in times))
                    birth = str(times[0].dwHighDateTime << 32 | times[0].dwLowDateTime)
                    assert birth == started["creation_filetime"] and (times[1].dwHighDateTime or times[1].dwLowDateTime)
                finally:
                    kernel.CloseHandle(handle)
                assert supervisor.poll() is None and not package.exists() and not (journal / "checkpoint-06.json").exists()
                native_pin = witness_pin(witnesses, heads[4])
                descriptor = journal / "native-02.json.publication.json"
                assert pin(descriptor) == native_pin
                publisher = json.loads(descriptor.read_bytes())
                source_pin = pin(journal / "native-02.json")
                ack = publisher["receipt_utf8"].encode("ascii")
                assert publisher["reader_pid"] == started["pid"] and publisher["reader_creation_filetime"] == birth
                assert json.loads(ack)["source_sha256"] == source_pin
                supervisor.kill()
                out, err = supervisor.communicate(timeout=10)
                assert supervisor.returncode != 0 and not out and not err
            finally:
                if supervisor.poll() is None:
                    supervisor.kill()
                    supervisor.wait(10)
    assert all(p.returncode is not None for p in targets)
    moved = tmp / "copied evidence"
    moved.mkdir()
    for path in journal.glob("*.json"):
        shutil.copyfile(path, moved / path.name)
    baseline = TEST["read"](moved, plan, heads[5])
    before = run(baseline, 1)
    assert before["completed_attempts"] == before["verified_publication_receipts"] == 1 and "native_publication" not in before
    query = [*baseline, "--native-publication", "2", native_pin]
    after = run(query, 1)
    pub = after["native_publication"]
    assert not after["complete"] and after["targets"] == before["targets"]
    assert after["completed_attempts"] == 1 and after["checkpointed_pair_recovery"] == before["checkpointed_pair_recovery"]
    assert [r["checkpoint_state"] for r in after["attempts"]] == ["completed", "reader_started_outcome_unknown", "no_admission_at_checkpoint"]
    assert pub["publisher_generation_confirmed"] and pub["admission_sha256"] == heads[4]
    assert pub["observations"]["source_sha256"] == source_pin and pub["publication_receipt_sha256"] == hashlib.sha256(ack).hexdigest()
    assert pub["observations"]["targets_with_finding"] == 1 and pub["observations"]["report_publication_witnessed"]
    assert pub["observations"]["targets"][1]["state"] == "no_finding_in_sampled_rounds"
    source, receipt = tmp / "recovered.json", tmp / "receipt.json"
    for opt, dest, digest in [("--get-source", source, source_pin), ("--get-publication", receipt, pub["publication_receipt_sha256"])]:
        got = run([*query, opt, "2", "--destination", dest], 0)
        assert got["original_sha256"] == pin(dest) == digest and got["native_publication_sha256"] == native_pin
    assert receipt.read_bytes() == ack
    independent = run([*REPLAY, source, "--sha256", source_pin, "--latency", "--publication", receipt,
                       "--publication-sha256", pin(receipt)], 0)
    assert independent == pub["observations"]
    admission_only = run([*TEST["read"](moved, plan, heads[4]), "--native-publication", "2", native_pin], 1)
    assert not admission_only["native_publication"]["publisher_generation_confirmed"]
    assert admission_only["attempts"][1]["checkpoint_state"] == "admitted_outcome_unknown"
    run([*TEST["read"](moved, plan, heads[3]), "--native-publication", "2", native_pin], 2)
    run([*query, "--get-package", "--destination", tmp / "no-package"], 2)
    run([*baseline, "--get-publication", "2", "--destination", tmp / "no-ack"], 2)
    assert not (tmp / "no-package").exists() and not (tmp / "no-ack").exists()
    first_pin = witness_pin(witnesses, heads[1])
    first = run([*baseline, "--native-publication", "1", first_pin], 1)
    assert first["native_publication"]["publication_receipt_sha256"] == before["attempts"][0]["publication_receipt_sha256"]
    run([*baseline, "--native-publication", "2", first_pin], 2)
    print("The reader exited while its supervisor was held at start. An independent digest recovered the second source and exact receipt"
          " after supervisor and target exit; one of three attempts still had a completed checkpoint.", flush=True)
    return moved, baseline, native_pin


def faults(tmp, journal, baseline, native_pin):
    descriptor = journal / "native-02.json.publication.json"
    source = journal / "native-02.json"
    original = descriptor.read_bytes()
    for field, replacement in [("admission_sha256", "0" * 64), ("reader_creation_filetime", "1"), ("reader_pid", 1),
                               ("receipt_utf8", "{}\r\n")]:
        obj = json.loads(original)
        obj[field] = replacement
        descriptor.write_bytes(json.dumps(obj).encode("ascii"))
        run([*baseline, "--native-publication", "2", native_pin], 2)
        run([*baseline, "--native-publication", "2", pin(descriptor)], 2)
    first = json.loads((journal / "native-01.json.publication.json").read_bytes())
    reused = json.loads(original)
    reused.update(reader_pid=first["reader_pid"], reader_creation_filetime=first["reader_creation_filetime"])
    descriptor.write_bytes(json.dumps(reused).encode())
    admitted = baseline.copy()
    admitted[admitted.index("--head-sha256") + 1] = pin(journal / "checkpoint-04.json")
    run([*admitted, "--native-publication", "2", pin(descriptor)], 2)
    descriptor.write_bytes(original)
    source_bytes = source.read_bytes()
    source.write_bytes((journal / "native-01.json").read_bytes())
    run([*baseline, "--native-publication", "2", native_pin], 2)
    older = json.loads(original)
    older["receipt_utf8"] = json.loads((journal / "native-01.json.publication.json").read_bytes())["receipt_utf8"]
    descriptor.write_bytes(json.dumps(older).encode())
    run([*baseline, "--native-publication", "2", pin(descriptor)], 2)
    descriptor.write_bytes(original)
    source.write_bytes(source_bytes)
    for change in ("boot", "birth"):
        doc = json.loads(source_bytes)
        if change == "boot":
            old = doc["boot_id"].encode()
            source.write_bytes(source_bytes.replace(old, b"f" * 32 if old != b"f" * 32 else b"e" * 32))
        else:
            birth = doc["targets"][0]["process_birth"]
            birth["creation_tick_100ns"] = str(int(birth["creation_tick_100ns"]) - 1)
            source.write_bytes(json.dumps(doc).encode())
        desc = json.loads(original)
        ack = json.loads(desc["receipt_utf8"])
        ack["source_sha256"] = ack["publication"]["source_sha256"] = pin(source)
        desc["receipt_utf8"] = json.dumps(ack) + "\r\n"
        descriptor.write_bytes(json.dumps(desc).encode())
        assert run([*REPLAY, source, "--sha256", pin(source), "--latency"], 0)["targets_with_finding"] == 1
        run([*baseline, "--native-publication", "2", pin(descriptor)], 2)
    descriptor.write_bytes(original)
    source.write_bytes(source_bytes)
    completed = journal / "checkpoint-03.json"
    saved = completed.read_bytes()
    event = json.loads(saved)
    proc = event["payload"]["process"]
    proc["exit_code"] = 2
    channel = proc["stdout"]
    other = base64.b64decode(channel["base64"]) + b"\n"
    other_sha = hashlib.sha256(other).hexdigest()
    channel.update(byte_count=len(other), original_sha256=other_sha, retained_sha256=other_sha, base64=base64.b64encode(other).decode())
    completed.write_bytes(json.dumps(event).encode())
    try:
        earlier = baseline.copy()
        earlier[earlier.index("--head-sha256") + 1] = pin(completed)
        assert run(earlier, 1)["attempts"][0]["publication_receipt_sha256"] == other_sha
        first_pin = pin(journal / "native-01.json.publication.json")
        run([*earlier, "--native-publication", "1", first_pin], 2)
        prefix = other[:24]
        prefix_sha = hashlib.sha256(prefix).hexdigest()
        channel.update(byte_count=len(prefix), original_sha256=prefix_sha, retained_sha256=prefix_sha, base64=base64.b64encode(prefix).decode())
        completed.write_bytes(json.dumps(event).encode())
        earlier[earlier.index("--head-sha256") + 1] = pin(completed)
        retained = run([*earlier, "--native-publication", "1", first_pin], 1)
        assert retained["attempts"][0]["status"] == "reader_error" and retained["attempts"][0]["publication_receipt_sha256"] is None
        assert retained["native_publication"]["observations"]["report_publication_witnessed"]
    finally:
        completed.write_bytes(saved)
    for path in (source, descriptor):
        alias = tmp / (path.name + ".alias")
        os.link(path, alias)
        digest = pin(path)
        with alias.open("ab") as sink:
            cmd = [*STUDY, "recover", f"--journal={journal}", "--help"]
            p = subprocess.run(cmd, stdout=sink, stderr=sink, timeout=10)
        assert p.returncode == 2 and pin(path) == digest
    witnesses = tmp / "independent witnesses"
    witness = next(witnesses.glob("*.hunt-witness"))
    alias = tmp / "old-witness-alias"
    os.link(witness, alias)
    digest = pin(witness)
    with alias.open("ab") as sink:
        p = subprocess.run([*STUDY, "capture", "--native-witness-dir", witnesses, "--help"], stdout=sink, stderr=sink, timeout=10)
    assert p.returncode == 2 and pin(witness) == digest
    print("Swapped sources, publications from another admission, conflicting reader identities and redirected evidence were rejected.", flush=True)


def compete(exe, tmp):
    evidence, pins = tmp / "native evidence", tmp / "separate pins"
    evidence.mkdir()
    pins.mkdir()
    admission = "e" * 64
    with CONTROL["child"]() as target, ExitStack() as stack:
        args = [exe, "--hunt-process-burden", "2", "1000", *CONTROL["identity"](target), "--latency", "--notify-round"]
        sources = [evidence / "one.json", evidence / "two.json"]
        racers = [stack.enter_context(subprocess.Popen([*args, "--output", path, "--witness-publication", admission, pins],
                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)) for path in sources]
        for proc in racers:
            assert proc.stderr.readline().strip() == b"hunt-burden-round 1"
        results = [proc.communicate(timeout=15) for proc in racers]
        assert sorted(p.returncode for p in racers) == [0, 2]
        winner = next(i for i, p in enumerate(racers) if p.returncode == 0)
        winning_file = sources[winner].with_name(sources[winner].name + ".publication.json")
        assert pin(winning_file) == witness_pin(pins, admission)
        record = json.loads(winning_file.read_bytes())
        assert record["reader_pid"] == racers[winner].pid and record["receipt_utf8"].encode() == results[winner][0]
        assert json.loads(results[winner][0])["source_sha256"] == pin(sources[winner]) and not results[1-winner][0]
        unused = evidence / "unused.json"
        for sig, location in [(admission, pins), ("bad-pin", pins), ("f" * 64, evidence)]:
            run([*args, "--output", unused, "--witness-publication", sig, location], 2)
            assert not unused.exists()
    print("Two publishing readers raced for one witness. Only the winning reader's stdout and source matched its immutable digest.", flush=True)


def partial(exe, tmp):
    witnesses = tmp / "partial witnesses"
    witnesses.mkdir()
    with CONTROL["child"]() as target:
        cmd, package, directory, plan = TEST["command"](exe, tmp, "partial", [target], [150, 10000], 750)
    p = subprocess.run([*cmd, "--native-witness-dir", witnesses], capture_output=True, timeout=20)
    assert p.returncode == 1, p.stderr[-200:]
    capture = json.loads(p.stdout)
    pub, = capture["confirmed_native_publications"]
    assert pub["attempt"] == 2 and witness_pin(witnesses, pub["admission_sha256"]) == pub["native_publication_sha256"]
    assert len(list(witnesses.glob("*.hunt-witness"))) == 1
    query = TEST["read"](directory, plan, capture["journal_head_sha256"])
    result = run([*query, "--native-publication", "2", pub["native_publication_sha256"]], 1)
    assert [a["status"] for a in result["attempts"]] == ["timed_out", "partial_source"]
    assert result["completed_attempts"] == 2 and result["reconstructed_package_sha256"] == pin(package)
    assert not result["native_publication"]["observations"]["complete"] and result["native_publication"]["observations"]["targets_with_finding"] == 0
    assert json.loads((directory / "checkpoint-00.json").read_bytes())["schema"] == "kn.hunt_observation_checkpoint.v2"
    legacy = tmp / "ordinary journal"
    cmd[cmd.index("--journal") + 1] = legacy
    cmd[cmd.index("--output") + 1] = tmp / "ordinary package"
    p = subprocess.run(cmd, capture_output=True, timeout=20)
    assert p.returncode == 1
    assert json.loads((legacy / "checkpoint-00.json").read_bytes())["schema"] == "kn.hunt_observation_checkpoint.v1"
    run([*TEST["read"](legacy, plan, json.loads(p.stdout)["journal_head_sha256"]), "--native-publication", "2", pub["native_publication_sha256"]], 2)
    print("A real timeout left no native witness; a later partial source kept its exact receipt and the original v1 package.", flush=True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--hold-start"]:
        raise SystemExit(hold_supervisor(sys.argv[2:]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    exe = parser.parse_args().exe.resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        journal, args, head = interrupt(exe, root)
        faults(root, journal, args, head)
        compete(exe, root)
        partial(exe, root)
