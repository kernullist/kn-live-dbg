"""Exercise signed native runs, independent process output and offline corroboration."""
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from xml.etree import ElementTree
from zlib import crc32

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

import retained_corpus as archive


HERE = Path(__file__).resolve().parent
types = runpy.run_path(str(HERE / "test-event-type-corpus.py"))
fixture, cli = types["fixture"], types["cli"]
CONFIG = b'["qe","{source}","/lf:true","/q:*[System[EventRecordID={number}]]","/f:xml","/c:2","/uni:true"]'
NONCE = "65" * 32


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")


def extent(raw):
    return dict(byte_count=len(raw), original_sha256=sha(raw), retained_sha256=sha(raw))


def identity(raw, index):
    return dict(volume_serial="a1" * 8, file_id=f"{index:032x}", file_bytes=len(raw), opened_path_sha256=f"{index:064x}")


def seal_control(root, cohort, name, body, key, members, *, edit=None):
    signed = dict(schema="kn.windows_event_reader_execution.v1", body=deepcopy(body), public_key=key.public_key().public_bytes_raw().hex(),
                  signature=key.sign(b"kn.windows_event_reader_execution.v1\0" + canonical(body)).hex())
    if edit:
        edit(signed)
    originals = []
    for pin, raw in members.items():
        path = root / (pin + ".blob")
        path.write_bytes(raw)
        originals.append(path)
    path = root / (name + ".knbench")
    saved = archive.seal(path, cohort.cp.read_bytes(), canonical(signed), originals, members.keys(), require_all=True)
    return ["--native-event-run", path, saved["package_sha256"], "--capture-nonce", NONCE,
            "--native-key-sha256", sha(key.public_key().public_bytes_raw())]


def make_control(cohort, xml, program):
    image = program.read_bytes()
    members = {sha(raw): raw for raw in (image, CONFIG, b"", *xml)}
    body = dict(source_package_sha256=cohort.receipt["package_sha256"], corpus_sha256=cohort.plan, capture_nonce=NONCE,
                os_build=26100, reader_sha256=sha(image), reader_identity=identity(image, 9),
                config_sha256=sha(CONFIG), timeout_ms=30000, sources={}, queries=[])
    for i, (case, raw) in enumerate(sorted(zip(cohort.corpus["cases"], xml), key=lambda pair: pair[0]["artifact_sha256"])):
        src = case["artifact_sha256"]
        body["sources"][src] = identity(cohort.available[src].read_bytes(), i + 1)
        times = dict(pid=1000+i, win32=0, created_100ns=str(1000+10*i), exited_100ns=str(1001+10*i),
                     kernel_100ns="0", user_100ns="0")
        argv = [arg.format(source="source.evtx", number=case["windows_event_record_id"]) for arg in json.loads(CONFIG)]
        entry = dict(state="exited", exit_code=0, final_exit_code=0, os_error=None, arguments_sha256=sha(canonical(argv)),
                     started_ns=str(i*10000), ended_ns=str(i*10000+9000),
                     image_binding=dict(status="matched", win32_status=0), process_times=times,
                     stdout=extent(raw), stderr=extent(b""))
        body["queries"].append(dict(artifact_sha256=src, windows_event_record_id=case["windows_event_record_id"], attempt=entry))
    return body, members


def corpus(root, selections, xml, program, name):
    cohort = types["TypeCohort"](root, selections, xml)
    pin = sha(program.read_bytes())
    cohort.available[pin] = program
    cohort.results["tool"].update(name="registered-reader", binary_sha256=pin, config_sha256=cohort.retain(CONFIG))
    cohort.replay(name, 0)
    return cohort


def portable(root, selections, xml, key):
    program = root / "inert-image.data"
    program.write_bytes(b"opaque image identity for a signed offline fixture")
    cohort = corpus(root, selections, xml, program, "portable-corpus")
    body, members = make_control(cohort, xml, program)
    base = cohort.replay_args()
    flags = seal_control(root, cohort, "signed", body, key, members)
    check = cli(base + flags, 0)
    assert check["outcomes_independently_replayed"] and not check["historical_submission_execution_authenticated"]
    assert types["tally"](check) == types["tally"](check["event_reader_execution"]) == (1, 1, 0, 0)
    assert check["event_reader_execution"]["reproduced_binary_assessments"] == 2
    assert cli(base + flags[:-1] + ["0"*64], 2) and cli(base + flags[:4] + ["1"*64] + flags[5:], 2)
    assert cli(base + flags + ["--native-reader-sha256", "f"*64], 2)
    assert cli(base + flags[:2] + ["0"*64] + flags[3:], 2)
    if os.name != "nt":
        denied = root / "not-created"
        assert cli(base + ["--native-event-capture", denied, "--native-reader-sha256", body["reader_sha256"],
                           "--native-signing-key", program, "--capture-nonce", NONCE], 2) and not denied.exists()
    recovery = root / "recovered.data"
    recovered = cli(base + flags + ["--get-original", sha(xml[0]), "--destination", recovery], 0)
    assert recovered["package_sha256"] == flags[2] and recovery.read_bytes() == xml[0]
    withheld = root / "untrusted-output"
    assert cli(base + flags[:-1] + ["0"*64, "--get-original", sha(xml[0]), "--destination", withheld], 2)
    assert not withheld.exists()
    assert cli(base + flags + ["--get-original", body["queries"][0]["artifact_sha256"], "--destination", root/"absent"], 2)
    invalid = seal_control(root, cohort, "tampered", body, key, members, edit=lambda signed: signed["body"].update(os_build=1))
    assert b"signature" in cli(base + invalid, 2)
    other = Ed25519PrivateKey.generate()
    wrong = seal_control(root, cohort, "other-key", body, other, members)
    assert b"untrusted" in cli(base + wrong[:-1] + [flags[-1]], 2)
    for name, change in (
            ("wrong-source", lambda b: b.update(source_package_sha256="0"*64)),
            ("missing-query", lambda b: b["queries"].pop()),
            ("moved-selector", lambda b: b["queries"][0].update(windows_event_record_id="12345")),
            ("other-command", lambda b: b["queries"][0]["attempt"].update(arguments_sha256="f"*64)),
            ("other-exit", lambda b: b["queries"][0]["attempt"].update(final_exit_code=23)),
            ("wrong-source-size", lambda b: next(iter(b["sources"].values())).update(file_bytes=0)),
            ("reused-process", lambda b: b["queries"][1]["attempt"].update(process_times=b["queries"][0]["attempt"]["process_times"])),
            ("reversed-clock", lambda b: b["queries"][0]["attempt"].update(started_ns="9001")),
            ("wrong-output-size", lambda b: b["queries"][0]["attempt"]["stdout"].update(byte_count=0))):
        broken = deepcopy(body)
        change(broken)
        assert cli(base + seal_control(root, cohort, name, broken, key, members), 2)
    wrong_members = dict(members)
    del wrong_members[sha(xml[0])]
    assert cli(base + seal_control(root, cohort, "missing-output", body, key, wrong_members), 2)
    # A completed but unbound process, a nonzero exit and a timeout provide no binary observation.
    for name, change, state in (
            ("wrong-path", lambda a: a["image_binding"].update(status="different_path"), "image_unconfirmed"),
            ("no-lifetime", lambda a: a["process_times"].update(win32=5, created_100ns=None, exited_100ns=None,
                                                               kernel_100ns=None, user_100ns=None), "lifetime_unconfirmed"),
            ("clock-step", lambda a: a["process_times"].update(exited_100ns="1"), "lifetime_unconfirmed"),
            ("timeout", lambda a: a.update(state="timed_out", exit_code=None), "timed_out"),
            ("exit-failure", lambda a: a.update(exit_code=23, final_exit_code=23), "reader_error")):
        altered = deepcopy(body)
        change(altered["queries"][0]["attempt"])
        report = cli(base + seal_control(root, cohort, name, altered, key, members), 1)
        execution = report["event_reader_execution"]
        assert execution["queries"][0]["status"] == state and execution["reproduced_binary_assessments"] == 1
        assert sum(s["metrics"]["cases"] for s in execution["scopes"]) == 2
    # Parse the native stream independently, then compare every byte with the submitted observation.
    previous = body["queries"][0]["attempt"]["stdout"]["retained_sha256"]
    raw = members[previous]
    for name, output, status in (("format-change", raw + b"\n", "read"),
                                 ("no-record", b"\xff\xfe", "no_event"),
                                 ("two-records", raw + raw, "invalid_xml"),
                                 ("large-output", b"x" * ((1 << 20) + 1), "output_over_limit")):
        updated = deepcopy(body)
        prefix = output[:1 << 20]
        updated["queries"][0]["attempt"]["stdout"] = dict(extent(output), retained_sha256=sha(prefix))
        available = dict(members)
        del available[previous]
        available[sha(prefix)] = prefix
        report = cli(base + seal_control(root, cohort, name, updated, key, available), 1)
        execution = report["event_reader_execution"]
        assert execution["queries"][0]["status"] == status and execution["reproduced_binary_assessments"] == 1
        assert sum(r["reader_stdout_matches_evidence"] for r in report["event_type_adjudication"]["cases"]) == 1
        if status == "read":
            assert types["tally"](execution) == (1, 1, 0, 0)
    mistaken = deepcopy(body)
    available = dict(members)
    for query in mistaken["queries"]:
        old = query["attempt"]["stdout"]["retained_sha256"]
        changed = types["change_xml"](available.pop(old), "EventID", "6" if old == sha(xml[0]) else "1")
        available[sha(changed)] = changed
        query["attempt"]["stdout"] = extent(changed)
    report = cli(base + seal_control(root, cohort, "mistaken-types", mistaken, key, available), 1)
    assert types["tally"](report["event_reader_execution"]) == (0, 0, 1, 1)
    assert report["event_reader_execution"]["reproduced_binary_assessments"] == 0
    print("Signed portable control verified. Changed trust, input, selector, lifetime and stream evidence were distinguished.", flush=True)


def capture(cohort, root, tag, key_path, key, program, expected=0, timeout=30000):
    path = root / (tag + ".knbench")
    flags = ["--native-event-capture", path, "--native-reader-sha256", sha(program.read_bytes()),
             "--native-signing-key", key_path, "--capture-nonce", NONCE, "--native-timeout-ms", str(timeout)]
    receipt = cli(cohort.replay_args() + flags, expected)
    assert receipt["controller_key_sha256"] == sha(key.public_key().public_bytes_raw())
    return ["--native-event-run", path, receipt["package_sha256"], "--native-key-sha256", receipt["controller_key_sha256"],
            "--capture-nonce", NONCE], flags


def native_failure_cases(root, selections, xml, pem, key, program):
    cohort = corpus(root, selections, xml, program, "failure-sources")
    source = cohort.corpus["cases"][0]["artifact_sha256"]
    cohort.replay("absent-source", 1, omit=[source])
    run, _ = capture(cohort, root, "missing-source-run", pem, key, program, expected=1)
    missing = cli(cohort.replay_args() + run, 1)
    execution = missing["event_reader_execution"]
    row = next(q for q in execution["queries"] if q["artifact_sha256"] == source)
    assert row["status"] == "original_missing" and row["attempt"] is None and execution["sources"][source] is None
    assert not missing["scopes"] and not execution["scopes"]

    invalid = cohort.retain(b"invalid event log control")
    cohort.corpus["cases"][0]["artifact_sha256"] = cohort.results["assessments"][0]["artifact_sha256"] = invalid
    cohort.replay("invalid-source", 1)
    run, _ = capture(cohort, root, "failed-reader-run", pem, key, program, expected=1)
    failed = cli(cohort.replay_args() + run, 1)["event_reader_execution"]
    row = next(q for q in failed["queries"] if q["artifact_sha256"] == invalid)
    attempt = row["attempt"]
    assert row["status"] == "reader_error" and attempt["final_exit_code"] == attempt["exit_code"] != 0
    assert attempt["stderr"]["byte_count"] > 0 and not failed["scopes"]
    diag = root / "recovered-diagnostic"
    pin = attempt["stderr"]["retained_sha256"]
    cli(cohort.replay_args() + run + ["--get-original", pin, "--destination", diag], 0)
    assert sha(diag.read_bytes()) == pin


def full_width_cases(root, selections, key):
    # The pinned one-record export stores its original EventRecordID once in the allocated payload.
    src, old_id, partition, group = selections[1]
    raw = bytearray(src.read_bytes())
    needle = struct.pack("<Q", int(old_id))
    chunk = memoryview(raw)[4096:]
    end = struct.unpack_from("<I", chunk, 48)[0]
    assert len(chunk) == 65536 and raw.count(needle) == 1 and 512 <= chunk.tobytes().index(needle) < end - 7
    highest = (1 << 64) - 1
    struct.pack_into("<Q", raw, raw.index(needle), highest)
    struct.pack_into("<I", chunk, 52, crc32(chunk[512:end]))
    struct.pack_into("<I", chunk, 124, crc32(bytes(chunk[:120]) + bytes(chunk[128:512])))
    wide = root / "maximum-record.evtx"
    wide.write_bytes(raw)
    selected = [selections[0], (wide, str(highest), partition, group)]
    normal = json.loads(CONFIG)
    upper = normal.copy()
    upper[3] = "/q:*[System[EventRecordID>18446744073709551614]]"
    policy = canonical(dict(default=normal, uint64_max=upper))
    if os.name == "nt":
        from etl_reader_process import WindowsFiles
        program = WindowsFiles().system_directory / "wevtutil.exe"
        # Enumerate the high record without a number predicate to obtain independent expected bytes.
        observations = [subprocess.check_output([program, "qe", p, "/lf:true", q, "/f:xml", "/c:2", "/uni:true"], timeout=45)
                        for (p, _, _, _), q in zip(selected, (f"/q:*[System[EventRecordID={selected[0][1]}]]", "/q:*"))]
    else:
        program = root / "inert-image.data"
        observations = [types["reader_xml"](p, n, eid) for (p, n, _, _), eid in zip(selected, (1, 6))]
    assert ElementTree.fromstring(observations[1]).findtext("{*}System/{*}EventRecordID") == str(highest)
    cohort = types["TypeCohort"](root, selected, observations)
    cohort.results["tool"].update(binary_sha256=cohort.retain(program.read_bytes()), config_sha256=cohort.retain(policy))
    cohort.replay("registered-maximum", 0)
    body, members = make_control(cohort, observations, program)
    body["config_sha256"] = sha(policy)
    del members[sha(CONFIG)]
    members[sha(policy)] = policy
    row = next(q for q in body["queries"] if q["windows_event_record_id"] == str(highest))
    numeric_command = row["attempt"]["arguments_sha256"]
    row["attempt"]["arguments_sha256"] = sha(canonical([arg.format(source="source.evtx") for arg in upper]))
    proof = seal_control(root, cohort, "full-width-signed", body, key, members)
    assert types["tally"](cli(cohort.replay_args() + proof, 0)) == (1, 1, 0, 0)
    row["attempt"]["arguments_sha256"] = numeric_command
    assert cli(cohort.replay_args() + seal_control(root, cohort, "wrong-maximum-command", body, key, members), 2)
    if os.name == "nt":
        proof, _ = capture(cohort, root, "measured-maximum", root / "controller.pem", key, program)
        report = cli(cohort.replay_args() + proof, 0)
        assert report["event_reader_execution"]["confirmed_submitted_decisions"] == 2
        # Select the adjacent number in the same log. Then select the maximum in the original low-numbered log.
        cohort.corpus["cases"][1]["windows_event_record_id"] = str(highest - 1)
        for name in ("adjacent", "absent-maximum"):
            if name == "absent-maximum":
                pin = cohort.retain(src.read_bytes())
                cohort.corpus["cases"][1].update(artifact_sha256=pin, windows_event_record_id=str(highest))
                cohort.results["assessments"][1]["artifact_sha256"] = pin
                cohort.results["tool"]["config_sha256"] = cohort.retain(CONFIG)
            cohort.replay(name, 1)
            proof, _ = capture(cohort, root, name + "-run", root / "controller.pem", key, program)
            result = cli(cohort.replay_args() + proof, 1)["event_reader_execution"]
            assert result["config_sha256"] == sha(policy) and not result["scopes"]
            assert {q["status"] for q in result["queries"]} == {"read", "no_event"}
    print("Verified the maximum UInt64 record and its exact selection configuration.", flush=True)


def live(root, selections, key):
    from etl_reader_process import WindowsFiles
    program = WindowsFiles().system_directory / "wevtutil.exe"
    xml = []
    for path, number, _, _ in selections:
        cmd = [program, "qe", path, "/lf:true", f"/q:*[System[EventRecordID={number}]]", "/f:xml", "/c:2", "/uni:true"]
        proc = subprocess.run(cmd, capture_output=True, timeout=45, check=True)
        assert proc.stderr == b"" and proc.stdout.startswith(b"\xff\xfe")
        xml.append(proc.stdout)
    pem = root / "controller.pem"
    pem.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    c = corpus(root, selections, xml, program, "registered-wevtutil")
    flags, creation = capture(c, root, "actual-run", pem, key, program)
    report = cli(c.replay_args() + flags, 0)
    assert report["outcomes_independently_replayed"] and types["tally"](report) == (1, 1, 0, 0)
    native = report["event_reader_execution"]
    assert native["confirmed_submitted_decisions"] == 2 and types["tally"](native) == types["tally"](report)
    assert all(q["attempt"]["image_binding"]["status"] == "matched" and q["attempt"]["process_times"]["win32"] == 0 for q in native["queries"])
    assert len({(q["attempt"]["process_times"]["pid"], q["attempt"]["process_times"]["created_100ns"]) for q in native["queries"]}) == 2
    assert {q["attempt"]["stdout"]["original_sha256"] for q in native["queries"]} == set(map(sha, xml))
    before = flags[1].read_bytes()
    assert cli(c.replay_args() + creation, 2) and flags[1].read_bytes() == before
    bad_path = root / "wrong-expected.knbench"
    bad_flags = creation.copy()
    bad_flags[1], bad_flags[3] = bad_path, "0"*64
    assert b"expected SHA-256" in cli(c.replay_args() + bad_flags, 2) and not bad_path.exists()
    control = root / "unused-image.data"
    control.write_bytes(b"unexecuted producer control")
    other = corpus(root, selections, xml, control, "unexecuted-producer")
    assert cli(other.replay_args() + flags, 2)
    other_flags, _ = capture(other, root, "control-run", pem, key, program)
    wrong = cli(other.replay_args() + other_flags, 1)
    actual = wrong["event_reader_execution"]
    assert not actual["declared_reader_matches"] and actual["reproduced_binary_assessments"] == 0
    assert types["tally"](wrong) == (0, 0, 0, 1) and types["tally"](actual) == (1, 1, 0, 0)
    other.results["tool"].update(binary_sha256=other.retain(program.read_bytes()), config_sha256=other.retain(b"different query"))
    other.replay("different-config", 0)
    cfg, _ = capture(other, root, "different-config-run", pem, key, program)
    config = cli(other.replay_args() + cfg, 1)["event_reader_execution"]
    assert config["declared_reader_matches"] and not config["declared_config_matches"]
    assert config["reproduced_binary_assessments"] == 0 and types["tally"](config) == (1, 1, 0, 0)
    # Reusing a source registration across two tasks launches it just once.
    cases, rows = c.corpus["cases"], c.results["assessments"]
    cases.append(dict(cases[0], id="also-record-one", task="other-rule", truth="positive",
                      truth_ref_sha256=c.retain(fixture["encode"](dict(types["RULE"], event_id=1)))))
    rows.append(dict(rows[0], case_id="also-record-one", outcome="positive"))
    c.replay("two-tasks", 0)
    selected, _ = capture(c, root, "shared-query-run", pem, key, program)
    measured = cli(c.replay_args() + selected, 0)["event_reader_execution"]
    assert len(measured["queries"]) == 2 and measured["confirmed_submitted_decisions"] == 3
    rows.clear()
    c.replay("no-submissions", 1)
    blank, _ = capture(c, root, "fresh-observations", pem, key, program)
    fresh = cli(c.replay_args() + blank, 1)
    assert types["tally"](fresh) == (0, 0, 0, 2) and types["tally"](fresh["event_reader_execution"]) == (2, 1, 0, 0)
    native_failure_cases(root, selections, xml, pem, key, program)
    print("Native wevtutil stdout and two process lifetimes verified. An unexecuted image received no credit. Separate native scores survived absent submissions.", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    args.fixtures.mkdir(parents=True, exist_ok=True)
    files = dict(fixture["AUDITS"]["published_archives"](args.fixtures, args.download))
    selections = fixture["split"](files["audit-a"].resolve(), "18762", files["audit-b"].resolve(), "24350")
    xml = [types["reader_xml"](row[0], row[1], event_id) for row, event_id in zip(selections, (1, 6))]
    with tempfile.TemporaryDirectory() as temp:
        root, key = Path(temp), Ed25519PrivateKey.generate()
        portable(root, selections, xml, key)
        if os.name == "nt":
            live(root, selections, key)
        full_width_cases(root, selections, key)


if __name__ == "__main__":
    main()
