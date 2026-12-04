"""Verify original event submissions, their independently filed bytes and separately executed repetitions."""
import argparse
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
import tempfile
from xml.etree import ElementTree as ET

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat


HERE = Path(__file__).resolve().parent
reader = runpy.run_path(str(HERE / "test-event-reader-execution.py"))
types = reader["types"]
cli, sha, canonical = (reader[k] for k in ("cli", "sha", "canonical"))
SIGNED = "kn.windows_event_submission.v1"
MODE = ["--event-submission"]


def registration(root, selected, program, *, shared=False, omit=()):
    cohort = types["TypeCohort"](root, selected, [b"", b""])
    image = sha(program.read_bytes())
    cohort.available[image] = program
    cohort.results["tool"].update(name="operator-label", version="registered-label", binary_sha256=image,
                                  config_sha256=cohort.retain(reader["CONFIG"]))
    cohort.results["assessments"] = []
    if shared:
        rule = cohort.retain(canonical(dict(types["RULE"], event_id=1)))
        cohort.corpus["cases"].append(dict(cohort.corpus["cases"][0], id="other-rule", task="event-id-one",
                                           truth_ref_sha256=rule, truth="positive"))
    cohort.replay("registration", 1, omit=omit)
    return cohort


def fixture_submission(root, cohort, image, xml, key, name, outcomes, edit=None):
    body, objects = reader["make_control"](cohort, xml, image)
    binary = sha(image.read_bytes())
    stdout = {(q["artifact_sha256"], q["windows_event_record_id"]): q["attempt"]["stdout"]["original_sha256"] for q in body["queries"]}
    results = dict(schema="kn.benchmark_results.v1", corpus_sha256=cohort.plan, run_id=cohort.results["run_id"],
                   tool=dict(name="wevtutil", version=binary, binary_sha256=binary, config_sha256=sha(reader["CONFIG"])),
                   assessments=[dict(case_id=c["id"], artifact_sha256=c["artifact_sha256"], holes_sha256=c["holes_sha256"],
                                     outcome=outcome, evidence_sha256=stdout[c["artifact_sha256"], c["windows_event_record_id"]], elapsed_us=9)
                                for c, outcome in zip(cohort.corpus["cases"], outcomes, strict=True)])
    if edit:
        edit(results)
    raw = canonical(results)
    body.update(host_enrollment=None, results_sha256=sha(raw))
    objects[sha(raw)] = raw
    return reader["seal_control"](root, cohort, name, body, key, objects, schema=SIGNED), raw


def portable(root, selected, xml):
    image = root / "controlled-image.bin"
    image.write_bytes(b"portable independently signed control")
    key = Ed25519PrivateKey.generate()
    cohort = registration(root, selected, image)
    base = cohort.replay_args()
    run, raw = fixture_submission(root, cohort, image, xml, key, "issued", ("negative", "positive"))
    filed = root / "independently-filed.json"
    filed.write_bytes(raw)
    proof = base + MODE + run
    report = cli(proof + ["--submitted-results", filed, sha(raw)], 0)
    assert report["historical_submission_execution_authenticated"] and not report["outcomes_independently_replayed"]
    assert report["event_submission"]["confirmed_processes"] == 2 and types["tally"](report) == (1, 1, 0, 0)
    assert report["results_sha256"] == sha(raw) and report["event_submission"]["external_submission"]["matches_signed_results"]
    body, members = reader["make_control"](cohort, xml, image)
    legacy = reader["seal_control"](root, cohort, "repeated", body, key, members)
    regular = cli(base + legacy, 1)
    assert not regular["historical_submission_execution_authenticated"] and regular["event_reader_execution"]["reproduced_binary_assessments"] == 0
    for wrong in (base + run, base + MODE + legacy, proof[:-1] + ["0"*64], base + MODE + run[:4] + ["a"*64] + run[5:],
                  proof + ["--submitted-results", filed, "0"*64], base + legacy + ["--submitted-results", filed, sha(raw)]):
        cli(wrong, 2)
    altered = json.loads(raw)
    altered["assessments"][0]["elapsed_us"] += 1
    modified = canonical(altered)
    filed.write_bytes(modified)
    report = cli(proof + ["--submitted-results", filed, sha(modified)], 1)
    assert not report["historical_submission_execution_authenticated"] and not report["scopes"]
    assert report["event_submission"]["signed_results_authenticated"] and report["event_submission"]["confirmed_processes"] == 2
    formatted = json.dumps(json.loads(raw), indent=2).encode()
    filed.write_bytes(formatted)
    assert not cli(proof + ["--submitted-results", filed, sha(formatted)], 1)["scopes"]
    alias = root / "filing-alias"
    os.link(filed, alias)
    with alias.open("ab") as output:
        denied = subprocess.run([sys.executable, "-B", HERE / "evaluate-corpus.py", *proof, "--submitted-results", filed,
                                 sha(formatted), "--invalid"], stdout=output, stderr=subprocess.PIPE, timeout=15)
    assert denied.returncode == 2 and not denied.stderr and filed.read_bytes() == formatted
    for name, edit in (("clock", lambda doc: doc["assessments"][1].update(elapsed_us=8)),
                       ("verdict", lambda doc: doc["assessments"][0].update(outcome="positive")),
                       ("stream", lambda doc: doc["assessments"][0].update(evidence_sha256=sha(xml[1]))),
                       ("label", lambda doc: doc["tool"].update(name="another-program")),
                       ("omitted", lambda doc: doc["assessments"].pop())):
        wrong, _ = fixture_submission(root, cohort, image, xml, key, name, ("negative", "positive"), edit)
        assert b"historical query outputs" in cli(base + MODE + wrong, 2)
    changed = [types["change_xml"](xml[0], "EventID", "6"), xml[1]]
    wrong_reader, _ = fixture_submission(root, cohort, image, changed, key, "real-misprediction", ("positive", "positive"))
    mistake = cli(base + MODE + wrong_reader, 0)
    assert mistake["historical_submission_execution_authenticated"] and types["tally"](mistake) == (1, 0, 1, 0)
    assert mistake["event_type_adjudication"]["different_event_types"] == 1
    wrong_origin, _ = fixture_submission(root, cohort, image, xml[::-1], key, "different-origins", ("positive", "negative"))
    unbound = cli(base + MODE + wrong_origin, 1)
    assert unbound["event_submission"]["confirmed_processes"] == 2 and unbound["event_submission"]["bound_binary_decisions"] == 0
    assert not unbound["historical_submission_execution_authenticated"]
    for state in ("reader_error", "image_unconfirmed", "lifetime_unconfirmed"):
        body, members = reader["make_control"](cohort, xml, image)
        doc = json.loads(raw)
        row = doc["assessments"][0]
        attempt = next(q["attempt"] for q in body["queries"] if q["artifact_sha256"] == row["artifact_sha256"])
        if state == "reader_error":
            attempt.update(exit_code=5, final_exit_code=5)
        elif state == "image_unconfirmed":
            attempt["image_binding"]["status"] = "different_path"
        else:
            attempt["process_times"]["exited_100ns"] = "1"
        row.update(evidence_sha256=None, outcome="error" if state == "reader_error" else "unavailable")
        contents = canonical(doc)
        members[sha(contents)] = contents
        body.update(host_enrollment=None, results_sha256=sha(contents))
        failed = reader["seal_control"](root, cohort, state, body, key, members, schema=SIGNED)
        historical = cli(base + MODE + failed, 1)
        assert historical["event_submission"]["signed_results_authenticated"]
        assert historical["historical_submission_execution_authenticated"] == (state == "reader_error")
        assert sum(q["execution_confirmed"] for q in historical["event_submission"]["queries"]) == 1 + int(state == "reader_error")
    print("Verified independently filed submission bytes, re-signed alterations, original latency and a genuine scored reader error.", flush=True)


def keys(root, name):
    key = Ed25519PrivateKey.generate()
    path = root / (name + ".pem")
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return path, sha(key.public_key().public_bytes_raw())


def native(root, selected):
    from etl_reader_process import WindowsFiles
    image = WindowsFiles().system_directory / "wevtutil.exe"
    cohort = registration(root, selected, image, shared=True)
    base = cohort.replay_args()
    pem, public = keys(root, "submitter")
    nonce = secrets.token_hex(32)
    run = root / "original.knbench"
    capture = ["--native-event-capture", run, "--native-signing-key", pem, "--native-reader-sha256", sha(image.read_bytes()), "--capture-nonce", nonce]
    saved = cli(base + MODE + capture, 0)
    assert (saved["registered_queries"], saved["successful_process_exits"], saved["submitted_cases"], saved["binary_decisions"]) == (2, 2, 3, 3)
    cli(base + MODE + capture, 2)
    flags = ["--native-event-run", run, saved["package_sha256"], "--native-key-sha256", public, "--capture-nonce", nonce]
    signed = base + MODE + flags
    filed = root / "issued-results.json"
    get = signed + ["--get-original", saved["results_sha256"], "--destination", filed]
    cli(get, 0)
    cli(get, 2)
    raw = filed.read_bytes()
    assert sha(raw) == saved["results_sha256"]
    report = cli(signed + ["--submitted-results", filed, sha(raw)], 0, interpreter_flags=("-I",))
    doc = json.loads(raw)
    assert report["historical_submission_execution_authenticated"] and types["tally"](report) == (2, 1, 0, 0)
    assert doc["tool"]["name"] == "wevtutil" and doc["tool"]["version"] == sha(image.read_bytes())
    first, second, same = doc["assessments"]
    assert [r["outcome"] for r in (first, second, same)] == ["negative", "positive", "positive"]
    assert (first["evidence_sha256"], first["elapsed_us"]) == (same["evidence_sha256"], same["elapsed_us"])
    attempts = {(q["artifact_sha256"], q["windows_event_record_id"]): q["attempt"] for q in report["event_submission"]["queries"]}
    for (source, number, _, _), row in zip(selected, (first, second), strict=True):
        # Independent unfiltered enumeration checks the selected record. The exact native stdout is recovered separately.
        all_xml = subprocess.check_output([image, "qe", source, "/lf:true", "/f:xml", "/e:Events", "/uni:true"], timeout=30)
        original, = [e for e in ET.fromstring(all_xml) if e.findtext("{*}System/{*}EventRecordID") == number]
        pin = row["evidence_sha256"]
        path = root / (pin + ".xml")
        cli(signed + ["--get-original", pin, "--destination", path], 0)
        observed = ET.fromstring(path.read_bytes())
        assert sha(path.read_bytes()) == pin and observed.findtext("{*}System/{*}EventID") == original.findtext("{*}System/{*}EventID")
        attempt = attempts[row["artifact_sha256"], number]
        assert row["elapsed_us"] == (int(attempt["ended_ns"]) - int(attempt["started_ns"])) // 1000
        cohort.available[pin] = path
    cohort.results = doc
    imported = cohort.replay("filed", 0)
    assert imported["results_sha256"] == sha(raw)
    repeat_pem, repeat_pub = keys(root, "later-reader")
    repeat_nonce = secrets.token_hex(32)
    repeat = root / "later.knbench"
    repeated = cli(cohort.replay_args() + ["--native-event-capture", repeat, "--native-signing-key", repeat_pem,
                   "--native-reader-sha256", doc["tool"]["binary_sha256"], "--capture-nonce", repeat_nonce], 0)
    later = cli(cohort.replay_args() + ["--native-event-run", repeat, repeated["package_sha256"],
                "--native-key-sha256", repeat_pub, "--capture-nonce", repeat_nonce], 0)
    assert later["outcomes_independently_replayed"] and later["event_reader_execution"]["reproduced_binary_assessments"] == 3
    assert later["results_sha256"] == report["results_sha256"] and not later["historical_submission_execution_authenticated"]
    forbidden = root / "retroactive.knbench"
    cli(cohort.replay_args() + MODE + [capture[0], forbidden, *capture[2:]], 2)
    assert not forbidden.exists()
    partial = root / "partial"
    partial.mkdir()
    missing = registration(partial, selected, image, omit=(first["artifact_sha256"],))
    broken = partial / "partial.knbench"
    partial_nonce = secrets.token_hex(32)
    saved = cli(missing.replay_args() + MODE + [capture[0], broken, *capture[2:-1], partial_nonce], 1)
    partial_report = cli(missing.replay_args() + MODE + ["--native-event-run", broken, saved["package_sha256"],
                         "--native-key-sha256", public, "--capture-nonce", partial_nonce], 1)
    assert not partial_report["historical_submission_execution_authenticated"] and not partial_report["scopes"]
    assert partial_report["event_submission"]["confirmed_processes"] == 1 and partial_report["event_submission"]["signed_results_authenticated"]
    missing.results["tool"]["config_sha256"] = missing.retain(b"changed registered configuration")
    missing.replay("unregistered-configuration", 1)
    wrong_config = partial / "wrong-config.knbench"
    cli(missing.replay_args() + MODE + [capture[0], wrong_config, *capture[2:]], 2)
    assert not wrong_config.exists()
    print("Native issuance produced 3 filed assessments from 2 process lifetimes. A second key reproduced all 3; a missing original retained its unexecuted case.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    files = dict(reader["fixture"]["AUDITS"]["published_archives"](args.fixtures, False))
    selected = reader["fixture"]["split"](files["audit-a"], "18762", files["audit-b"], "24350")
    xml = [types["reader_xml"](source, n, expected) for (source, n, _, _), expected in zip(selected, (1, 6), strict=True)]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        portable(root, selected, xml)
        if os.name == "nt":
            local = root / "local"
            local.mkdir()
            native(local, selected)
