"""Replay heldout event selections, including native Windows log exports."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

import retained_windows_events as events


HERE = Path(__file__).resolve().parent
EVALUATOR = HERE / "evaluate-corpus.py"
AUDITS = runpy.run_path(str(HERE / "test-etl-driver-load.py"))
FIXTURES = runpy.run_path(str(HERE / "test-corpus-evaluator.py"))
encode, sha = FIXTURES["encode"], FIXTURES["sha"]
ORIGINS = {"18766": "cb3d22409c4915749bb365f40e734ef6d242e45c53a6e27073d7dbbbb32fe776",
           "24350": "e0cd341f995673b20b046d7246cfac49efc6630046ba73188fe62a37fc39335f"}


def cli(command, expected, *, interpreter_flags=()):
    result = subprocess.run([sys.executable, *interpreter_flags, "-B", EVALUATOR, *command],
                            capture_output=True, timeout=150)
    assert result.returncode == expected, (result.returncode, expected, result.stderr[:500])
    if expected == 2:
        assert not result.stdout and b"Traceback" not in result.stderr
        return result.stderr
    assert not result.stderr
    return json.loads(result.stdout)


class Cohort:
    def __init__(self, root, cases):
        self.root = root
        self.corpus, self.results = FIXTURES["fixture"]()
        base, assessment = self.corpus["cases"][0], self.results["assessments"][0]
        self.corpus.update(schema="kn.benchmark_corpus.v3", cases=[])
        self.results["assessments"] = []
        self.originals = {}
        for i, (source, record, part, group) in enumerate(cases):
            pin = AUDITS["pin"](source)
            self.originals[pin] = source
            key = f"event-{i}"
            case = dict(base, id=key, artifact_sha256=pin, windows_event_record_id=record, partition=part,
                        family="family-" + part, independence_group=group, unit="event", task="record-presence",
                        truth_ref_sha256=sha("shared test declaration"), holes_sha256=sha("[]"))
            self.corpus["cases"].append(case)
            self.results["assessments"].append(dict(assessment, case_id=key, artifact_sha256=pin,
                                                     holes_sha256=case["holes_sha256"], evidence_sha256=sha("test assessment")))

    def documents(self):
        raw = encode(self.corpus)
        self.plan = hashlib.sha256(raw).hexdigest()
        self.results["corpus_sha256"] = self.plan
        self.cp, self.rp = self.root / "plan.json", self.root / "results.json"
        self.cp.write_bytes(raw)
        self.rp.write_bytes(encode(self.results))
        return ["--corpus", self.cp, "--results", self.rp]

    def pack(self, name, *, missing=None, support=None):
        cmd = self.documents()
        self.archive = self.root / (name + ".knbench")
        cmd.extend(("--plan-sha256", self.plan, "--write-archive", self.archive))
        values = support
        if values is None:
            values = ["shared test declaration", "[]", "no-real-binary", "fixture-policy"]
            if self.results["assessments"]:
                values.append("test assessment")
        for value in values:
            path = self.root / (sha(value) + ".txt")
            path.write_bytes(value.encode())
            cmd.extend(("--original", path))
        for source in self.originals.values():
            if source != missing:
                cmd.extend(("--original", source))
        self.receipt = cli(cmd, 0)
        assert self.receipt["package_sha256"] == AUDITS["pin"](self.archive)
        return self.replay_args()

    def replay_args(self):
        return ["--archive-corpus", self.archive, "--sha256", self.receipt["package_sha256"], "--plan-sha256", self.plan]


def check_report(args, code):
    report = cli(args, code)
    check = report["event_partition_check"]
    assert report["schema"] == "kn.benchmark_event_partition_report.v1" and check["verified"] == (code == 0)
    assert not report["ground_truth_authenticated"] and not report["outcomes_independently_replayed"]
    assert not report["independent_detection_validation"] and not report["target_probed"]
    assert bool(report["scopes"]) == (code == 0)
    return check


def split(a, number_a, b, number_b):
    return [(a, number_a, "development", "dev"), (b, number_b, "heldout", "test")]


def portable(root, a, b):
    copies = [root / name for name in ("private-a.evtx", "private-b.evtx")]
    for source, target in zip((a, b), copies):
        shutil.copyfile(source, target)
    ca = Cohort(root, split(copies[0], "18766", copies[1], "24350"))
    assert b"retained archive replay" in cli(ca.documents(), 2)
    cmd = ca.pack("disjoint")
    for target in copies:
        target.unlink()
    proven = check_report(cmd, 0)
    expected = [ORIGINS[k] for k in ("18766", "24350")]
    assert [r["recorded_origin_sha256"] for r in proven["cases"]] == expected
    pop = proven["source_population"]
    assert (pop["development_distinct_origins"], pop["heldout_distinct_origins"], pop["shared_origin_count"]) == (8, 1, 0)
    assert proven["resolved_cases"] == proven["registered_cases"] == 2 and not proven["issues"]
    assert cli(cmd, 0)["scopes"][1]["metrics"]["true_positives"] == 1
    # The package reader needs neither the original plan location nor the writer's remaining files.
    ca.cp.unlink()
    ca.rp.unlink()
    assert check_report(cmd, 0) == proven
    unavailable = cli(cmd, 1, interpreter_flags=("-E", "-S"))["event_partition_check"]
    assert unavailable["resolved_cases"] == 0 and {r["status"] for r in unavailable["cases"]} == {"reader_unavailable"}
    assert cli(cmd[:-1] + ["0" * 64], 2) and cli(cmd[:3] + ["f" * 64] + cmd[4:], 2)
    recovered = root / "recovered.evtx"
    back = cli(cmd + ["--get-original", AUDITS["pin"](a), "--destination", recovered], 0)
    assert back["original_sha256"] == AUDITS["pin"](recovered) == AUDITS["pin"](a)

    padded = root / "reserved.evtx"
    padded.write_bytes(a.read_bytes() + bytes(events.CHUNK))
    for i, (first, second, selected_overlap) in enumerate((("18766", "18766", True), ("18762", "18769", False))):
        other = Cohort(root, split(a, first, padded, second))
        check = check_report(other.pack("overlap" + str(i)), 1)
        assert check["resolved_cases"] == 2 and check["source_population"]["shared_origin_count"] == 8
        assert ("crosses_partitions" in check["issues"]) == selected_overlap
        assert "source_events_cross_partitions" in check["issues"]
        assert len(check["source_population"]["shared_origin_examples"]) == 8
    same = split(a, "18766", b, "24350")
    same.append((padded, "18766", "development", "dev"))
    check = check_report(Cohort(root, same).pack("same-group"), 0)
    assert check["resolved_cases"] == 3 and check["distinct_selected_origins"] == 2
    assert len(check["repeated_origins"]) == 1 and not check["repeated_origins"][0]["different_decoded_xml"]
    same[-1] = (*same[-1][:3], "additional-group")
    assert check_report(Cohort(root, same).pack("extra-group"), 1)["issues"] == ["multiple_declared_groups"]
    missing = check_report(Cohort(root, split(a, "18766", b, "24350")).pack("missing", missing=b), 1)
    assert missing["registered_cases"] == 2 and missing["resolved_cases"] == 1 and missing["cases"][1]["status"] == "original_missing"
    absent = Cohort(root, split(a, "18446744073709551615", b, "24350"))
    absent.results["assessments"] = []
    check = check_report(absent.pack("no-such-record"), 1)
    assert check["cases"][0]["status"] == "record_not_found" and check["cases"][1]["status"] == "read"
    only = Cohort(root, [(a, "18766", "development", "dev")])
    assert check_report(only.pack("one-partition"), 1)["issues"] == ["single_partition"]
    bad = root / "invalid.evtx"
    for label, data in (("truncated", a.read_bytes()[:-1]), ("chunk-checksum", bytearray(a.read_bytes())),
                        ("dirty", bytearray(a.read_bytes())), ("text", b"unrecognized data")):
        if label == "chunk-checksum":
            data[4096 + 52] ^= 1
        if label == "dirty":
            data[120] |= 1
        bad.write_bytes(data)
        check = check_report(Cohort(root, split(bad, "18766", b, "24350")).pack(label), 1)
        assert check["cases"][0]["status"] == "archive_scan_incomplete" and check["resolved_cases"] == 1
    for selector in (0, True, "0", "-1", "01", "1.0", "18446744073709551616", "1 or 2", None):
        invalid = Cohort(root, split(a, selector, b, "24350"))
        assert b"record selector" in cli(invalid.documents(), 2)
    for changes in ({"unit": "case"}, {"extra": "field"}):
        invalid = Cohort(root, split(a, "18766", b, "24350"))
        invalid.corpus["cases"][0].update(changes)
        assert cli(invalid.documents(), 2)
    print("Two public archives, nine allocated origins, distinct selected records and overlapping unselected records verified.", flush=True)


def native_fields(path, number):
    script = r"""
    $ErrorActionPreference='Stop'
    $r=@(Get-WinEvent -Path $env:KN_EVENT_ORACLE_FILE -FilterXPath ("*[System[EventRecordID=" + $env:KN_EVENT_ORACLE_ID + "]]"))
    if($r.Count -ne 1){throw 'nonunique original'}
    $r=$r[0]
    $parts=@($r.MachineName.ToLowerInvariant(),$r.LogName.ToLowerInvariant(),[string]$r.RecordId,[string]$r.TimeCreated.ToFileTimeUtc())
    $raw=[Text.Encoding]::UTF8.GetBytes("kn.windows-event-origin.v1" + [char]0 + (ConvertTo-Json -Compress -InputObject $parts))
    $h=[Security.Cryptography.SHA256]::Create()
    [pscustomobject]@{origin=[Convert]::ToHexString($h.ComputeHash($raw)).ToLowerInvariant()
        xml=[Convert]::ToHexString($h.ComputeHash([Text.Encoding]::Unicode.GetBytes($r.ToXml())))
        id=$r.Id; provider=$r.ProviderName} | ConvertTo-Json -Compress
    """
    env = dict(os.environ, KN_EVENT_ORACLE_FILE=str(path.resolve()), KN_EVENT_ORACLE_ID=str(number))
    return json.loads(subprocess.check_output(["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
                                              env=env, timeout=60))


def export(source, destination, number):
    subprocess.run(["wevtutil", "epl", source, destination, "/lf:true", f"/q:*[System[EventRecordID={number}]]"],
                   check=True, capture_output=True, timeout=90)


def native_cases(root, a, b, fixtures, download):
    for path, num in ((a, "18766"), (b, "24350")):
        assert native_fields(path, num)["origin"] == ORIGINS[num]
    subset = root / "selected.evtx"
    export(a, subset, 18766)
    assert AUDITS["pin"](a) != AUDITS["pin"](subset) and native_fields(a, 18766) == native_fields(subset, 18766)
    original = Cohort(root, split(a, "18766", subset, "18766"))
    cmd = original.pack("native-export")
    subset.unlink()
    check = check_report(cmd, 1)
    assert check["source_population"]["shared_origin_count"] == 1 and check["distinct_selected_origins"] == 1
    assert "crosses_partitions" in check["issues"] and not check["repeated_origins"][0]["different_decoded_xml"]
    public = runpy.run_path(str(HERE / "test-etl-wininit.py"))["PUBLIC"]
    files, native = [], []
    for name in ("museum", "system"):
        uri, size, expected, _, _ = public[name]
        source = AUDITS["fixed_file"](fixtures / (name + ".evtx"), "https://raw.githubusercontent.com/" + uri, size, expected, download)
        copy_path = root / (name + "-record.evtx")
        export(source, copy_path, 136)
        files.append(copy_path)
        witness = native_fields(source, 136)
        assert witness == native_fields(copy_path, 136)
        native.append(witness)
    assert native[0]["provider"] == native[1]["provider"] and native[0]["id"] == native[1]["id"] == 16
    assert native[0]["origin"] != native[1]["origin"]
    compare = Cohort(root, split(files[0], "136", files[1], "136"))
    check = check_report(compare.pack("same-number"), 0)
    assert [r["recorded_origin_sha256"] for r in check["cases"]] == [r["origin"] for r in native]
    print("Windows re-export reproduced one original. Two native System events with the same selector and provider remained distinct.", flush=True)


def xml_cases(path):
    import pyevtx
    log = pyevtx.open(str(path))
    try:
        xml = next(text for text in (r.xml_string for r in log.records)
                   if ElementTree.fromstring(text).findtext("{*}System/{*}EventRecordID") == "18766")
    finally:
        log.close()
    seen = []
    rows, missing = events.select_records([xml, xml], {"18766"}, lambda key, num: seen.append((key, num)))
    assert rows["18766"]["status"] == "ambiguous_record" and missing == 0 and seen[0] == seen[1]
    ev = ElementTree.fromstring(xml)
    system = ev.find(events.NS + "System")
    stamp = system.find(events.NS + "TimeCreated")
    recorded = stamp.get("SystemTime")
    base = events.origin(system, "18766")
    stamp.set("SystemTime", recorded[:-4] + "900Z")
    assert events.origin(system, "18766") != base
    stamp.set("SystemTime", recorded[:-3] + "01Z")
    try:
        events.origin(system, "18766")
    except ValueError:
        pass
    else:
        raise AssertionError("sub-tick precision was accepted")
    system.remove(system.find(events.NS + "Computer"))
    rows, missing = events.select_records([ElementTree.tostring(ev, encoding="unicode")], {"18766"}, lambda *_: None)
    assert missing == 1 and rows["18766"]["status"] == "origin_unavailable"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    args.fixtures.mkdir(parents=True, exist_ok=True)
    inputs = dict(AUDITS["published_archives"](args.fixtures, args.download))
    a, b = inputs["audit-a"], inputs["audit-b"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        portable(root, a, b)
        xml_cases(a)
        if os.name == "nt":
            native_cases(root, a, b, args.fixtures, args.download)


if __name__ == "__main__":
    main()
