"""Exercise enrolled channel exports, later reader hosts and missing acquisition evidence."""
import argparse
import base64
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
import gzip
import io
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import tempfile
import time
import uuid
from xml.etree import ElementTree as ET

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

import retained_corpus as archive


HERE = Path(__file__).resolve().parent
reader = runpy.run_path(str(HERE / "test-event-reader-execution.py"))
cli, sha, canonical = (reader[k] for k in ("cli", "sha", "canonical"))
PLAN, EXPORT = "kn.windows_event_host_plan.v2", "kn.windows_event_channel_export.v2"
DNS_PLAN, DNS_EXPORT = "kn.windows_event_host_plan.v1", "kn.windows_event_channel_export.v1"


def public(key):
    return sha(key.public_key().public_bytes_raw())


def pem(root, name, key):
    path = root / (name + ".pem")
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return path


def host(nonce):
    script = "$p=@(Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop); if ($p.Count -ne 1) {throw 'ambiguous system'}; $p[0].UUID"
    value = subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", script], timeout=30).decode().strip()
    identity = uuid.UUID(value)
    assert identity.int not in (0, 2**128 - 1)
    return sha(b"kn.windows_event_system_uuid.v1\0" + bytes.fromhex(nonce) + identity.bytes)


def dns_name(nonce):
    script = "$n=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties(); ($n.HostName+'.'+$n.DomainName).TrimEnd('.')"
    dns = subprocess.check_output(["powershell.exe", "-NoProfile", "-Command", script], timeout=30).decode().strip().lower()
    return sha(b"kn.windows_event_host.v1\0" + bytes.fromhex(nonce) + dns.encode("utf-8"))


def plan_args(root, name, plan):
    raw = canonical(plan)
    path = root / (name + ".json")
    path.write_bytes(raw)
    return ["--event-host-plan", path, sha(raw)]


def slot(key, label, channel, first, last):
    return dict(key_sha256=public(key), host_sha256=label, channel=channel, first_record_id=str(first), last_record_id=str(last))


def selection(path, pin):
    return ["--event-export", path, pin]


def signed_export(root, name, plan, slot_id, key, original, edit=None, *, bad_signature=False):
    request = plan["exports"][slot_id]
    first, last = request["first_record_id"], request["last_record_id"]
    query = (f"*[System[EventRecordID > {int(first)-1}]]" if int(last) == 2**64-1 else
             f"*[System[(EventRecordID >= {first} and EventRecordID <= {last})]]")
    raw_plan = canonical(dict(plan, reader=None))
    body = dict(acquisition_plan_sha256=sha(raw_plan), slot=slot_id, capture_nonce=plan["capture_nonce"], host_sha256=request["host_sha256"],
                os_build=26100, method="EvtExportLogLocalChannel", query=query, started_unix_ns="100", ended_unix_ns="102",
                elapsed_ns="2", artifact_sha256=sha(original.read_bytes()), artifact_bytes=original.stat().st_size, win32_error=None)
    schema = EXPORT if plan["schema"] == PLAN else DNS_EXPORT
    if schema == EXPORT:
        body["dns_name_sha256"] = sha(b"shared DNS label")
    if edit:
        edit(body)
    signed = dict(schema=schema, public_key=key.public_key().public_bytes_raw().hex(), body=body,
                  signature=key.sign(schema.encode()+b"\0"+canonical(body)).hex())
    if bad_signature:
        signed["signature"] = "00" * 64
    dst = root / (name + ".knbench")
    packed = archive.seal(dst, raw_plan, canonical(signed), [original], {sha(original.read_bytes())}, require_all=True)
    return selection(dst, packed["package_sha256"])


def portable(root, fixtures):
    from event_source_provenance import system_uuid
    sample = uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")
    info = b"\x01\x19\0\0" + bytes(4) + sample.bytes_le + b"\x06\0\0"
    end = b"\x7f\x04\xff\xff\0\0"
    def firmware(records):
        return b"\0\x03\x02\0" + len(records).to_bytes(4, "little") + records
    assert system_uuid(firmware(info + end)) == sample
    for malformed in (info + info + end, info, end, info.replace(sample.bytes_le, bytes(16)) + end,
                      info.replace(sample.bytes_le, b"\xff"*16) + end, info + end[:-1]):
        try:
            system_uuid(firmware(malformed))
        except ValueError:
            continue
        raise AssertionError("accepted missing, duplicate or malformed SMBIOS identity")
    files = dict(reader["fixture"]["AUDITS"]["published_archives"](fixtures, False))
    a, b = files["audit-a"], files["audit-b"]
    selected = reader["fixture"]["split"](a, "18762", b, "24350")
    xml = [reader["types"]["reader_xml"](f, n, eid) for (f, n, _, _), eid in zip(selected, (1, 6))]
    image = root / "image.bin"
    image.write_bytes(b"portable signed reader control")
    cohort = reader["corpus"](root, selected, xml, image, "portable")
    exporter, verifier = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    src, dst = sha(b"registered source"), sha(b"registered reader")
    channel = "Microsoft-Windows-Sysmon/Operational"
    plan = dict(schema=PLAN, capture_nonce=secrets.token_hex(32), reader=dict(key_sha256=public(verifier), host_sha256=dst),
                exports=dict(a=slot(exporter, src, channel, 18762, 18769), b=slot(exporter, src, channel, 24350, 24350)))
    enroll = plan_args(root, "enroll", plan)
    body, members = reader["make_control"](cohort, xml, image)
    old = reader["seal_control"](root, cohort, "legacy", body, verifier, members)
    base = cohort.replay_args()
    old_report = cli(base + old, 0)
    assert "event_source_provenance" not in old_report
    body["host_enrollment"] = dict(plan_sha256=enroll[-1], host_sha256=dst)
    fresh = reader["seal_control"](root, cohort, "enrolled", body, verifier, members, schema="kn.windows_event_reader_execution.v2")
    reused = dict(plan, capture_nonce=body["capture_nonce"])
    reused_flags = plan_args(root, "reused-challenge", reused)
    reused_body = dict(body, host_enrollment=dict(plan_sha256=reused_flags[-1], host_sha256=dst))
    reused_run = reader["seal_control"](root, cohort, "reused-reader", reused_body, verifier, members, schema="kn.windows_event_reader_execution.v2")
    assert b"separate challenge" in cli(base + reused_flags + reused_run, 2)
    ea = signed_export(root, "source-a", plan, "a", exporter, a)
    eb = signed_export(root, "source-b", plan, "b", exporter, b)
    cmd = base + fresh + enroll
    report = cli(cmd + eb + ea, 0)
    hosts = report["event_source_provenance"]
    assert hosts["complete"] and not hosts["earlier_custody_verified"] and not hosts["event_emitter_authenticated"]
    assert hosts["host_identity_basis"] == "smbios_system_uuid"
    assert not report["historical_submission_execution_authenticated"]
    assert [r["allocated_records"] for r in hosts["exports"].values()] == [8, 1]
    assert all(r["records_naming_export_host"] == 0 and r["records_naming_export_channel"] == r["allocated_records"]
               for r in hosts["exports"].values())
    assert all(r["reader_host_relation"] == "different_enrolled_hosts" for r in hosts["sources"].values())
    assert all(r["matched_reader_queries"] == r["registered_reader_queries"] == 1 for r in hosts["sources"].values())
    assert report == cli(cmd + ea + eb, 0) and reader["types"]["tally"](report) == (1, 1, 0, 0)
    name = ET.fromstring(xml[0]).findtext("{*}System/{*}Computer").rstrip(".").lower().encode("utf-8")
    label = sha(b"kn.windows_event_host.v1\0" + bytes.fromhex(plan["capture_nonce"]) + name)
    same_name = signed_export(root, "matching-name", plan, "a", exporter, a, lambda v: v.update(dns_name_sha256=label))
    named = cli(cmd + same_name + eb, 0)["event_source_provenance"]
    assert named["exports"]["a"]["records_naming_export_host"] > 0
    assert named["sources"][sha(a.read_bytes())]["reader_host_relation"] == "different_enrolled_hosts"
    incomplete = cli(cmd + ea, 1)
    assert not incomplete["scopes"] and not incomplete["event_reader_execution"]["scopes"]
    units = cli(cmd + ea + ["--unique-events"], 1)["unique_event_metrics"]
    assert not units["scores_available"] and not units["complete"]
    assert all(s["submitted"] is None and s["fresh_reader"] is None for s in units["scopes"])
    assert incomplete["event_source_provenance"]["exports"]["b"] is None
    assert incomplete["event_source_provenance"]["sources"][sha(b.read_bytes())]["status"] == "missing_receipt"
    legacy = cli(base + old + enroll + ea + eb, 1)["event_source_provenance"]
    assert legacy["reader_host_sha256"] is None and not legacy["complete"]
    assert all(r["reader_host_relation"] is None for r in legacy["sources"].values())
    assert cli(base + old, 0) == old_report
    dns_only = dict(plan, schema=DNS_PLAN, reader=dict(key_sha256=public(verifier), host_sha256=src))
    dns_flags = plan_args(root, "dns-only", dns_only)
    dns_body = dict(body, host_enrollment=dict(plan_sha256=dns_flags[-1], host_sha256=src))
    dns_run = reader["seal_control"](root, cohort, "dns-reader", dns_body, verifier, members, schema="kn.windows_event_reader_execution.v2")
    name_a = signed_export(root, "dns-a", dns_only, "a", exporter, a)
    name_b = signed_export(root, "dns-b", dns_only, "b", exporter, b)
    names = cli(base + dns_run + dns_flags + name_a + name_b, 1)
    evidence = names["event_source_provenance"]
    assert evidence["host_identity_basis"] == "dns_name_only" and not evidence["complete"] and not names["scopes"]
    assert all(s["reader_host_relation"] is None and s["matched_reader_queries"] == 1 for s in evidence["sources"].values())
    assert cli(["--open-event-export", name_a[1], "--sha256", name_a[2], *dns_flags], 0)["export"]["allocated_records"] == 8
    damaged = root / "changed-bytes.knbench"
    altered = bytearray(eb[1].read_bytes())
    altered[-1] ^= 1
    damaged.write_bytes(altered)
    cli(base + fresh + ["--event-host-plan", enroll[1], "0"*64] + ea + eb, 2)
    for invalid in (ea + ea, selection(eb[1], "0"*64), selection(damaged, sha(altered)),
                    signed_export(root, "wrong-key", plan, "a", verifier, a),
                    signed_export(root, "wrong-source-label", plan, "b", exporter, b, lambda v: v.update(host_sha256=dst)),
                    signed_export(root, "bad-dns-label", plan, "b", exporter, b, lambda v: v.update(dns_name_sha256="")),
                    signed_export(root, "file-as-channel", plan, "b", exporter, b, lambda v: v.update(method="EvtExportLogFilePath")),
                    signed_export(root, "wrong-query", plan, "b", exporter, b, lambda v: v.update(query="*")),
                    signed_export(root, "invalid-signature", plan, "b", exporter, b, bad_signature=True),
                    signed_export(root, "wrong-source-bytes", plan, "b", exporter, a)):
        cli(cmd + invalid, 2)
    changed = deepcopy(plan)
    changed["reader"]["host_sha256"] = src
    cli(base + fresh + plan_args(root, "other-reader-host", changed) + ea + eb, 2)
    changed["reader"]["key_sha256"] = public(exporter)
    cli(base + fresh + plan_args(root, "one-key", changed), 2)
    wrong_output = deepcopy(body)
    first, second = (row["attempt"] for row in wrong_output["queries"])
    first["stdout"], second["stdout"] = second["stdout"], first["stdout"]
    other = reader["seal_control"](root, cohort, "swapped", wrong_output, verifier, members, schema="kn.windows_event_reader_execution.v2")
    failed = cli(base + other + enroll + ea + eb, 1)
    assert not failed["scopes"] and not failed["event_source_provenance"]["complete"]
    assert all(r["matched_reader_queries"] == 0 and r["reader_host_relation"] is None for r in failed["event_source_provenance"]["sources"].values())
    expanded = deepcopy(plan)
    expanded["exports"]["c"] = dict(expanded["exports"]["a"], first_record_id="18761")
    expanded_flags = plan_args(root, "extra-slot", expanded)
    extra_body = dict(body, host_enrollment=dict(plan_sha256=expanded_flags[-1], host_sha256=dst))
    extra_run = reader["seal_control"](root, cohort, "extra-reader", extra_body, verifier, members, schema="kn.windows_event_reader_execution.v2")
    receipts = []
    for name, file in (("a", a), ("b", b), ("c", a)):
        receipts += signed_export(root, "extra-" + name, expanded, name, exporter, file)
    ambiguous = cli(base + extra_run + expanded_flags + receipts, 1)["event_source_provenance"]
    assert ambiguous["exports"]["c"]["status"] == "partial_record_range"
    assert ambiguous["sources"][sha(a.read_bytes())]["status"] == "ambiguous_acquisition" and not ambiguous["complete"]
    high = root / "maximum.evtx"
    maximum = 2**64 - 1
    reader["numbers"]["numbered_copy"](b, high, [(24350, maximum)])
    high_plan = dict(plan, exports={"b": slot(exporter, src, channel, maximum, maximum)})
    _, bundle, package = signed_export(root, "highest", high_plan, "b", exporter, high)
    row = cli(["--open-event-export", bundle, "--sha256", package, *plan_args(root, "highest-plan", high_plan)], 0)["export"]
    assert row["allocated_records"] == 1 and row["last_record_id"] == str(maximum)
    print("Verified distinct enrolled hosts, exact source bytes, independent keys, missing receipts and legacy reader replay.", flush=True)


def utility(channel_or_file, *flags):
    return subprocess.check_output(["wevtutil.exe", "qe", channel_or_file, *flags, "/f:xml", "/uni:true"], timeout=30)


def events(raw):
    return ET.fromstring("<events>" + raw.decode("utf-16le").lstrip("\ufeff") + "</events>")


def controlled(row, channel, ordinal):
    assert row.find("{*}System/{*}Provider").get("Name") == channel + "Fixture"
    assert row.findtext("{*}System/{*}Channel") == channel
    assert int(row.findtext("{*}System/{*}EventID")) == 300 + ordinal
    assert [v.text for v in row.findall("{*}EventData/{*}Data")] == [f"KnLiveDbg export test {ordinal}"]
    assert row.find("{*}UserData") is None


def fixture_rows(channel):
    deadline = time.monotonic() + 20
    while True:
        try:
            rows = events(utility(channel, "/c:3"))
        except subprocess.CalledProcessError as error:
            if error.returncode != 15007 or time.monotonic() >= deadline:
                raise
        else:
            if len(rows) >= 2 or time.monotonic() >= deadline:
                return rows
        time.sleep(0.25)


def acquire(root, channel, transfer=False):
    nonce = secrets.token_hex(32)
    key = Ed25519PrivateKey.generate()
    label = host(nonce)
    dns = dns_name(nonce)
    key_file = pem(root, "exporter", key)
    if transfer:
        assert re.fullmatch(r"Kn[0-9a-f]{12}", channel)
        rows = fixture_rows(channel)
        assert len(rows) == 2
        for i, row in enumerate(rows, 1):
            controlled(row, channel, i)
    else:
        rows = events(utility(channel, "/c:64", "/rd:true"))
        rows = [row for row in rows if row.find("{*}System/{*}Provider").get("Guid")][:2]
        assert len(rows) == 2
    slots = {}
    for name, row in zip(("a", "b"), rows):
        n = row.findtext("{*}System/{*}EventRecordID")
        slots[name] = slot(key, label, channel, n, n)
    plan = dict(schema=PLAN, capture_nonce=nonce, reader=None, exports=slots)
    args = plan_args(root, "acquisition", plan)
    bundles = {}
    for i, name in enumerate(slots, 1):
        target = root / (name + ".knbench")
        cmd = ["--export-event-source", target, "--event-source-slot", name, "--native-signing-key", key_file, *args]
        report = cli(cmd, 0)
        assert report["allocated_records"] == 1
        package = report["package_sha256"]
        bundles[name] = (target, package)
        copy = root / (name + "-exported.evtx")
        verified = cli(["--open-event-export", target, "--sha256", package, *args, "--get-original", report["artifact_sha256"], "--destination", copy], 0)
        assert verified["export"]["host_sha256"] == label and verified["export"]["dns_name_sha256"] == dns
        assert sha(copy.read_bytes()) == report["artifact_sha256"]
        if transfer:
            original, = events(utility(copy, "/lf:true", "/q:*"))
            controlled(original, channel, i)
        cli(cmd, 2)
        assert sha(target.read_bytes()) == package
    if not transfer:
        race = root / "race.knbench"
        cmd = [sys.executable, "-B", HERE / "evaluate-corpus.py", "--export-event-source", race,
               "--event-source-slot", "a", "--native-signing-key", key_file, *args]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: subprocess.run(cmd, capture_output=True, timeout=60), range(2)))
        assert sorted(r.returncode for r in results) == [0, 2]
        winner = json.loads(next(r.stdout for r in results if not r.returncode))
        cli(["--open-event-export", race, "--sha256", winner["package_sha256"], *args], 0)
        alias = root / "key-alias"
        key_pin = sha(key_file.read_bytes())
        os.link(key_file, alias)
        with alias.open("ab") as stream:
            blocked = subprocess.run(cmd + ["--invalid"], stdout=stream, stderr=subprocess.PIPE, timeout=10)
        assert blocked.returncode == 2 and not blocked.stderr and sha(key_file.read_bytes()) == key_pin
        for field, value in (("host_sha256", sha(b"unregistered host")), ("key_sha256", public(Ed25519PrivateKey.generate()))):
            rejected = dict(plan, exports={"a": dict(slots["a"], **{field: value})})
            target = root / (field + ".knbench")
            cli(["--export-event-source", target, "--event-source-slot", "a", "--native-signing-key", key_file,
                 *plan_args(root, field, rejected)], 2)
            assert not target.exists()
        for name, selected, expected in (("empty", slot(key, label, channel, 2**64-1, 2**64-1), "empty_export"),
                                        ("absent", slot(key, label, "KnMissing"+nonce[:12], 1, 1), "export_failed")):
            reduced = dict(plan, exports={name: selected})
            target = root / (name + ".knbench")
            flags = plan_args(root, name, reduced)
            result = cli(["--export-event-source", target, "--event-source-slot", name, "--native-signing-key", key_file, *flags], 1)
            row = cli(["--open-event-export", target, "--sha256", result["package_sha256"], *flags], 1)["export"]
            assert row["status"] == expected and (row["win32_error"] is None) == (name == "empty")
    return plan, bundles


def replay(root, plan, bundles, remote):
    verifier = Ed25519PrivateKey.generate()
    reader_label = host(plan["capture_nonce"])
    assert all((row["host_sha256"] != reader_label) == remote for row in plan["exports"].values())
    plan = dict(plan, reader=dict(key_sha256=public(verifier), host_sha256=reader_label))
    flags = plan_args(root, "analysis", plan)
    sources, observations, exports = [], [], []
    for name, (file, pin) in bundles.items():
        number = plan["exports"][name]["first_record_id"]
        open_cmd = ["--open-event-export", file, "--sha256", pin, *flags]
        row = cli(open_cmd, 0)["export"]
        path = root / (name + "-received.evtx")
        cli(open_cmd + ["--get-original", row["artifact_sha256"], "--destination", path], 0)
        sources.append(path)
        observations.append(utility(path, "/lf:true", f"/q:*[System[EventRecordID={number}]]", "/c:2"))
        exports += selection(file, pin)
    selected = reader["fixture"]["split"](sources[0], plan["exports"]["a"]["first_record_id"],
                                           sources[1], plan["exports"]["b"]["first_record_id"])
    cohort = reader["types"]["TypeCohort"](root, selected, observations)
    # A classic test provider may omit its manifest GUID. Keep those type decisions unknown.
    typed = 0
    for case, assessment, xml in zip(cohort.corpus["cases"], cohort.results["assessments"], observations):
        row, = events(xml)
        has_guid = row.find("{*}System/{*}Provider").get("Guid") is not None
        case["truth"] = "negative" if has_guid else "unknown"
        assessment["outcome"] = "negative" if has_guid else "unavailable"
        typed += int(has_guid)
    qualified = typed == len(observations)
    from etl_reader_process import WindowsFiles
    image = WindowsFiles().system_directory / "wevtutil.exe"
    image_pin = sha(image.read_bytes())
    cohort.available[image_pin] = image
    cohort.results["tool"].update(binary_sha256=image_pin, config_sha256=cohort.retain(reader["CONFIG"]))
    cohort.replay("cohort", 0 if qualified else 1)
    base = cohort.replay_args()
    capture = root / "reader.knbench"
    nonce = secrets.token_hex(32)
    result = cli(base + flags + ["--native-event-capture", capture, "--native-signing-key", pem(root, "reader", verifier),
                                  "--native-reader-sha256", image_pin, "--capture-nonce", nonce], 0)
    run = ["--native-event-run", capture, result["package_sha256"], "--native-key-sha256", public(verifier), "--capture-nonce", nonce]
    report = cli(base + run + flags + exports, 0 if qualified else 1)
    hosts = report["event_source_provenance"]
    relation = "different_enrolled_hosts" if remote else "same_enrolled_host"
    assert hosts["complete"] and all(s["reader_host_relation"] == relation for s in hosts["sources"].values())
    assert not hosts["event_emitter_authenticated"] and not report["historical_submission_execution_authenticated"]
    assert not cli(base + run + flags + exports[:3], 1)["event_source_provenance"]["complete"]
    matched = sum(s["matched_reader_queries"] for s in hosts["sources"].values())
    assert matched == sum(s["registered_reader_queries"] for s in hosts["sources"].values()) == 2
    dns = dns_name(plan["capture_nonce"])
    shared_names = sum(row["dns_name_sha256"] == dns for row in hosts["exports"].values())
    print(f"Two original channel exports and two later reader processes verified: {relation}. "
          f"{matched}/2 original queries matched, {typed}/2 events had manifest provider IDs, "
          f"{shared_names}/2 exports shared the reader's DNS name.", flush=True)
    cohort.results["assessments"] = []
    cohort.replay("submission-registration", 1)
    registered = cohort.replay_args() + ["--event-submission"]
    filed_run = root / "issued.knbench"
    challenge = secrets.token_hex(32)
    status = 0 if qualified else 1
    issued = cli(registered + flags + ["--native-event-capture", filed_run, "--native-signing-key", root / "reader.pem",
                 "--native-reader-sha256", image_pin, "--capture-nonce", challenge], status)
    signed = registered + ["--native-event-run", filed_run, issued["package_sha256"], "--native-key-sha256", public(verifier),
                           "--capture-nonce", challenge]
    document = root / "issued-results.json"
    cli(signed + ["--get-original", issued["results_sha256"], "--destination", document], 0)
    issued_report = cli(signed + flags + exports + ["--submitted-results", document, sha(document.read_bytes()), "--unique-events"], status)
    units = issued_report["unique_event_metrics"]
    assert units["scores_available"] and units["complete"] == qualified
    assert sum(s["distinct_recorded_events"] for s in units["scopes"]) == 2
    assert sum(s["submitted"]["source_truth"]["unknown"] for s in units["scopes"]) == 2 - typed
    assert issued_report["historical_submission_execution_authenticated"] and issued_report["event_source_provenance"]["complete"]
    assert issued_report["event_submission"]["confirmed_processes"] == 2 and issued_report["event_submission"]["bound_binary_decisions"] == typed
    assert all(s["reader_host_relation"] == relation for s in issued_report["event_source_provenance"]["sources"].values())
    print(f"Original signed submission verified on {relation}: 2/2 original processes, {typed}/2 bound binary decisions.", flush=True)


def transport(plan, bundles):
    # Only newly generated, independently inspected CI fixture events go to the dependent job.
    data = {"plan": canonical(plan), **{name: file.read_bytes() for name, (file, _) in bundles.items()}}
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        for name, raw in data.items():
            assert len(raw) <= 256 * 1024
            out.write(f"{name}={base64.b64encode(gzip.compress(raw)).decode('ascii')}\n{name}_sha={sha(raw)}\n")


def receive(root):
    data = {}
    for name in ("plan", "a", "b"):
        encoded = os.environ["KN_EXPORT_" + name.upper()]
        assert len(encoded) <= 512 * 1024
        with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(encoded, validate=True))) as compressed:
            raw = compressed.read(256 * 1024 + 1)
        assert len(raw) <= 256 * 1024 and sha(raw) == os.environ["KN_EXPORT_" + name.upper() + "_SHA"]
        data[name] = raw
    plan = json.loads(data.pop("plan"))
    bundles = {}
    for name, raw in data.items():
        file = root / (name + ".knbench")
        file.write_bytes(raw)
        bundles[name] = (file, sha(raw))
    return plan, bundles


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    op = parser.add_mutually_exclusive_group(required=True)
    op.add_argument("--fixtures", type=Path)
    op.add_argument("--ci-export", metavar="OWNED_LOG")
    op.add_argument("--ci-receive", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        if args.fixtures:
            portable(root, args.fixtures)
            if os.name == "nt":
                local = root / "local"
                local.mkdir()
                replay(local, *acquire(local, "System"), remote=False)
        elif args.ci_export:
            assert os.environ.get("GITHUB_ACTIONS") == "true" and re.fullmatch(r"Kn[0-9a-f]{12}", args.ci_export)
            transport(*acquire(root, args.ci_export, transfer=True))
        else:
            replay(root, *receive(root), remote=True)
