"""Exercise signed live channel time, investigation grouping and incomplete observation through the CLI."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import runpy
import secrets
import struct
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pyevtx

import event_alert_burden as burden
from event_source_provenance import dns_digest
from file_read_scope import canonical
from owned_module_benchmark import sha
import retained_corpus as archive


HERE = Path(__file__).resolve().parent
CLI = [sys.executable, "-I", "-B", HERE / "measure-event-alert-burden.py"]
support = runpy.run_path(str(HERE / "test-event-source-provenance.py"))
PS_CHANNEL = "Microsoft-Windows-PowerShell/Operational"
PS_GUID = "a0c1853b-5c40-4b15-8766-3cf1c58f985a"


def cli(args, expected):
    proc = subprocess.run([*CLI, *args], capture_output=True, timeout=60)
    assert proc.returncode == expected, (proc.returncode, expected, proc.stdout[:200], proc.stderr[:300])
    if expected == 2:
        assert not proc.stdout and b"Traceback" not in proc.stderr
        return proc.stderr
    assert not proc.stderr
    return json.loads(proc.stdout)


def plan(key, channel, guid, ids, nonce, host, ms):
    return dict(schema=burden.PLAN, collector_key_sha256=support["public"](key), capture_nonce=nonce, host_sha256=host,
                channel=channel, provider_guid=guid, event_ids=ids, incident_key="provider_activity_id", duration_ms=ms)


def frame(xmls):
    return burden.STREAM_MAGIC + b"".join(struct.pack("<I", len(raw)) + raw for raw in xmls)


def pack(root, name, registration, key, body, blobs, *, change_envelope=None):
    raw = canonical(registration)
    body = dict(body, plan_sha256=sha(raw))
    envelope = dict(schema=burden.SIGNED, body=body, public_key=key.public_key().public_bytes_raw().hex(),
                    signature=key.sign(burden.SIGNED.encode() + b"\0" + canonical(body)).hex())
    if change_envelope:
        change_envelope(envelope)
    members = []
    for pin, value in blobs.items():
        path = root / (pin + ".data")
        path.write_bytes(value)
        members.append(path)
    file = root / (name + ".knbench")
    receipt = archive.seal(file, raw, canonical(envelope), members, blobs.keys(), require_all=True)
    return ["replay", "--package", file, "--sha256", receipt["package_sha256"], "--plan-sha256", sha(raw)]


def portable(root, fixtures):
    files = dict(support["reader"]["fixture"]["AUDITS"]["published_archives"](fixtures, False))
    source = files["audit-a"].read_bytes()
    log = pyevtx.open(str(files["audit-a"]))
    try:
        xml = [r.xml_string.encode("utf-8") for r in log.records]
    finally:
        log.close()
    system = ElementTree.fromstring(xml[0]).find("{*}System")
    key, nonce = Ed25519PrivateKey.generate(), secrets.token_hex(32)
    p = plan(key, system.findtext("{*}Channel"), support["reader"]["types"]["SYSMON"], [1], nonce, sha(b"test host"), 1000)
    contents = frame(xml[1:])
    samples = {sha(raw): raw for raw in (source, contents, xml[0], xml[-1])}
    body = dict(host_sha256=p["host_sha256"], dns_name_sha256=dns_digest(system.findtext("{*}Computer"), nonce), os_build=26100,
                clock="QueryUnbiasedInterruptTimePrecise", method="EvtSubscribeStrictFutureLocalChannel",
                collector_files_sha256={k: sha(k.encode()) for k in ("python", "capture_module", "policy_module", "wevtapi")},
                opening_channel_status=0, closing_channel_status=0,
                start=dict(before_100ns="100", after_100ns="120", xml_sha256=sha(xml[0])),
                stop=dict(before_100ns="10000140", after_100ns="10000200", xml_sha256=sha(xml[-1])),
                subscriber_stream_sha256=sha(contents), export_sha256=sha(source), failure=None, win32_error=None)
    base = pack(root, "known", p, key, body, samples)
    good = cli(base, 0)
    assert good["source_reconciled"] and good["subscription_records"] == 7 and good["exported_records"] == 8
    assert good["linked_activity_incidents"] == good["alert_events"] == 0
    hours, rate = good["observed_awake_host_hours"], good["incidents_per_observed_host_hour"]
    assert (hours["minimum"]["numerator"], hours["maximum"]["numerator"]) == ("10000020", "10000100")
    assert rate["maximum"] == dict(numerator="0", denominator="10000020", value=0)
    no_key = cli(pack(root, "unlinked", dict(p, event_ids=[6]), key, body, samples), 1)
    assert no_key["alert_events"] == no_key["unlinked_alert_events"] == 1 and no_key["observed_awake_host_hours"] == hours
    assert no_key["incidents_per_observed_host_hour"] is None
    for name, stream in (("dropped", frame(xml[2:])), ("repeated", frame([xml[1], *xml[1:]])), ("reversed", frame(xml[:0:-1])),
                         ("truncated", contents[:-1]), ("wrong-clock-origin", frame([xml[0], *xml[2:]])), ("missing-header", contents[8:])):
        blobs = dict(samples)
        del blobs[sha(contents)]
        blobs[sha(stream)] = stream
        bad = cli(pack(root, name, p, key, dict(body, subscriber_stream_sha256=sha(stream)), blobs), 1)
        assert not bad["source_reconciled"] and bad["observed_awake_host_hours"] is bad["incidents_per_observed_host_hour"] is None
    for name, change in (("clock", dict(stop=dict(body["stop"], before_100ns="1000"))),
                         ("stale", dict(failure="subscription_read", win32_error=15011)),
                         ("status", dict(closing_channel_status=None)), ("channel-error", dict(opening_channel_status=5))):
        bad = cli(pack(root, name, p, key, dict(body, **change), samples), 1)
        assert bad["observation_issue"] and bad["incidents_per_observed_host_hour"] is bad["observed_awake_host_hours"] is None
    assert b"signature" in cli(pack(root, "altered", p, key, body, samples, change_envelope=lambda e: e["body"].update(os_build=26000)), 2)
    assert b"untrusted" in cli(pack(root, "wrong-key", p, Ed25519PrivateKey.generate(), body, samples), 2)
    assert cli(base[:-1] + ["0" * 64], 2) and cli(base[:4] + ["0" * 64] + base[5:], 2)
    recovered = root / "recovered.evtx"
    dest = base + ["--get-original", sha(source), "--destination", recovered]
    cli(dest, 0)
    assert recovered.read_bytes() == source and cli(dest, 2)
    linked = root / "source-alias"
    os.link(base[2], linked)
    with linked.open("ab") as sink:
        proc = subprocess.run([*CLI, *base, "--invalid"], stderr=sink, stdout=subprocess.PIPE, timeout=30)
    assert proc.returncode == 2 and not proc.stdout and sha(linked.read_bytes()) == base[4]
    for i, edit in enumerate((dict(event_ids=[1, 1]), dict(channel="../System"), dict(duration_ms=True), dict(incident_key="record_id"))):
        assert cli(pack(root, "bad-plan-" + str(i), dict(p, **edit), key, body, samples), 2)
    print("Portable replay distinguished observed zero, unlinked alerts, missing deliveries, timing, stale subscriptions and altered signatures.", flush=True)


def observed_capture(flags, command, children, expected):
    proc = subprocess.Popen([*CLI, *flags, "--notify-ready"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert proc.stderr.readline().strip() == b"subscription-ready"
        pids = []
        for _ in range(children):
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                pids.append(child.pid)
                out, err = child.communicate(timeout=30)
                assert child.returncode == 0 and out.strip() == b"12" and not err
        raw, err = proc.communicate(timeout=45)
        assert proc.returncode == expected and not err, (proc.returncode, raw[:350], err[:200])
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(20)
    return json.loads(raw), pids


def native(root):
    from etl_reader_process import WindowsFiles
    key, nonce = Ed25519PrivateKey.generate(), secrets.token_hex(32)
    reg = plan(key, PS_CHANNEL, PS_GUID, [40961, 40962, 53504], nonce, support["host"](nonce), 7500)
    document = root / "registration.json"
    document.write_bytes(canonical(reg))
    pin = sha(document.read_bytes())
    package = root / "native.knbench"
    secret = support["pem"](root, "signer", key)
    flags = ["capture", "--plan", document, "--plan-sha256", pin, "--output", package, "--signing-key", secret]
    program = WindowsFiles().system_directory / "WindowsPowerShell/v1.0/powershell.exe"
    workload = [program, "-NoProfile", "-NonInteractive", "-Command", "[Math]::Sqrt(144)"]
    subprocess.run(workload, check=True, capture_output=True, timeout=30)
    saved, pids = observed_capture(flags, workload, 2, 0)
    assert sha(package.read_bytes()) == saved["package_sha256"]
    replay = ["replay", "--package", package, "--sha256", saved["package_sha256"], "--plan-sha256", pin]
    result = cli(replay, 0)
    assert result["source_reconciled"] and result["subscription"]["closing_channel_status"] == 0
    original = root / "observed.evtx"
    cli(replay + ["--get-original", result["subscription"]["export_sha256"], "--destination", original], 0)
    # A separate Windows reader decodes typed provider, process and activity identities from the recovered durable log.
    command = """$ErrorActionPreference='Stop'
    $rows=@(Get-WinEvent -Path $env:KN_BURDEN_ORACLE -Oldest | ForEach-Object {
      try { [pscustomobject]@{n=$_.RecordId; id=$_.Id; provider=[string]$_.ProviderId;
              activity=[string]$_.ActivityId; pid=$_.ProcessId} } finally { $_.Dispose() }
    }); ConvertTo-Json -Compress -InputObject $rows"""
    oracle = json.loads(subprocess.check_output(["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
                        env=dict(os.environ, KN_BURDEN_ORACLE=str(original)), timeout=60))
    assert len(oracle) == result["exported_records"] and [r["n"] for r in oracle] == list(range(oracle[0]["n"], oracle[-1]["n"] + 1))
    expected = [r for r in oracle[1:] if r["provider"] == PS_GUID and r["id"] in reg["event_ids"]]
    for pid in pids:
        own = [r for r in expected if r["pid"] == pid]
        assert {r["id"] for r in own} == set(reg["event_ids"]) and len({r["activity"] for r in own}) == 1
    activities = Counter(r["activity"] for r in expected)
    assert "" not in activities and activities == result["activity_alert_counts"] and len(activities) >= 2
    assert result["alert_events"] == len(expected) and result["linked_activity_incidents"] == len(activities)
    lo, hi = (int(result["observed_awake_host_hours"][k]["numerator"]) for k in ("minimum", "maximum"))
    rate = result["incidents_per_observed_host_hour"]
    assert reg["duration_ms"] * 10000 <= lo <= hi and rate["minimum"]["value"] == len(activities) * 36000000000 / hi
    assert rate["maximum"]["value"] == len(activities) * 36000000000 / lo
    cli(flags, 2)
    missing = dict(reg, channel="KnMissing" + secrets.token_hex(8))
    document.write_bytes(canonical(missing))
    lost_pin = sha(document.read_bytes())
    missing_package = root / "no-channel.knbench"
    missed = cli(["capture", "--plan", document, "--plan-sha256", lost_pin, "--signing-key", secret, "--output", missing_package], 1)
    absent = cli(["replay", "--package", missing_package, "--sha256", missed["package_sha256"], "--plan-sha256", lost_pin], 1)
    assert absent["observation_issue"] == "subscribe" and absent["incidents_per_observed_host_hour"] is None
    for event_id, status in ((65535, 0), (400, 1)):
        classic = dict(reg, channel="Windows PowerShell", event_ids=[event_id], duration_ms=4000)
        document.write_bytes(canonical(classic))
        classic_pin = sha(document.read_bytes())
        path = root / f"classic-{event_id}.knbench"
        ticket, _ = observed_capture(["capture", "--plan", document, "--plan-sha256", classic_pin, "--output", path,
                                      "--signing-key", secret], workload, 1, status)
        view = cli(["replay", "--package", path, "--sha256", ticket["package_sha256"], "--plan-sha256", classic_pin], status)
        assert view["source_reconciled"] and view["subscription_records"] > 0 and view["observed_awake_host_hours"]
        assert view["alert_events"] == 0 and bool(view["unknown_event_types"]) == (status == 1)
        assert (view["incidents_per_observed_host_hour"] is None) == (status == 1)
    print(f"Native subscription and Get-WinEvent agreed on {len(expected)} alert events and {len(activities)} provider activities; "
          f"awake observation was bounded by {lo}..{hi} ticks. An unavailable channel supplied no rate.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        portable(Path(directory), args.fixtures)
        if os.name == "nt":
            native(Path(directory))
