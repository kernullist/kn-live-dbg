"""Compare retained reference clocks with Windows ETL decoding and independently bracketed reads."""

import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import _winapi


def run(args, code=0, cwd=None):
    result = subprocess.run(list(map(str, args)), cwd=cwd, capture_output=True, timeout=60)
    assert result.returncode == code, (args[:2], result.returncode, result.stderr[-350:])
    return result.stdout


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def capture(recorder, folder, *options):
    folder.mkdir()
    before = time.time_ns() // 100
    info = json.loads(run([recorder, folder, *options]))
    after = time.time_ns() // 100
    assert info["system_trace_enable_flags"] == 0
    etl = folder / info["session_id"] / "capture.etl"
    xml = folder / "decoded.xml"
    run([Path(os.environ["SystemRoot"]) / "System32/tracerpt.exe", etl, "-o", xml, "-of", "XML", "-y"], cwd=folder)
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    providers = runpy.run_path(str(Path(__file__).with_name("test-etl-capture-statement.py")))["provider_guids"]
    provider = "{" + info["provider_id"].upper() + "}"
    headers = [decoded_header(ns, e.find(ns + "System"), provider, before, after)
               for e in ET.parse(xml).iter(ns + "Event") if info["provider_id"] in providers(e)]
    return [etl, provider], headers


def decoded_header(ns, system, provider, before, after):
    rendered = system.find(ns + "TimeCreated").get("SystemTime")
    match = re.fullmatch(r"(.*T\d\d:\d\d:\d\d)\.(\d{1,9})(Z|[+-]\d\d:\d\d)", rendered)
    assert match and not match[2][7:].strip("0"), rendered
    wall = datetime.fromisoformat(match[1])
    fraction = int(match[2][:7].ljust(7, "0"))
    # tracerpt can round the suffix of its local calendar output by a minute.
    # Disambiguate the Windows local calendar (including DST folds) and the
    # printed offset against the independent UTC interval of this recording.
    explicit = datetime.fromisoformat(match[1] + match[3].replace("Z", "+00:00"))
    candidates = [explicit] if match[3] == "Z" else [explicit, wall.replace(fold=0), wall.replace(fold=1)]
    times = {int(value.timestamp()) * 10_000_000 + fraction for value in candidates}
    (unix_time,) = [t for t in times if before - 10_000_000 <= t <= after + 10_000_000]
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc) - datetime(1601, 1, 1, tzinfo=timezone.utc)
    execution = system.find(ns + "Execution")
    return dict(filetime=str(unix_time + epoch.days * 86400 * 10_000_000), provider_guid=provider,
                pid=execution.get("ProcessID"), tid=execution.get("ThreadID"), event_id=system.findtext(ns + "EventID"),
                version=system.findtext(ns + "Version"), processor=execution.get("ProcessorID"))


def exercise(cli, fixture, recorder, root, previous):
    first, (first_header,) = capture(recorder, root / "first")
    second, (second_header,) = capture(recorder, root / "second")
    assert first_header["provider_guid"] != second_header["provider_guid"]
    etls = first + second
    truth = {}
    for line in run([fixture, "--write-event-clocks", root, *etls]).splitlines():
        label, *bounds = map(int, line.split())
        truth[label] = bounds
    files = [root / "cases" / f"{i}.kncase" for i in range(1, 33)]
    receipts = root / "case-event-times"
    assert len(truth) == len(files) and all(p.is_file() for p in files)
    windows = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))
    protection, boot = windows["Protection"](), windows["os_boot_guid"]()
    frequency = ctypes.c_longlong()
    assert ctypes.windll.kernel32.QueryPerformanceFrequency(ctypes.byref(frequency))

    def sidecar(file):
        return receipts / (file.name + ".kneventtime")

    def query(paths, *options, directory=receipts, code=0):
        args = [cli, "--offline", "!kmon", "relate", *paths]
        if directory is not None:
            args += ["/event-times", directory]
        return json.loads(run([*args, *options, "/json"], code))

    def rows(report):
        return {Path(row["source_path"]): row for row in report["observations"]}

    def check_read(sample, lo, hi):
        bracket = sample["qpc_interval"]
        assert int(sample["filetime"]) > 0 and int(sample["tick_ms"]) > 0
        assert int(bracket["frequency_hz"]) == frequency.value and lo <= int(bracket["begin"]) <= int(bracket["end"]) <= hi

    page = query(files, "/limit", "128")
    observations = rows(page)
    labels = {row["id"]: int(path.stem) for path, row in observations.items()}
    assert len(labels) == 32
    recorders, surfaces = set(), set()
    for path, row in observations.items():
        n = int(path.stem)
        q_lo, q_hi, v_lo, v_hi, s_lo, s_hi = truth[n]
        raw = sidecar(path).read_bytes()
        envelope, claim = json.loads(raw), row["event_clocks"]
        assert row["event_clock_receipt_status"] == "bound" and claim == envelope["statement"]
        assert row["event_clock_receipt_sha256"] == hashlib.sha256(raw).hexdigest()
        assert claim["clock_boot_id"] == boot and claim["original_bytes_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert protection.decode(bytes.fromhex(envelope["local_protection"])) == (
            "LOCAL=userANDLOCAL=machine", b"kn.evidence_event_time.v1:" + compact(claim))
        recorders.add(claim["clock_recorder"])
        queue, verifier = claim["reference_queue_clock"], claim["verifier_clock_read"]
        check_read(queue, q_lo, q_hi)
        check_read(verifier, v_lo, v_hi)
        assert queue["qpc_interval"] and q_hi + 2 < v_lo
        assert row["event_filetime"] == verifier["filetime"] and row["event_tick"] == verifier["tick_ms"]
        assert row["reference_filetime"] == claim["reference_filetime"] and claim["comparison_padding_ticks"] == "1"
        assert claim["utc_conversion_error_100ns"] is None
        source, surface = claim["source_event_clock"], claim["surface_scan_clock"]
        if n <= 2:
            assert claim["reference_clock_origin"] == "etw_event_header" and surface is None
            expected = (first_header, second_header)[n - 1]
            assert all(source[key] == value for key, value in expected.items()), (n, [k for k in expected if source[k] != expected[k]])
            assert source["filetime"] == row["reference_filetime"] and source["clock_error_100ns"] is None
            assert source["earliest_collector_qpc"] is None and int(source["latest_collector_qpc"]) == int(queue["qpc_interval"]["end"]) + 1
            assert source["ring_sequence"] == source["subscriber_generation"] == "1"
        elif (n - 1) % 3 == 0:
            surfaces.add(n)
            assert source is None and claim["reference_clock_origin"] == "local_surface_scan_start"
            check_read(surface, s_lo, s_hi)
            assert surface["filetime"] == row["reference_filetime"] and s_hi + 2 < q_lo
        elif (n - 1) % 3 == 1:
            assert claim["reference_clock_origin"] == "caller_supplied" and source is None and surface is None
            assert claim["reference_filetime"] == first_header["filetime"]
        else:
            assert claim["reference_clock_origin"] == "local_reference_queue" and source is None and surface is None
            assert claim["reference_filetime"] == queue["filetime"]
    assert len(recorders) == 1
    pairs = set()
    while True:
        for edge in page["decisions"]:
            a, b = labels[edge["left"]], labels[edge["right"]]
            first_n, last_n = sorted((a, b))
            assert truth[first_n][1] + 2 < truth[last_n][0] and truth[last_n][3] + 2 < truth[first_n][2]
            earlier, later = ("left_before_right", "right_before_left") if a < b else ("right_before_left", "left_before_right")
            assert edge["event_clock_order"] == dict(queue_sample_order=earlier, verifier_sample_order=later,
                surface_sample_order=earlier if {a, b} <= surfaces else "unestablished", source_event_order="unestablished",
                left_source_before_right_verifier=True if a <= 2 else None, right_source_before_left_verifier=True if b <= 2 else None)
            assert (first_n, last_n) not in pairs
            pairs.add((first_n, last_n))
        if not page["next_cursor"]:
            break
        page = query(files[::-1], "/limit", "128", "/cursor", page["next_cursor"])
    assert len(pairs) == 496

    few, target, peer = files[:3], files[0], files[1]
    arrival = ["/arrival-times", root / "case-arrival-times"]
    publication = ["/publication-times", root / "case-publication-times"]
    for row in query(few, *arrival, *publication)["observations"]:
        assert row["event_clock_receipt_status"] == row["arrival_receipt_status"] == row["publication_receipt_status"] == "bound"
    assert json.loads(run([fixture, "--read-event-clocks", receipts, *few])) == query(few)
    for opts in ([], arrival, publication, arrival + publication):
        cmd = ["--offline", "!kmon", "relate", *few, *opts, "/json"]
        ordinary = run([cli, *cmd])
        assert all("event_clocks" not in row for row in json.loads(ordinary)["observations"])
        if previous:
            assert ordinary == run([previous, *cmd])
    cursor = query(few, "/limit", "1")["next_cursor"]
    assert cursor and query(few[::-1], "/limit", "1", "/cursor", cursor)["offset"] == "1"
    assert query(few, "/cursor", cursor, directory=None, code=1)["status"] == "stale_or_invalid_cursor"
    sealed, original = sidecar(target).read_bytes(), target.read_bytes()
    claim = json.loads(sealed)["statement"]

    def envelope(value, policy="LOCAL=user AND LOCAL=machine"):
        doc = json.loads(sealed)
        doc["statement"] = value
        doc["local_protection"] = protection.alternate_policy(b"kn.evidence_event_time.v1:" + compact(value), policy).hex()
        return compact(doc)

    def unknown(status, directory=receipts):
        report = query(few, directory=directory)
        row = rows(report)[target]
        assert row["event_clock_receipt_status"] == status and row["event_clocks"] is None, row["event_clock_receipt_status"]
        assert row["reference_filetime"] == first_header["filetime"]
        for edge in report["decisions"]:
            if row["id"] in (edge["left"], edge["right"]):
                assert all(v in ("unestablished", None) for v in edge["event_clock_order"].values())

    sidecar(target).unlink()
    unknown("receipt_unavailable")
    assert query(few, "/limit", "1", "/cursor", cursor, code=1)["status"] == "stale_or_invalid_cursor"
    event = claim["source_event_clock"]
    for data, status in (
        (b"x" * 12289, "receipt_unavailable"), (b"\xef\xbb\xbf" + sealed, "invalid_receipt"),
        (compact(dict(json.loads(sealed), extra=1)), "invalid_receipt"),
        (envelope(dict(claim, extra=1)), "invalid_receipt"),
        (envelope(claim, "LOCAL=user"), "local_protection_unverified"),
        (compact(dict(json.loads(sealed), statement=dict(claim, clock_recorder="1" * 32))), "local_protection_unverified"),
        (sidecar(peer).read_bytes(), "original_bytes_mismatch"),
        (envelope(dict(claim, source_event_clock=dict(event, pid=str(int(event["pid"]) + 1)))), "event_fields_mismatch"),
        (envelope(dict(claim, source_event_clock=dict(event, latest_collector_qpc="1"))), "invalid_receipt"),
        (envelope(dict(claim, source_event_clock=dict(event, header_flags="256"))), "invalid_receipt"),
        (envelope(dict(claim, verifier_clock_read=dict(claim["verifier_clock_read"], filetime="1"))), "event_fields_mismatch"),
    ):
        sidecar(target).write_bytes(data)
        unknown(status)
    sidecar(target).write_bytes(sealed)
    target.write_bytes(b"\xef\xbb\xbf" + original)
    unknown("original_bytes_mismatch")
    target.write_bytes(original)
    copied = root / target.name
    copied.write_bytes(original)
    assert rows(query([copied, peer]))[copied]["event_clocks"] == claim
    junction = root / "junction"
    _winapi.CreateJunction(str(receipts), str(junction))
    try:
        unknown("receipt_unavailable", junction)
    finally:
        junction.rmdir()

    def clocks(value, queue, verifier):
        result = dict(value, reference_queue_clock=dict(value["reference_queue_clock"], qpc_interval=queue),
                      verifier_clock_read=dict(value["verifier_clock_read"], qpc_interval=verifier))
        result["source_event_clock"] = dict(value["source_event_clock"],
            latest_collector_qpc=str(int(queue["end"]) + 1) if queue else None)
        return result

    def interval(lo, hi, hz=frequency.value):
        return dict(begin=str(lo), end=str(hi), frequency_hz=str(hz))

    other = json.loads(sidecar(peer).read_bytes())["statement"]
    other_sealed = sidecar(peer).read_bytes()
    for start in (1, (1 << 63) - 17):
        for gap in range(4):
            end, begin = start + 5, start + 5 + gap
            sidecar(target).write_bytes(envelope(clocks(claim, interval(start, end), interval(end, end))))
            sidecar(peer).write_bytes(envelope(clocks(other, interval(begin, begin), interval(begin, start + 16))))
            report = query([target, peer])
            edge = report["decisions"][0]
            target_is_left = edge["left"] == rows(report)[target]["id"]
            order = edge["event_clock_order"]
            expected = "left_before_right" if target_is_left else "right_before_left"
            assert order["queue_sample_order"] == order["verifier_sample_order"] == (expected if gap > 2 else "indeterminate_within_bounds")
            assert order["left_source_before_right_verifier"] is (True if target_is_left and gap > 2 else None)
            assert order["right_source_before_left_verifier"] is (True if not target_is_left and gap > 2 else None)
    sidecar(peer).write_bytes(other_sealed)
    maximum = interval((1 << 63) - 1, (1 << 63) - 1)
    sidecar(target).write_bytes(envelope(clocks(claim, maximum, maximum)))
    maximum_event = rows(query([target, peer]))[target]["event_clocks"]["source_event_clock"]
    assert int(maximum_event["latest_collector_qpc"]) == 1 << 63
    sidecar(target).write_bytes(envelope(clocks(claim, interval(1, 8), interval(1, 8))))
    unknown("invalid_receipt")
    for value, expected in (
        (clocks(claim, None, None), "unestablished"),
        (clocks(claim, interval(2, 3, 1), interval(4, 5, 1)), "different_clock_domain"),
        (dict(claim, clock_boot_id="1" * 32), "different_clock_domain"),
    ):
        sidecar(target).write_bytes(envelope(value))
        report = query([target, peer])
        order = report["decisions"][0]["event_clock_order"]
        assert rows(report)[target]["event_clock_receipt_status"] == "bound"
        assert order["queue_sample_order"] == order["verifier_sample_order"] == expected
        assert order["left_source_before_right_verifier"] is order["right_source_before_left_verifier"] is None
    stepped = dict(claim, reference_queue_clock=dict(claim["reference_queue_clock"], filetime=str((1 << 63) - 1)))
    sidecar(target).write_bytes(envelope(stepped))
    report = query([target, peer])
    assert rows(report)[target]["event_clocks"] == stepped and report["decisions"][0]["event_clock_order"]["source_event_order"] == "unestablished"
    sidecar(target).write_bytes(sealed)
    assert query(few, "/limit", "1", "/cursor", cursor)["offset"] == "1"
    new = root / "second-reader"
    new.mkdir()
    run([fixture, "--write-event-clocks", new, *etls])
    independent = root / "independent.kncase"
    independent.write_bytes((new / "cases" / target.name).read_bytes())
    sidecar(independent).write_bytes((new / receipts.name / sidecar(target).name).read_bytes())
    report = query([independent, target])
    remote = rows(report)[independent]["event_clocks"]
    assert remote["clock_boot_id"] == boot and remote["clock_recorder"] != claim["clock_recorder"]
    assert report["decisions"][0]["event_clock_order"]["verifier_sample_order"] == "different_clock_domain"
    alias = root / "output-alias"
    os.link(sidecar(target), alias)
    for stream, extra in (("stdout", []), ("stderr", ["/invalid"])):
        with alias.open("r+b") as sink:
            streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            streams[stream] = sink
            result = subprocess.run([cli, "--offline", "!kmon", "relate", *few, *extra, "/event-times", receipts], **streams, timeout=30)
        assert result.returncode == 2 and not result.stdout and not result.stderr and sidecar(target).read_bytes() == sealed
    for opts in (["/event-times"], ["/event-times", "/json"], ["/event-times", receipts, "/event-times", receipts]):
        run([cli, "--offline", "!kmon", "relate", *few, *opts], 2)
    assert not list(root.rglob("*.pending-*"))
    print("Two Windows ETLs, 32 references, 496 pairs, reverse verifier order, causal upper bounds, CNG binding, cursors and output aliases passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("cli", "fixture", "recorder", "previous-cli"):
        parser.add_argument("--" + name, type=Path, required=name != "previous-cli")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-event-clocks-") as directory:
        exercise(args.cli.resolve(), args.fixture.resolve(), args.recorder.resolve(), Path(directory), args.previous_cli)
