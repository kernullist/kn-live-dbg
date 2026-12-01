"""Compare the product's live and archived mapping edges with the exact original JSONL bytes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def build_fixture(directory):
    repo = Path(__file__).resolve().parents[1]
    sources = ("TimelineStore", "TimelineModel", "TimelineImageBacking", "TimelineImageReference", "ReferenceArtifact", "EvidencePrivacy", "SnapshotJson", "SnapshotModel",
               "SnapshotBootReceipt", "TimelineControlObservation", "AnalystSnapshot", "ThreatIntelSubscriber")
    fixture = directory / "backing-fixture.exe"
    subprocess.run(["cl", "/nologo", "/O1", "/GL", "/Gy", "/Gw", "/EHsc", "/std:c++17", "/utf-8",
                    "/DUNICODE", "/D_UNICODE", "/DNOMINMAX", "/DWIN32_LEAN_AND_MEAN", f"/I{repo / 'user'}",
                    f"/Fe:{fixture}", repo / "tools" / "timeline-image-backing-fixture.cpp",
                    *(repo / "user" / (source + ".cpp") for source in sources), "/link", "/LTCG", "/OPT:REF",
                    "/OPT:ICF", "ncrypt.lib", "bcrypt.lib", "crypt32.lib", "advapi32.lib", "ole32.lib", "tdh.lib"],
                   cwd=directory, check=True, timeout=300)
    return fixture


def exercise(cli, fixture, directory):
    root = directory / "writer"
    subprocess.run([fixture, root], check=True, timeout=45)
    archive = root / "archive.jsonl"
    original = archive.read_bytes()
    lines = original.splitlines(keepends=True)
    rows = [json.loads(line) for line in lines]
    graph = json.loads((root / "graph.json").read_bytes())
    assert len(rows) == 13 and rows[-1]["acquisition"] == "supplied_record"
    assert len({row["eventId"] for row in rows}) == len(rows)

    def mapped(graph):
        return {edge["firstEventId"]: edge for edge in graph["edges"] if edge["kind"] == "mapped_from"}

    edges = mapped(graph)
    assert set(edges) == {1, 2, 3}
    assert any(edge["kind"] == "process-loads-image" for edge in graph["edges"])
    filtered = json.loads((root / "filtered.json").read_bytes())
    assert filtered["truncated"] and mapped(filtered) == {1: edges[1]}
    assert not (root / "withheld.knimagemap").exists()
    receipts = {i: root / f"{i}.knimagemap" for i in edges}
    before = {path: sha(path.read_bytes()) for path in (archive, *receipts.values())}
    calls = 0

    def replay(source, receipt, expected, status):
        nonlocal calls
        calls += 1
        run = subprocess.run([cli, "--offline", "!timeline", "mapped-from", source, receipt],
                             capture_output=True, timeout=45)
        assert run.returncode == expected, (run.returncode, run.stdout, run.stderr)
        result = json.loads(run.stdout)
        assert not run.stderr and result["status"] == status
        if expected:
            assert result["edge"] is None and "line" not in result
        return result

    nodes = {node["id"]: node for node in graph["nodes"]}
    for i, edge in edges.items():
        row = rows[i - 1]
        native = row["evidence"]
        digest = sha(lines[i - 1][:-1])
        assert lines[i - 1][-1:] == b"\n" and int(native["file_object"], 16) != 0
        assert row["acquisition"] == "local_kernel_ring" and native["extended_info"] == "true"
        assert edge["from"] == "image-mapping:" + digest and edge["to"] == "file-object-at-load:" + digest
        assert any(link["kind"] == "source-observes-mapping" and link["from"] == "source:kernel-live" and
                   link["to"] == edge["from"] and link["firstEventId"] == link["lastEventId"] == i for link in graph["edges"])
        assert all(nodes[edge[side]]["eventCount"] == 1 for side in ("from", "to"))
        assert edge["lastEventId"] == i and edge["eventCount"] == 1
        proof = edge["evidence"]
        assert proof["original_event_sha256"] == digest
        assert proof["policy"] == "kn.timeline_image_backing.v1" and proof["scope"] == "image_load_callback"
        for field in proof["source_fields"]:
            parent, name = field[1:].split("/")
            assert int(row[parent][name], 16) > 0
        assert int(proof["image_bytes"]) == int(native["image_size"], 16)
        assert proof["sequence"] == native["sequence"] and int(proof["timestamp_filetime"]) == row["timestampFileTime"]
        assert proof["pid"] == row.get("pid", 0)
        assert proof["system_mode"] == (i == 3) and proof["partial_map"] == (i == 2)
        assert all(native[key] not in json.dumps(edge) for key in ("image_base", "file_object"))
        saved = replay(archive, receipts[i], 0, "bound")
        assert saved["edge"] == edge and saved["line"] == i and saved["archive_sha256"] == sha(original)
        assert saved["receipt_sha256"] == before[receipts[i]]
    assert rows[0]["evidence"]["file_object"] == rows[1]["evidence"]["file_object"]
    assert rows[0]["evidence"]["image_base"] == rows[1]["evidence"]["image_base"]
    assert rows[0]["evidence"]["image_path"] == rows[1]["evidence"]["image_path"] and "image_path" not in rows[2]["evidence"]

    changed = directory / "modified.jsonl"
    for old, new in ((b"local_kernel_ring", b"supplied_record"), (b"fixture-", b"Fixture-"),
                     (b'"eventId":1,', b'"eventId":1, '), (b'"partial_map"', b'"partial_map_x"')):
        target = 2 if old == b'"partial_map"' else 1
        replacements = lines.copy()
        replacements[target - 1] = replacements[target - 1].replace(old, new, 1)
        assert replacements != lines
        changed.write_bytes(b"".join(replacements))
        replay(changed, receipts[target], 1, "original_bytes_mismatch")
    changed.write_bytes(b"".join(lines[1:]))
    replay(changed, receipts[1], 1, "original_event_missing")
    changed.write_bytes(lines[0])
    replay(changed, receipts[2], 1, "original_event_missing")
    for duplicate in (lines[0], lines[0].replace(b"fixture-", b"other-")):
        changed.write_bytes(lines[0] + duplicate + b"".join(lines[1:]))
        replay(changed, receipts[1], 1, "invalid_archive_order_or_format")
    changed.write_bytes(original[:-1])
    replay(changed, receipts[1], 1, "incomplete_final_line")
    for cut in (1, 9, 12, 128, 1024):
        # Put the selected row across a physical 64 KiB read boundary.
        header = b'{"eventId":1,"padding":"'
        padding = 65536 - cut - len(header) - 3
        changed.write_bytes(header + b"x" * padding + b'"}\n' + lines[1])
        assert replay(changed, receipts[2], 0, "bound")["edge"] == edges[2]
    changed.write_bytes(b'{"eventId":1,"padding":"' + b"x" * (2 << 20) + b'"}\n' + lines[1])
    assert replay(changed, receipts[2], 0, "bound")["edge"] == edges[2]
    changed.write_bytes(b'{"eventId":2,"padding":"' + b"x" * (2 << 20) + b'"}\n')
    replay(changed, receipts[2], 1, "source_event_too_large")

    receipt = json.loads(receipts[1].read_bytes())
    other = json.loads(receipts[2].read_bytes())
    bad = directory / "other-receipt"
    for key, value, status in (("local_protection", other["local_protection"], "local_protection_unverified"),
                               ("local_protection", "00", "local_protection_unverified"),
                               ("statement", other["statement"], "local_protection_unverified"),
                               ("schema", "kn.timeline_image_backing_replay.v1", "invalid_receipt")):
        bad.write_bytes(json.dumps({**receipt, key: value}, separators=(",", ":")).encode())
        replay(archive, bad, 1, status)
    bad.write_bytes(b"\xef\xbb\xbf" + receipts[1].read_bytes())
    replay(archive, bad, 1, "invalid_receipt")
    protection = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))["Protection"]()
    message = b"kn.timeline_image_backing.v1:" + compact(receipt["statement"])
    assert protection.decode(bytes.fromhex(receipt["local_protection"]))[1] == message
    for plain, policy in ((message, "LOCAL=user"), (b"another-policy:" + message, "LOCAL=user AND LOCAL=machine")):
        bad.write_bytes(compact({**receipt, "local_protection": protection.alternate_policy(plain, policy).hex()}))
        replay(archive, bad, 1, "local_protection_unverified")
    # Even a test-created local seal cannot make a supplied or incomplete row satisfy the source policy.
    for row in (rows[-1], rows[3], rows[4], rows[9]):
        raw = compact(row)
        claim = dict(event_id=str(row["eventId"]), original_event_sha256=sha(raw))
        plain = b"kn.timeline_image_backing.v1:" + compact(claim)
        seal = protection.alternate_policy(plain, "LOCAL=user AND LOCAL=machine").hex()
        bad.write_bytes(compact(dict(schema=receipt["schema"], statement=claim, local_protection=seal)))
        changed.write_bytes(raw + b"\n")
        replay(changed, bad, 1, "unqualified_original")
    replay(archive, directory / "missing", 1, "receipt_unavailable")
    replay(directory / "missing", receipts[1], 1, "archive_unavailable")

    aliases = 0
    for index, source in enumerate((archive, receipts[1])):
        alias = directory / f"alias-{index}"
        os.link(source, alias)
        for stream in ("stdout", "stderr"):
            for action, tail in (("mapped-from", []), ("mapped-from", ["extra"]), ("unknown", [])):
                with alias.open("ab") as destination:
                    sinks = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: destination}
                    run = subprocess.run([cli, "--offline", "!timeline", action, archive, receipts[1], *tail],
                                         timeout=45, **sinks)
                assert run.returncode == 2 and not run.stdout and not run.stderr
                assert sha(source.read_bytes()) == before[source]
                aliases += 1
        # The restricted launch parser runs before the ordinary offline command.
        for prefix, tail, code in (([], ["--mode", "offline"], 2), (["--mode", "offline"], [], 5)):
            with alias.open("ab") as destination:
                run = subprocess.run([cli, *prefix, "--offline", "!timeline", "mapped-from", archive, receipts[1], *tail],
                                     stdout=destination, stderr=subprocess.PIPE, timeout=45)
            assert run.returncode == code and not run.stderr and sha(source.read_bytes()) == before[source]
            aliases += 1
    assert all(sha(path.read_bytes()) == digest for path, digest in before.items())
    print(f"{len(rows)} source rows, {len(edges)} callback edges, {calls} archived reads, {aliases} redirected input checks")


def exercise_file_ids(cli, previous_cli, fixture, directory):
    inputs = directory / "file-ids"
    inputs.mkdir()
    first, second = inputs / "first.dll", inputs / "second.dll"
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "version.dll", first)
    shutil.copyfile(first, second)
    file_id = runpy.run_path(str(Path(__file__).with_name("test-process-primary-image-file.py")))["file_id"]
    original, newer = file_id(first), file_id(second)
    assert original != newer
    subprocess.run([fixture, "--file-ids", inputs], check=True, timeout=45)
    root = inputs / "capture"
    image = root / "visible.dll"
    assert file_id(image) == newer and file_id(root / "held.dll") == original
    assert subprocess.run([fixture, "--file-ids", inputs], timeout=45).returncode == 21
    image.unlink()
    (root / "held.dll").unlink()
    first.unlink()
    second.unlink()
    archive = root / "archive.jsonl"
    before = archive.read_bytes()
    lines = before.splitlines()
    rows = [json.loads(line) for line in lines]
    graph = json.loads((root / "graph.json").read_bytes())
    edges = {e["firstEventId"]: e for e in graph["edges"] if e["kind"] == "mapped_from"}
    nodes = {n["id"]: n for n in graph["nodes"]}
    assert len(rows) == 15 and set(edges) == set(range(1, 15)) - {4}
    assert rows[14]["acquisition"] == "supplied_record" and rows[14]["evidence"]["image_file_id_128"] == original.split(":")[1]
    assert not (root / "4.knimagemap").exists() and not (root / "15.knimagemap").exists()
    evidence = [r["evidence"] for r in rows]
    assert [item.get("image_file_query") for item in evidence[:14]] == [
        "queried", "queried", "queried", "no_file_object", "reference_not_retained", "file_cleanup_completed",
        "queried", "queried", "queried", "queried", "queried", "invalid_sample", "invalid_sample", None]
    for i in (3, 4, 5, 6, 7, 11, 12, 13):
        assert "image_file_id_128" not in evidence[i] and "image_file_volume_serial" not in evidence[i]
    assert int(evidence[6]["image_file_ntstatus"]) == 0xc0000128 and evidence[7]["image_file_returned_bytes"] == "16"
    assert evidence[8]["image_file_volume_serial"] == "0" and evidence[9]["image_file_id_128"] == "0" * 32
    assert int(evidence[10]["image_file_begin_utc"]) > int(evidence[10]["image_file_end_utc"])
    assert not any(k.startswith("image_file_") for k in evidence[13])

    def replay(product, source, receipt, success=True):
        run = subprocess.run([product, "--offline", "!timeline", "mapped-from", source, receipt], capture_output=True, timeout=45)
        assert run.returncode == (0 if success else 1) and not run.stderr, (run.returncode, run.stderr)
        return json.loads(run.stdout)

    for i, edge in edges.items():
        digest = sha(lines[i - 1])
        receipt = root / f"{i}.knimagemap"
        proof = edge["evidence"]
        assert proof["original_event_sha256"] == digest and nodes[edge["to"]]["eventCount"] == 1
        if i <= 3:
            identity = newer if i == 2 else original
            fields = evidence[i - 1]
            assert fields["image_file_volume_serial"] + ":" + fields["image_file_id_128"] == identity
            assert edge["to"] == "volume-file:" + identity + ":" + digest and nodes[edge["to"]]["kind"] == "volume-file"
            query = proof["file_id_query"]
            assert query["scope"] == "retained_callback_file_object"
            assert len(query["source_fields"]) == 7 and all(pointer[10:] in fields for pointer in query["source_fields"])
            assert int(query["end_utc"]) >= int(query["begin_utc"]) >= rows[i - 1]["timestampFileTime"]
            assert fields["image_file_ntstatus"] == "0" and fields["image_file_returned_bytes"] == "24"
        else:
            assert edge["to"] == "file-object-at-load:" + digest and "file_id_query" not in proof
        result = replay(cli, archive, receipt)
        assert result["status"] == "bound" and result["edge"] == edge and result["line"] == i
        if previous_cli:
            old_edge = replay(previous_cli, archive, receipt)["edge"]
            assert old_edge["to"] == "file-object-at-load:" + digest and "file_id_query" not in old_edge["evidence"]
    assert edges[1]["to"] != edges[3]["to"]
    assert len({r["evidence"]["image_path"] for r in rows[:3]}) == 1
    changed = root / "changed.jsonl"
    swapped = lines.copy()
    swapped[0] = swapped[0].replace(original.split(":")[1].encode(), newer.split(":")[1].encode())
    changed.write_bytes(b"\n".join(swapped) + b"\n")
    rejected = replay(cli, changed, root / "1.knimagemap", False)
    assert rejected["status"] == "original_bytes_mismatch" and rejected["edge"] is None
    assert archive.read_bytes() == before
    print(f"15 file-ID rows, 3 event-scoped ID edges, 10 object-only edges, read-only MEM_IMAGE pathname replacement, "
          f"32-slot rollover/reset, {len(edges)} post-exit replays, {len(edges) if previous_cli else 0} previous-reader checks")


def exercise_streams(cli, prior, fixture, directory):
    root = directory / "streams"
    root.mkdir()
    first, alias, copy = (root / name for name in ("first.dll", "alias.dll", "copy.dll"))
    retained = root / "retained.bin"
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "version.dll", first)
    os.link(first, alias)
    shutil.copyfile(first, copy)
    shutil.copyfile(first, retained)
    alternate = Path(str(first) + ":alternate")
    alternate.write_bytes(first.read_bytes())
    file_id = runpy.run_path(str(Path(__file__).with_name("test-process-primary-image-file.py")))["file_id"]
    identity = file_id(first)
    assert file_id(alias) == file_id(alternate) == identity and file_id(copy) != identity and file_id(retained) != identity
    reference = retained.read_bytes()
    assert reference == alternate.read_bytes() == copy.read_bytes()
    subprocess.run([fixture, "--streams", root], check=True, timeout=60)
    for path in (alternate, first, alias, copy):
        path.unlink()
    published = root / "observations"
    archive = published / "archive.jsonl"
    original = archive.read_bytes()
    lines = original.splitlines()
    rows = [json.loads(line) for line in lines]
    graph = json.loads((published / "graph.json").read_bytes())
    edges = {e["firstEventId"]: e for e in graph["edges"] if e["kind"] == "mapped_from"}
    assert len(rows) == 16 and set(edges) == set(range(1, 16)) - {10}
    assert not (published / "10.knimagemap").exists() and not (published / "16.knimagemap").exists()
    assert rows[-1]["acquisition"] == "supplied_record"
    def observed_file(row):
        ev = row["evidence"]
        return ev["image_file_volume_serial"] + ":" + ev["image_file_id_128"]
    assert observed_file(rows[0]) == observed_file(rows[1]) == observed_file(rows[3]) == identity
    assert observed_file(rows[2]) != identity
    assert "file_id_query" not in edges[5]["evidence"] and int(rows[4]["evidence"]["image_file_ntstatus"]) != 0
    checked = {"same_stream", "different_stream"}
    states = {1: "same_stream", 2: "same_stream", 3: "different_stream", 4: "different_stream", 5: "same_stream",
              6: "comparison_unavailable", 7: "comparison_unavailable", 8: "comparison_unavailable",
              9: "reference_not_retained", 11: "file_cleanup_completed", 12: "stream_unavailable",
              13: "source_stream_changed", 14: "comparison_unavailable", 15: "comparison_unavailable"}
    def replay(product, source, receipt, content, code):
        extra = ["/reference", content] if content is not None else []
        run = subprocess.run([product, "--offline", "!timeline", "mapped-from", source, receipt, *extra],
                             capture_output=True, timeout=45)
        assert run.returncode == code and not run.stderr, (run.returncode, run.stdout[-360:], run.stderr[-160:])
        return json.loads(run.stdout)
    for i, expected in states.items():
        receipt = published / f"{i}.knimagemap"
        result = replay(cli, archive, receipt, retained, 0 if expected in checked else 1)
        stream = result["reference_stream"]
        assert result["edge"] == edges[i] and result["status"] == "bound" and stream["status"] == expected
        digest = sha(lines[i - 1])
        assert result["edge"]["evidence"]["original_event_sha256"] == digest
        if expected == "comparison_unavailable":
            assert "recorded_comparison" not in stream and "supplied_sha256" not in stream
        else:
            assert stream["supplied_bytes_match"] and stream["supplied_sha256"] == sha(reference)
            assert int(stream["supplied_bytes"]) == len(reference) and stream["recorded_comparison"] == expected
            proof = edges[i]["evidence"]["stream_comparison"]
            assert proof["status"] == expected and proof["reference_sha256"] == sha(reference)
            assert all(pointer[10:] in rows[i - 1]["evidence"] for pointer in proof["source_fields"])
            if expected == "reference_not_retained":
                assert "compare_begin_utc" not in proof and "compare_end_utc" not in proof
            else:
                assert int(proof["compare_end_utc"]) >= int(proof["compare_begin_utc"]) >= int(rows[i - 1]["timestampFileTime"])
                assert int(rows[i - 1]["timestampFileTime"]) >= int(proof["read_end_utc"]) >= int(proof["read_begin_utc"])
        if expected == "same_stream":
            assert stream["edge"] == dict(kind="mapped_from", scope="compared_file_stream", **{
                "from": "image-mapping:" + digest, "to": "stream-reference:" + sha(reference) + ":" + digest})
        else:
            assert stream["edge"] is None
        if prior:
            old = replay(prior, archive, receipt, None, 0)
            assert "reference_stream" not in old and "stream_comparison" not in old["edge"]["evidence"]
            assert old["edge"]["to"] == edges[i]["to"]

    receipt = published / "1.knimagemap"
    wrong = root / "other.bin"
    wrong.write_bytes(bytes([reference[0] ^ 1]) + reference[1:])
    mismatch = replay(cli, archive, receipt, wrong, 1)["reference_stream"]
    assert mismatch["status"] == "reference_bytes_mismatch" and mismatch["recorded_comparison"] == "same_stream"
    assert not mismatch["supplied_bytes_match"] and mismatch["edge"] is None
    assert replay(cli, archive, receipt, root / "absent", 1)["reference_stream"]["status"] == "reference_unavailable"
    altered = root / "altered.jsonl"
    altered.write_bytes(original.replace(b'"image_stream_comparison":"same_stream"', b'"image_stream_comparison":"different_stream"', 1))
    bad = replay(cli, altered, receipt, retained, 1)
    assert bad["status"] == "original_bytes_mismatch" and bad["edge"] is None and bad["reference_stream"]["status"] == "original_unverified"
    protected = (archive, receipt, retained)
    for source in protected:
        alias = root / ("sink-" + source.name)
        os.link(source, alias)
        before = source.read_bytes()
        for stream in ("stdout", "stderr"):
            with alias.open("ab") as destination:
                streams = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: destination}
                unsafe = subprocess.run([cli, "--offline", "!timeline", "mapped-from", archive, receipt, "/reference", retained],
                                        timeout=45, **streams)
            assert unsafe.returncode == 2 and not unsafe.stdout and not unsafe.stderr and source.read_bytes() == before
    assert archive.read_bytes() == original and retained.read_bytes() == reference
    print(f"4 native image/data comparisons, shared NTFS ID across two streams, {len(states)} post-exit reference replays, "
          f"6 output alias checks, {len(states) if prior else 0} file-ID reader checks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("fixture", type=Path, nargs="?", help="prebuilt writer, otherwise build with the x64 VS developer environment")
    parser.add_argument("--previous-cli", type=Path, help="verify the previous reader on the new archive")
    parser.add_argument("--file-id-cli", type=Path, help="verify the file-ID reader on stream comparison rows")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        fixture = args.fixture.resolve() if args.fixture else build_fixture(directory)
        exercise(args.cli.resolve(), fixture, directory)
        exercise_file_ids(args.cli.resolve(), args.previous_cli.resolve() if args.previous_cli else None, fixture, directory)
        exercise_streams(args.cli.resolve(), args.file_id_cli.resolve() if args.file_id_cli else None, fixture, directory)
