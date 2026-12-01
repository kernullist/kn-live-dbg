"""Compare the product's live and archived mapping edges with the exact original JSONL bytes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def build_fixture(directory):
    repo = Path(__file__).resolve().parents[1]
    sources = ("TimelineStore", "TimelineModel", "TimelineImageBacking", "SnapshotJson", "SnapshotModel",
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("fixture", type=Path, nargs="?", help="prebuilt writer, otherwise build with the x64 VS developer environment")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        fixture = args.fixture.resolve() if args.fixture else build_fixture(directory)
        exercise(args.cli.resolve(), fixture, directory)
