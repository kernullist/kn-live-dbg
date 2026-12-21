"""Check the debugger's public MCP contracts without invoking a debugger command."""

import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import subprocess
import tempfile

from jsonschema import Draft202012Validator


TEXT = {
    "byovd.status", "code.disasm", "memory.compare", "memory.probe", "memory.read_pointers",
    "memory.search", "memory.translate", "snapshot.diff", "timeline.export",
}
LOOKUP = "operations.get"
RECEIPT = "knlivedbg/operation"


def decode(raw):
    def unique(pairs):
        obj = dict(pairs)
        assert len(obj) == len(pairs), "duplicate JSON field"
        return obj

    return json.loads(raw, object_pairs_hook=unique)


def samples(exe):
    with tempfile.TemporaryDirectory(prefix="kn-mcp-debug-output-") as work:
        run = subprocess.run([exe.resolve(strict=True), "--self-test", "mcp-http", "--output-samples"],
                             cwd=work, capture_output=True, timeout=180, check=True)
    assert not run.stderr and b"failed=0" in run.stdout
    wire, reports = {}, []
    for line in run.stdout.splitlines():
        if line.startswith(b"mcp-wire "):
            _, label, raw = line.split(b" ", 2)
            assert label.decode() not in wire
            wire[label.decode()] = decode(raw)
        elif line.startswith(b"mcp-report "):
            _, name, raw = line.split(b" ", 2)
            reports.append((name.decode(), decode(decode(raw))))
    assert set(wire) == {
        "catalog", "capabilities", "invalid", "unknown", "captured", "empty", "failed",
        "report", "partial", "timeout", "pending", "completed", "lookup-invalid", "missing",
    }, "incomplete HTTP fixture"
    return wire, reports


def contracts(wire, reports):
    listing = wire["catalog"]["result"]
    caps = decode(wire["capabilities"]["result"]["contents"][0]["text"])
    assert caps["tools"] == listing and caps["scope"] == "legacy_write_locked"
    names = Counter(name for name, _ in reports)
    assert len(names) == 58 and len(reports) == 59 and names["ti.query"] == 2
    tools = listing["tools"]
    assert len(tools) == 68 and {t["name"] for t in tools} == set(names) | TEXT | {LOOKUP}
    validators = {}
    for tool in tools:
        assert tool["annotations"]["readOnlyHint"] is True
        schema = tool["outputSchema"]
        assert schema["type"] == "object" and "$ref" not in json.dumps(schema)
        Draft202012Validator.check_schema(schema)
        check = Draft202012Validator(schema)
        validators[tool["name"]] = check
        for bad in ({}, [], {"status": "succeeded"}, {"schema": "kn.mcp_text.v1"}):
            assert not check.is_valid(bad)
        denial = {"schema": "kn.mcp_authority.v1", "scope": caps["scope"], "status": "invalid_arguments"}
        assert check.is_valid(denial)
        assert not check.is_valid(dict(denial, scope="observe"))
        assert not check.is_valid(dict(denial, scope="legacy_write_enabled"))
        assert not check.is_valid(dict(denial, status="success"))
        for status in ("text", "error", "unknown_outcome"):
            data = {"schema": "kn.mcp_text.v1", "content_index": 0, "status": status, "automatic_retry": False}
            assert check.is_valid(data)
            assert not check.is_valid(dict(data, automatic_retry=True))
            assert not check.is_valid(dict(data, content_index=1))
            assert not check.is_valid(dict(data, status="succeeded"))
    print("68 read-only contracts, matching capabilities, scopes and text errors")
    return validators


def validate_reports(validators, reports):
    for name, data in reports:
        check = validators[name]
        assert check.is_valid(data), (name, list(data)[:12])
        damaged = copy.deepcopy(data)
        if name in {"threads.list", "vad.list"}:
            assert damaged["processes"]
            damaged["processes"][-1]["schema"] = "unknown"
        else:
            damaged["schema"] = "unknown"
        assert not check.is_valid(damaged), name
        # A schema that checks just the version would still accept this.
        assert not check.is_valid({"schema": data.get("schema")}), name
        if name in {"timeline.query", "graph.query"}:
            assert data["limit"] > 64
            assert check.is_valid(dict(data, limit=5000))
            for limit in (0, "65", 5001):
                assert not check.is_valid(dict(data, limit=limit))
        if name.startswith("memory.read_"):
            assert not check.is_valid(dict(data, space="physical" if data["space"] == "virtual" else "virtual"))
    by_name = dict(reports)
    assert len(by_name["timeline.query"]["events"]) == 65
    assert not validators["process.find"].is_valid(dict(by_name["process.find"], processes=[42]))
    assert not validators["snapshot.diff"].is_valid(by_name["snapshot.show"])
    assert not validators["ti.subscribe"].is_valid(next(body for name, body in reports if name == "ti.query"))
    assert not validators["threads.list"].is_valid(by_name["vad.list"])
    print("59 native JSON samples, wrong versions, missing fields, alternate reports and limits")


def validate_wire(wire, validators):
    def result(label, name, error, *, index=0, state=None):
        reply = wire[label]["result"]
        data = reply["structuredContent"]
        assert reply["isError"] is error and validators[name].is_valid(data), label
        blocks = reply["content"]
        assert all(b["type"] == "text" for b in blocks)
        assert decode(blocks[index]["text"]) == data
        if state is None:
            assert "_meta" not in reply
        else:
            receipt = reply["_meta"][RECEIPT]
            assert validators[LOOKUP].is_valid(receipt) and receipt["state"] == state
            assert receipt["name"] == name and decode(blocks[-1]["text"]) == receipt
        return data

    assert wire["unknown"]["error"]["code"] == -32601 and "result" not in wire["unknown"]
    for label, name in (("invalid", "byovd.status"), ("lookup-invalid", LOOKUP)):
        assert result(label, name, True)["status"] == "invalid_arguments"
    for label, name, text, state, status in (
        ("captured", "byovd.status", 'line "one"\r\nline two\\end\n', "succeeded", "text"),
        ("empty", "timeline.export", "", "succeeded", "text"),
        ("failed", "byovd.status", "unavailable\n", "failed", "error"),
        ("timeout", "process.find", "engine wait ended after dispatch; outcome unknown, inspect state before retrying",
         "unknown_outcome", "unknown_outcome"),
    ):
        data = result(label, name, status != "text", index=1, state=state)
        assert data == {"schema": "kn.mcp_text.v1", "content_index": 0, "status": status, "automatic_retry": False}
        blocks = wire[label]["result"]["content"]
        assert len(blocks) == 3 and blocks[0]["text"] == text
    stats = result("report", "ti.subscribe", False, state="succeeded")
    assert result("partial", "ti.subscribe", True, state="failed") == stats
    assert wire["partial"]["result"]["content"][1]["text"] == "fixture warning"
    timed_out = wire["timeout"]["result"]["_meta"][RECEIPT]
    assert result("pending", LOOKUP, False) == timed_out
    settled = result("completed", LOOKUP, False)
    assert settled["operation_id"] == timed_out["operation_id"] and settled["state"] == "succeeded"
    missing = result("missing", LOOKUP, True)
    assert missing["state"] == "not_retained" and missing["outcome_known"] is False
    print("14 HTTP samples, escaped and empty text, typed errors, timeout and late receipt")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions")
    wire, reports = samples(args.exe)
    validators = contracts(wire, reports)
    validate_reports(validators, reports)
    validate_wire(wire, validators)
    print("PASS")


if __name__ == "__main__":
    main()
