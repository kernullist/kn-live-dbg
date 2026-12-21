"""Exercise 2026 stdio requests and replay the controller's synthetic replies over local TLS."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile


TOOLS = Path(__file__).resolve().parent
TLS = runpy.run_path(str(TOOLS / "test-mcp-observe-tls.py"))
T = runpy.run_path(str(TOOLS / "test-mcp-query-reservation.py"))
REVISION, LEGACY = "2026-07-28", "2025-06-18"
VERSION = "io.modelcontextprotocol/protocolVersion"
CAPS = "io.modelcontextprotocol/clientCapabilities"
INFO = "io.modelcontextprotocol/clientInfo"
SERVER = "io.modelcontextprotocol/serverInfo"
RECEIPT = "knlivedbg/operation"
NEXT = "kn://operations/next"


def request(method, params=None, identity=1, metadata=None):
    meta = {VERSION: REVISION, CAPS: {}} if metadata is None else metadata
    return dict(jsonrpc="2.0", method=method, params=dict(params or {}, _meta=meta), id=identity)


def encode(messages):
    return b"".join((json.dumps(item) + "\n").encode() for item in messages)


def run(command, data, directory, token, success=True):
    env = dict(os.environ, KNLIVEDBG_TOKEN=token, KNLIVEDBG_TLS_CA=str(directory / "ca.pem"),
               SSLKEYLOGFILE=str(directory / "keylog"), PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
    child = subprocess.run(command, input=data, capture_output=True, timeout=45, cwd=directory, env=env)
    assert token.encode() not in child.stdout + child.stderr and not (directory / "keylog").exists()
    if not success:
        assert child.returncode and not child.stdout
        return
    assert child.returncode == 0 and not child.stderr, "stdio process failed"
    return [json.loads(line) for line in child.stdout.splitlines()]


def command_lines(server, directory):
    descriptor = directory / "endpoint.json"
    url = server.url + "/"
    descriptor.write_text(json.dumps(dict(transport="https", url=url, remote_url="", client_url=url, bind="127.0.0.1",
                                          port=server.server_port, write=False, token_source="principal")), encoding="utf-8")
    ps = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", TOOLS / "mcp-bridge.ps1",
          "-StdioProtocol", REVISION]
    return ([sys.executable, "-I", "-B", TOOLS / "mcp-observe-tls.py", "--endpoint", url, "--stdio-protocol", REVISION],
            [*ps, "-TlsEndpoint", url], [*ps, "-EndpointPath", descriptor, "-PreferRemote"])


def complete(reply, identity):
    assert set(reply) == {"jsonrpc", "id", "result"} and reply["jsonrpc"] == "2.0"
    assert type(reply["id"]) is type(identity) and reply["id"] == identity
    result = reply["result"].copy()
    assert result.pop("resultType") == "complete"
    meta = result.pop("_meta").copy()
    assert meta.pop(SERVER) == {"name": "knlivedbg-observe-stdio", "version": "1.0"}
    if meta:
        result["_meta"] = meta
    return result


def local(directory):
    token = T["secret"]()
    with TLS["endpoint_fixture"](directory, token, "valid") as server:
        cmd, _, descriptor = command_lines(server, directory)
        missing = dict(jsonrpc="2.0", method="server/discover", id=2)
        expired = request("tools/list", metadata={VERSION: LEGACY, CAPS: {}})
        invalid = [missing, request("tools/list", metadata={VERSION: REVISION}),
                   request("tools/list", metadata={VERSION: REVISION, CAPS: []}),
                   request("ping", metadata={VERSION: REVISION, CAPS: {}, INFO: {"name": 2}}),
                   request("tools/call", {"name": "timeline.query", "arguments": None}),
                   request("tools/call", {"name": "timeline.query", "requestState": "unexpected"}),
                   request("resources/read", {"uri": NEXT + "/other"}),
                   request("resources/list", {"cursor": "unexpected"}), request("tools/call", {"name": "unlisted"})]
        unknown = [request("tasks/list"), request("initialize"), request("prompts/get")]
        silent = [dict(jsonrpc="2.0", method=m, params={}) for m in ("notifications/initialized", "tools/call")]
        batch = [request("server/discover"), request("resources/templates/list"), expired, *invalid, *unknown,
                 *silent, request("ping", identity=0), request("ping", identity=None)]
        data = encode(batch) + br'{"method":"ping","id":1,"id":2,"jsonrpc":"2.0"}' + b"\n"
        replies = run(cmd, data, directory, token)
        assert len(replies) == 3 + len(invalid) + len(unknown) + 3
        assert complete(replies[0], 1) == {"supportedVersions": [REVISION], "capabilities": {"tools": {}, "resources": {}}}
        assert complete(replies[1], 1) == {"resourceTemplates": []}
        assert replies[2]["error"]["code"] == -32022
        assert replies[2]["error"]["data"] == {"supported": [REVISION], "requested": LEGACY}
        assert [r["error"]["code"] for r in replies[3:-3]] == [-32602] * len(invalid) + [-32601] * len(unknown)
        assert complete(replies[-3], 0) == {}
        assert [r["error"]["code"] for r in replies[-2:]] == [-32600, -32700]
        path = Path(descriptor[descriptor.index("-EndpointPath") + 1])
        path.write_text(json.dumps(dict(transport="http", url="http://127.0.0.1:51766/mcp/", token_source="principal")))
        run(descriptor, data, directory, token, success=False)
        assert not server.seen
    print("Local discovery, metadata, version errors, notification silence and plaintext refusal without a POST", flush=True)


@contextmanager
def live_adapter(directory, product, token):
    """Only in this test, terminate TLS on loopback in front of our HTTP.sys fixture."""
    originals = []

    def respond(message, observed):
        path, method, authorized, session, versions, _ = observed
        if not authorized or path != "/mcp/":
            return 403, None
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if method == "initialize":
            assert not versions and session is None
        else:
            assert versions == [LEGACY] and session == server.session
            headers.update({"Mcp-Session-Id": session, "MCP-Protocol-Version": versions[0]})
        connection = http.client.HTTPConnection("127.0.0.1", product.port, timeout=45)
        try:
            connection.request("POST", "/mcp/", json.dumps(message, separators=(",", ":")), headers)
            response = connection.getresponse()
            data = response.read()
            if method == "initialize":
                server.session = response.getheader("Mcp-Session-Id")
            reply = json.loads(data) if data else None
            if method not in ("initialize", "notifications/initialized"):
                originals.append(reply["result"])
            return response.status, reply
        finally:
            connection.close()

    with TLS["endpoint_fixture"](directory, token, "valid", responder=respond) as server:
        upstream = TLS["ObserveClient"](server.url, token, directory / "ca.pem")
        yield TLS["client_module"]["StdioAdapter"](upstream), originals
        assert not originals
        assert [r[1] for r in server.seen[:2]] == ["initialize", "notifications/initialized"]
        assert sum(r[1] == "initialize" for r in server.seen) == 1


def capture(exe, directory):
    """Collect exact replies in memory from the controller's owned HTTP.sys fixture."""
    owner, reader, unlock = (T["secret"]() for _ in range(3))
    grants = [(*T["grant"](owner, "ti"), "b" * 32, "73", "100"), T["grant"](reader)]
    root = directory / "private"
    transcript, limited = [], []

    def record(client, log, method, params):
        identity = len(log) + 1
        adapter, originals = client
        result = complete(adapter.request(request(method, params, identity)), identity)
        assert [result] == originals
        originals.clear()
        log.append((method, params, result))
        return result

    with (T["listener"](exe, root, unlock, grants=grants, access=[(grants[1][0], "evidence")]) as server,
          live_adapter(directory, server, owner) as client, live_adapter(directory, server, reader) as peer,
          ThreadPoolExecutor(max_workers=1) as pool):
        for method in ("tools/list", "resources/list"):
            record(client, transcript, method, {})
        caps = record(client, transcript, "resources/read", {"uri": "kn://capabilities"})
        handle = json.loads(caps["contents"][0]["text"])["target_session"]
        assert handle and handle != client[0].upstream.session
        reservation = record(client, transcript, "resources/read", {"uri": NEXT})
        operation = json.loads(reservation["contents"][0]["text"])["operation_id"]
        args = dict(name="timeline.query", arguments=dict(operation_id=operation, target_session=handle, limit="1"))
        pending = pool.submit(record, client, transcript, "tools/call", args)
        assert server.cmd("queued") == "queued " + operation
        assert server.cmd("dispatch") == "dispatched " + operation
        unknown = pending.result(timeout=45)
        receipt = unknown["_meta"][RECEIPT]
        assert unknown["isError"] and receipt["operation_id"] == operation and receipt["state"] == "unknown_outcome"
        assert not receipt["automatic_retry"] and server.cmd("return") == "returned"
        lookup = dict(name="operations.get", arguments=dict(operation_id=operation, target_session=handle))
        settled = record(client, transcript, "tools/call", lookup)["structuredContent"]
        assert settled["state"] == "succeeded" and settled["operation_id"] == operation
        assert settled["observe_charge"]["examined_events"] == 1 and not settled["effects_verified"]
        record(peer, limited, "tools/list", {})
        pending = pool.submit(record, peer, limited, "tools/call", dict(name="timeline.query", arguments=dict(limit="1")))
        second = server.cmd("queued").split()[1]
        assert second != operation and server.cmd("dispatch") == "dispatched " + second
        assert server.cmd("return") == "returned"
        evidence = pending.result(timeout=45)
        assert not evidence["isError"] and "_meta" not in evidence and second not in json.dumps(evidence)
        blocked = record(peer, limited, "tools/call", dict(name="operations.get", arguments=dict(operation_id=operation)))
        assert blocked["isError"] and blocked["structuredContent"]["status"] == "blocked_by_policy"
        for adapter in (client, peer):
            caps = record(adapter, [], "resources/read", {"uri": "kn://capabilities"})
            assert json.loads(caps["contents"][0]["text"])["observe_budget"]["admitted_calls"]["used"] == 1
    rows = T["read_journal"](root, unlock, scoped=True)[2]
    assert [r["operation_id"] for r in rows] == [operation, second]
    print("Captured two grants, a real timeout and late result, two admissions checked on disk", flush=True)
    return transcript, limited


def replay(directory, records):
    token, marker = T["secret"](), secrets.token_hex(16)
    meta = {VERSION: REVISION, CAPS: {"experimental": {}}, INFO: {"name": marker, "version": "1"},
            "test.example/session": marker}
    ids = [i if i % 2 else f"{marker}-{i}" for i in range(len(records))]
    data = [request(m, p, identity, meta) for identity, (m, p, _) in zip(ids, records)]
    data[1:1] = [request("server/discover"), request("tools/list", metadata={})]
    received = []

    def respond(message, _):
        received.append(message.get("id"))
        if message["method"] == "notifications/initialized":
            return 202, None
        if message["method"] == "initialize":
            value = {"protocolVersion": LEGACY}
        else:
            value = records[len(received) - 3][2]
        return 200, dict(jsonrpc="2.0", id=message["id"], result=value)

    with TLS["endpoint_fixture"](directory, token, "valid", responder=respond) as server:
        for command in command_lines(server, directory):
            received.clear()
            server.seen.clear()
            replies = run(command, encode(data), directory, token)
            assert len(replies) == len(data)
            assert complete(replies.pop(1), 1)["supportedVersions"] == [REVISION]
            assert replies.pop(1)["error"]["code"] == -32602
            assert [complete(r, i) for r, i in zip(replies, ids)] == [r[2] for r in records]
            assert received == [0, None, *range(1, len(records) + 1)]
            first, initialized, *calls = server.seen
            assert first[1:5] == ("initialize", True, None, []) and first[5]["protocolVersion"] == LEGACY
            assert initialized[1] == "notifications/initialized" and not initialized[5]
            assert all(row[0] == "/mcp/" and row[2] for row in server.seen)
            assert all(row[3:5] == (server.session, [LEGACY]) for row in server.seen[1:])
            assert marker not in json.dumps(server.seen)
            assert [(row[1], row[5]) for row in calls] == [(m, p) for m, p, _ in records]
    print(f"Replayed {len(records)} exact replies over TLS through Python and both PowerShell entry points", flush=True)


def faults(directory):
    token = T["secret"]()
    valid = {"tools": []}

    def respond(message, _):
        if message["method"] == "initialize":
            version = REVISION if fault == "version" else LEGACY
            return 200, dict(jsonrpc="2.0", id=0, result={"protocolVersion": version})
        if message["method"] == "notifications/initialized":
            return (200 if fault == "ack" else 202), None
        if fault == "http":
            return 503, None
        if fault == "rpc":
            return 200, dict(jsonrpc="2.0", id=1, error={"code": -32002, "message": token})
        return 200, dict(jsonrpc="2.0", id=True if fault == "id" else 1, result=result)

    with TLS["endpoint_fixture"](directory, token, "valid", responder=respond) as server:
        cmd = command_lines(server, directory)[0]
        assert run(cmd[:-2], encode([request("server/discover")]), directory, token)[0]["error"]["code"] == -32601
        assert not server.seen
        tools = request("tools/list", identity="local")
        read = request("resources/read", {"uri": NEXT}, "local")
        arguments = {"operation_id": secrets.token_hex(16)}
        invoke = request("tools/call", dict(name="timeline.query", arguments=arguments), "local")
        lookup = request("tools/call", dict(name="operations.get", arguments=arguments), "local")
        content = dict(isError=False, content=[dict(type="text", text="fixture")])
        other = dict(schema="kn.mcp_operation.v1", operation_id=secrets.token_hex(16),
                     state="succeeded", automatic_retry=False)
        item = dict(uri=NEXT, text="{}", mimeType="application/json")
        entry = dict(name="timeline.query", inputSchema={"type": "object"})
        manifest = "kn://capabilities"
        bad_catalog = {"tools": [dict(entry, outputSchema={"type": "array"})]}
        bad_manifest = dict(server="knlivedbg", scope="observe_source", writeEnabled=False, tools=bad_catalog)
        cases = [(kind, tools, valid) for kind in ("version", "ack", "http", "rpc", "id")]
        cases += [
            ("task", tools, dict(valid, resultType="task")), ("page", tools, dict(valid, nextCursor="next")),
            ("state", tools, dict(valid, requestState="test")), ("catalog", tools, {"tools": [{"name": "other"}]}),
            ("missing", tools, {"tools": [{"name": "timeline.query"}]}),
            ("schema", tools, {"tools": [dict(name="timeline.query", inputSchema={"type": "array"})]}),
            ("output type", tools, bad_catalog),
            ("output null", tools, {"tools": [dict(entry, outputSchema=None)]}),
            ("manifest output", request("resources/read", {"uri": manifest}, "local"),
             {"contents": [dict(item, uri=manifest, text=json.dumps(bad_manifest))]}),
            ("name", request("resources/list", identity="local"), {"resources": [{"uri": NEXT}]}),
            ("resource", read, {"contents": [dict(item, uri="kn://capabilities", text=token)]}),
            ("syntax", read, {"contents": [dict(item, text="bad")]}),
            ("reservation", read, {"contents": [item]}),
            ("structure", invoke, dict(content, structuredContent=[])),
            ("receipt", invoke, dict(content, _meta={RECEIPT: True})),
            ("mismatched receipt", invoke, dict(content, _meta={RECEIPT: other})),
            ("mismatched lookup", lookup, dict(content, structuredContent=other)),
        ]
        for fault, message, result in cases:
            server.seen.clear()
            reply, = run(cmd, encode([message]), directory, token)
            assert reply["id"] == "local" and "result" not in reply, fault
            assert reply["error"]["code"] == (-32602 if fault == "rpc" else -32603)
            assert len(server.seen) == {"version": 1, "ack": 2}.get(fault, 3), fault
    print(f"Rejected {len(cases)} incompatible handshakes or bad replies without forwarding errors or retrying", flush=True)


def main():
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    if not args.openssl:
        parser.error("supply --openssl")
    exe = args.exe.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).digest()
    with tempfile.TemporaryDirectory(prefix="kn-stdio-mcp-") as temp:
        directory = Path(temp)
        TLS["certificates"](directory, args.openssl)
        local(directory)
        faults(directory)
        for records in capture(exe, directory):
            replay(directory, records)
    assert not directory.exists() and hashlib.sha256(exe.read_bytes()).digest() == digest
    print("MCP stdio adapter checks passed")


if __name__ == "__main__":
    main()
