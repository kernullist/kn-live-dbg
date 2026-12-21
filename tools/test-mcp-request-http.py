"""Exercise per-request MCP directly against the controller's scoped loopback HTTP.sys fixture."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
from pathlib import Path
import runpy
import tempfile


T = runpy.run_path(str(Path(__file__).with_name("test-mcp-query-reservation.py")))
REVISION = "2026-07-28"
SESSION = "2025-06-18"
VERSION = "io.modelcontextprotocol/protocolVersion"
CAPS = "io.modelcontextprotocol/clientCapabilities"
INFO = "io.modelcontextprotocol/clientInfo"
SERVER = "io.modelcontextprotocol/serverInfo"
RECEIPT = "knlivedbg/operation"
NEXT = "kn://operations/next"
MANIFEST = "kn://capabilities"
QUERY = "timeline.query"
LOOKUP = "operations.get"
META = {VERSION: REVISION, CAPS: {}, INFO: {"name": "local-synthetic-client", "version": "1"}}
HEADER = ("MCP-Protocol-Version", REVISION)


def encoded(name):
    return "=?base64?" + base64.b64encode(name.encode()).decode() + "?="


def unique(pairs):
    values = dict(pairs)
    assert len(pairs) == len(values), "duplicate JSON field"
    return values


class Client:
    def __init__(self, server, bearer):
        self.server, self.bearer = server, bearer

    def post(self, method, params=None, *, identity=1, headers=None, extra=(), meta=META,
             status=200, error=None, raw=None, content="application/json", path="/mcp/", result_type="complete"):
        args = dict(params or {})
        if meta is not None:
            args["_meta"] = meta
        request = dict(jsonrpc="2.0", method=method, params=args)
        if identity is not None:
            request["id"] = identity
        if headers is None:
            headers = [HEADER, ("Mcp-Method", method)]
            if method in ("tools/call", "resources/read", "prompts/get"):
                headers.append(("Mcp-Name", args.get("uri", args.get("name"))))
            elif method in ("tasks/get", "tasks/update", "tasks/cancel") and "taskId" in args:
                headers.append(("Mcp-Name", args["taskId"]))
        body = raw if raw is not None else json.dumps(request, separators=(",", ":")).encode()
        conn = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=50)
        try:
            conn.putrequest("POST", path)
            conn.putheader("Authorization", "Bearer " + self.bearer)
            conn.putheader("Content-Type", content)
            conn.putheader("Content-Length", str(len(body)))
            conn.putheader("Accept", "application/json, text/event-stream")
            for key, val in (*headers, *extra):
                conn.putheader(key, val)
            conn.endheaders(body)
            response = conn.getresponse()
            data = response.read()
            assert response.status == status, (method, status, response.status)
            assert not response.headers.get_all("Mcp-Session-Id")
            assert self.bearer.encode() not in data and b"local-synthetic-client" not in data
            if error is None and status != 200:
                assert not data
                return
            assert response.headers.get_content_type() == "application/json"
            reply = json.loads(data, object_pairs_hook=unique)
        finally:
            conn.close()
        assert reply["jsonrpc"] == "2.0"
        if error is not None:
            assert "result" not in reply and reply["error"]["code"] == error, (method, error, reply.get("error", {}).get("code"))
            if error not in (-32700, -32600):
                assert type(reply["id"]) is type(identity) and reply["id"] == identity
            return reply["error"]
        assert set(reply) == {"jsonrpc", "id", "result"} and type(reply["id"]) is type(identity) and reply["id"] == identity
        result = reply["result"]
        assert result.pop("resultType") == result_type
        meta = result.pop("_meta")
        assert meta.pop(SERVER) == {"name": "knlivedbg", "version": "0.1.0"}
        if meta:
            assert set(meta) == {RECEIPT}
            result["_meta"] = meta
        return result

    def read(self, uri, **options):
        result = self.post("resources/read", {"uri": uri}, **options)
        item, = result["contents"]
        assert item["uri"] == uri and item["mimeType"] == "application/json"
        return json.loads(item["text"], object_pairs_hook=unique)

    def caps(self):
        return self.read(MANIFEST)

    def reserve(self):
        item = self.read(NEXT)
        identity = item["operation_id"]
        assert item == dict(schema="kn.mcp_query_reservation.v1", tool=QUERY, operation_id=identity,
                            admitted=False, automatic_retry=False)
        return identity

    def call(self, name, arguments, **options):
        return self.post("tools/call", dict(name=name, arguments=arguments), **options)


def denied(result, status):
    assert result["isError"] and result["structuredContent"]["status"] == status and "_meta" not in result


def routing(client, handle, operation):
    """Every invalid frame must stop before it can claim the saved ID."""
    read = ("Mcp-Method", "resources/read")
    name = ("Mcp-Name", NEXT)
    full = [HEADER, read, name]
    params = {"uri": NEXT}
    bad = [[], full[1:], [HEADER, name], [HEADER, read],
           [HEADER, read, ("Mcp-Name", MANIFEST)], [HEADER, read, ("Mcp-Name", encoded(MANIFEST))],
           [HEADER, read, ("Mcp-Name", "=?base64?!!!?=")], [HEADER, read, ("Mcp-Name", NEXT.upper())],
           [HEADER, ("Mcp-Method", "resources/list"), name], [HEADER, ("Mcp-Method", "Resources/read"), name],
           [("MCP-Protocol-Version", SESSION), read, name], [*full, ("Mcp-Param-Source", "other")]]
    bad += [[*full, (key.lower(), value)] for key, value in full]
    for headers in bad:
        client.post("resources/read", params, headers=headers, status=400, error=-32020)
    client.post("tools/list", extra=[name], status=400, error=-32020)
    query = dict(operation_id=operation, target_session=handle, limit="1")
    client.call(QUERY, query, headers=[HEADER, ("Mcp-Method", "tools/call"), ("Mcp-Name", LOOKUP)],
                status=400, error=-32020)
    for meta in (None, {}, {CAPS: {}}, {VERSION: REVISION}, {VERSION: REVISION, CAPS: []},
                 {**META, INFO: {"name": "bad"}}, {**META, VERSION: 1}):
        client.post("resources/read", params, meta=meta, status=400, error=-32602)
    other = "2099-01-01"
    error = client.post("resources/read", params, meta={**META, VERSION: other},
                        headers=[(HEADER[0], other), read, name], status=400, error=-32022)
    assert error["data"] == {"requested": other, "supported": [REVISION, SESSION]}
    client.post("resources/read", params, meta={**META, VERSION: SESSION},
                headers=[(HEADER[0], SESSION), read, name], status=400, error=-32600)
    client.post("resources/read", params, extra=[("Mcp-Session-Id", "a" * 32)], status=400, error=-32600)
    client.post("resources/read", params, extra=[("Origin", "http://localhost")], status=403)
    client.post("resources/read", params, status=415, content="text/plain")
    client.post("resources/read", params, status=404, path="/mcp/other")
    client.post("resources/read", dict(params, requestState="unused"), status=400, error=-32602)
    for identity in (1.5, False):
        client.post("resources/read", params, identity=identity, status=400, error=-32600)
    client.post("resources/read", params, identity=None, status=400)
    client.post("resources/read", params, raw=b'{"jsonrpc":"2.0","method":"resources/read","id":null}', status=400, error=-32600)
    client.post("resources/read", params, raw=br'{"method":"ping","m\u0065thod":"resources/read"}', status=400, error=-32700)
    client.post("notifications/cancelled", identity=None, status=404)
    client.post("tasks/get", status=400, error=-32021)
    for method in ("tasks/list", "initialize", "prompts/list"):
        client.post(method, status=404, error=-32601)
    client.call("unlisted", {}, status=400, error=-32602)
    client.post("resources/read", {"uri": "kn://private"}, status=400, error=-32602)
    client.post("tools/call", {"name": QUERY, "arguments": []}, status=400, error=-32602)
    client.post("tools/list", {"cursor": "unexpected"}, status=400, error=-32602)
    Client(client.server, T["secret"]()).post("resources/read", params, status=401)
    print("Rejected missing, repeated and inconsistent routes, malformed metadata, unsupported methods and wrong credentials", flush=True)


def exercise(exe, root):
    owner, evidence, receipts, unlock = [T["secret"]() for _ in range(4)]
    grants = [(*T["grant"](owner, "ti"), "b" * 32, "73", "100"), T["grant"](evidence), T["grant"](receipts, "ti")]
    access = [(grants[1][0], "evidence"), (grants[2][0], "operations")]
    image = root / "operations.knmcpjournal"
    with (T["listener"](exe, root, unlock, grants=grants, access=access) as server,
          ThreadPoolExecutor(max_workers=1) as pool):
        client, reader, auditor = [Client(server, key) for key in (owner, evidence, receipts)]
        # No initialize and no prior discovery. A second request must not extend or rotate the lease.
        caps = client.caps()
        first = caps["target_session"]
        assert first and caps["tools"] == client.post("tools/list", identity=0)
        assert client.post("server/discover", identity="검색") == {
            "supportedVersions": [REVISION, SESSION], "capabilities": {
                "tools": {}, "resources": {}, "extensions": {"io.modelcontextprotocol/tasks": {}}}}
        assert client.post("ping", identity=-2, meta={VERSION: REVISION, CAPS: {}}) == {}
        assert client.post("resources/templates/list") == {"resourceTemplates": []}
        assert {r["uri"] for r in client.post("resources/list")["resources"]} == {NEXT, MANIFEST}
        assert client.read(MANIFEST, headers=[("mCP-mEthOD", "resources/read"), (HEADER[0].lower(), REVISION),
                                              ("mcp-name", encoded(MANIFEST))], content="Application/Json; charset=utf-8") == caps
        assert [t["name"] for t in reader.post("tools/list")["tools"]] == [QUERY]
        assert [t["name"] for t in auditor.post("tools/list")["tools"]] == [LOOKUP]
        for peer in reader, auditor:
            assert [r["uri"] for r in peer.post("resources/list")["resources"]] == [MANIFEST]
            peer.post("resources/read", dict(uri=NEXT), status=400, error=-32602)
        assert "observe_budget" not in auditor.caps() and "operation_journal" not in reader.caps()
        denied(auditor.call(QUERY, {"limit": "1"}), "blocked_by_policy")

        before = image.read_bytes()
        operation = client.reserve()
        routing(client, first, operation)
        denied(client.call(QUERY, {"operation_id": operation, "limit": "1"}), "target_session_unavailable")
        denied(client.call(LOOKUP, {"operation_id": operation, "target_session": "a" * 32}), "target_session_unavailable")
        assert image.read_bytes() == before and client.caps() == caps
        query = dict(target_session=first, operation_id=operation, limit="1")
        posted = pool.submit(client.call, QUERY, query, identity="call-1",
                             headers=[HEADER, ("Mcp-Method", "tools/call"), ("Mcp-Name", encoded(QUERY))])
        assert server.cmd("queued") == "queued " + operation
        assert server.cmd("dispatch") == "dispatched " + operation
        result = posted.result(timeout=45)
        receipt = result["_meta"][RECEIPT]
        assert result["isError"] and receipt["state"] == "unknown_outcome"
        assert receipt["operation_id"] == operation and not receipt["automatic_retry"]
        assert server.cmd("return") == "returned"
        lookup = dict(target_session=first, operation_id=operation)
        completed = client.call(LOOKUP, lookup)["structuredContent"]
        assert completed["state"] == "succeeded" and not completed["effects_verified"]
        assert completed["observe_charge"]["examined_events"] == 1 and completed["operation_id"] == operation
        denied(client.call(QUERY, query), "reservation_unavailable")
        denied(reader.call(LOOKUP, {"operation_id": operation}), "blocked_by_policy")
        assert auditor.call(LOOKUP, {"operation_id": operation})["structuredContent"]["state"] == "not_retained"
        assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 1
        print("Direct 2026 timeout, late return, one charge, duplicate and cross-principal refusal", flush=True)

        # A real 2025 initialize rotates only this principal's application handle.
        unused = client.reserve()
        legacy = T["Target"](server, owner)
        assert legacy.handle != first and legacy.caps() == client.caps()
        denied(client.call(LOOKUP, lookup), "target_session_unavailable")
        denied(client.call(QUERY, dict(query, target_session=legacy.handle, operation_id=unused)), "reservation_unavailable")
        assert legacy.lookup(operation) == completed
        second = T["reserve"](legacy)
        query = dict(query, target_session=legacy.handle, operation_id=second)
        snapshot = image.read_bytes()
        client.call(QUERY, query, extra=[("Mcp-Session-Id", legacy.session)], status=400, error=-32600)
        assert image.read_bytes() == snapshot and legacy.caps() == client.caps()
        pending = pool.submit(client.call, QUERY, query)
        assert server.cmd("queued") == "queued " + second
        assert server.cmd("dispatch") == "dispatched " + second and server.cmd("return") == "returned"
        result = pending.result(timeout=15)
        assert not result["isError"] and result["_meta"][RECEIPT]["operation_id"] == second
        assert result["structuredContent"]["schema"] == "kn.mcp_target_timeline.v1"
        assert legacy.lookup(second)["state"] == "succeeded"
        T["denied"](legacy, query)
        caps = client.caps()
        assert legacy.caps() == caps and caps["observe_budget"]["admitted_calls"]["used"] == 2
        print("One reservation slot, target and budget across two request formats", flush=True)

        pending = pool.submit(reader.call, QUERY, {"limit": "1"})
        third = server.cmd("queued").split()[1]
        assert server.cmd("dispatch") == "dispatched " + third and server.cmd("return") == "returned"
        outcome = pending.result(timeout=15)
        assert not outcome["isError"] and "_meta" not in outcome and third not in json.dumps(outcome)
        assert reader.caps()["observe_budget"]["admitted_calls"]["used"] == 1
    rows = T["read_journal"](root, unlock, scoped=True)[2]
    assert [item["operation_id"] for item in rows] == [operation, second, third]
    assert all(item["state"] == "succeeded" and not item["automatic_retry"] for item in rows)
    saved = image.read_bytes()
    with T["listener"](exe, root, unlock, grants=grants, access=access) as server:
        client, auditor = Client(server, owner), Client(server, receipts)
        handle = client.caps()["target_session"]
        assert handle not in (first, legacy.handle)
        for row in rows[:2]:
            identity = row["operation_id"]
            assert client.call(LOOKUP, dict(target_session=handle, operation_id=identity))["structuredContent"] == row
            assert auditor.call(LOOKUP, dict(operation_id=identity))["structuredContent"]["state"] == "not_retained"
        assert image.read_bytes() == saved
    print("Three admissions verified on disk, two receipts recovered without initialize, evidence-only reply hid its ID", flush=True)


def expiry(exe, root):
    owner, unlock = T["secret"](), T["secret"]()
    grant = (*T["grant"](owner, "ti"), "b" * 32, "73", "100")
    with (T["listener"](exe, root, unlock, grants=[grant], target_ttl=3) as server,
          ThreadPoolExecutor(max_workers=1) as pool):
        client = Client(server, owner)
        first = client.caps()["target_session"]
        unused = client.reserve()
        args = dict(target_session=first, limit="1")
        pending = pool.submit(client.call, QUERY, args)
        phase, identity = server.cmd("queued").split()
        assert phase == "queued" and unused != identity
        assert server.cmd("dispatch") == "dispatched " + identity
        # Wait for the controller's expiry decision, not a fixed client delay.
        denied(pending.result(timeout=15), "target_session_unavailable")
        client.post("resources/read", {"uri": NEXT}, status=400, error=-32602)
        assert server.cmd("return") == "returned"
        handle = client.caps()["target_session"]
        assert handle and handle != first
        denied(client.call(QUERY, dict(args, target_session=handle, operation_id=unused)), "reservation_unavailable")
        denied(client.call(LOOKUP, dict(operation_id=identity, target_session=first)), "target_session_unavailable")
        receipt = client.call(LOOKUP, dict(operation_id=identity, target_session=handle))["structuredContent"]
        assert receipt["operation_id"] == identity and not receipt["effects_verified"]
    print("Lease expiry withheld the in-flight response, fresh handle discarded the old reservation and recovered the receipt", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled")
    exe = args.exe.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-mcp-http-") as temp:
        directory = Path(temp)
        key = T["secret"]()
        with T["listener"](exe, directory / "shared", key, durable=False) as server:
            Client(server, key).post("tools/list", status=400, error=-32600)
            server.rpc("initialize")
            assert "tools" in server.rpc("tools/list")
        expiry(exe, directory / "expiry")
        exercise(exe, directory / "scoped")
    assert not directory.exists() and digest == hashlib.sha256(exe.read_bytes()).hexdigest()
    print("HTTP fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
