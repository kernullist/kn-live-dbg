"""Exercise MCP version negotiation with the product's local HTTP.sys listener."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
from pathlib import Path
import runpy
import tempfile


T = runpy.run_path(str(Path(__file__).with_name("test-mcp-query-reservation.py")))
VERSION = "2025-06-18"
HEADER = "MCP-Protocol-Version"
PINNED = ((HEADER, VERSION),)
MODERN = "2026-07-28"
RESERVE = {"uri": "kn://operations/next"}


def post(client, method, params, headers=PINNED, *, identity=9, session=True, escape=False):
    obj = dict(jsonrpc="2.0", method=method, params=params)
    if identity is not None:
        obj["id"] = identity
    body = json.dumps(obj, separators=(",", ":"))
    if escape:
        body = body.replace("protocolVersion", r"protocol\u0056ersion")
    conn = http.client.HTTPConnection("127.0.0.1", client.server.port, timeout=45)
    try:
        conn.putrequest("POST", "/mcp/")
        conn.putheader("Authorization", "Bearer " + client.bearer)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(body)))
        if session:
            conn.putheader("Mcp-Session-Id", client.session)
        for name, value in headers:
            conn.putheader(name, value)
        conn.endheaders(body.encode("ascii"))
        response = conn.getresponse()
        sessions = response.headers.get_all("Mcp-Session-Id", [])
        data = response.read()
        return response.status, sessions, json.loads(data) if data else {}
    finally:
        conn.close()


def refused(response, *, status=400, code=None):
    http, sessions, reply = response
    assert http == status and not sessions and "result" not in reply, (http, len(sessions), list(reply))
    assert "error" in reply and "operation_id" not in json.dumps(reply)
    if code is not None:
        assert reply["error"]["code"] == code


def negotiate(client, params, headers=()):
    previous = client.session
    http, sessions, reply = post(client, "initialize", params, headers, session=False)
    assert http == 200 and reply["id"] == 9 and reply["result"]["protocolVersion"] == VERSION
    new, = sessions
    assert new and new != previous
    client.session = new
    for values in ((), (("mCp-pRoToCol-vErSiOn", VERSION),)):
        status, returned, reply = post(client, "tools/list", {}, values)
        assert status == 200 and not returned
        assert {t["name"] for t in reply["result"]["tools"]} == {"timeline.query", "operations.get"}


def exercise(exe, root):
    owner, peer, key = [T["secret"]() for _ in range(3)]
    target = (*T["grant"](owner, "ti"), "b" * 32, "73", "100")
    grants = [target, T["grant"](peer)]
    image = root / "operations.knmcpjournal"
    with T["listener"](exe, root, key, grants=grants) as server, ThreadPoolExecutor(1) as pool:
        client, other = T["Target"](server, owner), T["Client"](server, peer)
        negotiate(other, {})
        negotiate(other, {"protocolVersion": "2025-03-26", "capabilities": {}})
        negotiate(other, {"protocolVersion": VERSION}, PINNED)
        negotiate(client, {"protocolVersion": VERSION, "_meta": {"progressToken": 1}})
        client.handle = client.caps()["target_session"]
        assert client.handle
        assert post(client, "notifications/initialized", {}, identity=None) == (202, [], {})
        assert post(client, "ping", {"_meta": {"progressToken": 2}}) == (200, [], {"jsonrpc": "2.0", "id": 9, "result": {}})

        identity, theirs = T["reserve"](client), T["reserve"](other)
        before, saved = client.caps(), image.read_bytes()
        # A rejected initialize must not replace the session, target handle or the unused ID.
        for bad in (False, None, {}, 1, "", "20250618", "2025-06-18 ", "2025-02-29", "2025-06-18\0"):
            refused(post(client, "initialize", dict(protocolVersion=bad), (), session=False), status=200, code=-32602)
        refused(post(client, "initialize", {"capabilities": {}}, ()), status=200, code=-32602)
        refused(post(client, "initialize", dict(protocolVersion="2025-03-26")), code=-32602)
        refused(post(client, "initialize", {}, (), identity=None), code=-32600)
        refused(post(client, "initialize", {}, ((HEADER, MODERN),)), code=-32600)
        for headers in (((HEADER, MODERN),), ((HEADER, ""),), ((HEADER, VERSION + "," + VERSION),),
                        PINNED + (("mcp-protocol-version", VERSION),), PINNED + ((HEADER, MODERN),),
                        (("Mcp-Method", "resources/read"),), (("Mcp-Name", RESERVE["uri"]),)):
            refused(post(client, "resources/read", RESERVE, headers), code=-32600)
        for field, value in (("protocolVersion", MODERN), ("clientInfo", {}), ("clientCapabilities", {})):
            params = dict(RESERVE, _meta={"io.modelcontextprotocol/" + field: value})
            refused(post(client, "resources/read", params, (), escape=True), code=-32600)
        refused(post(client, "server/discover", {}, ()), code=-32600)
        refused(post(client, "resources/read", dict(RESERVE, protocolVersion=VERSION)), code=-32602)
        refused(post(client, "notifications/initialized", {}, ((HEADER, MODERN),), identity=None))
        args = dict(operation_id=identity, target_session=client.handle, limit="1")
        params = dict(name="timeline.query", arguments=args)
        refused(post(client, "tools/call", params, ((HEADER, MODERN),)), code=-32600)
        refused(post(client, "tools/call", dict(params, _meta={"io.modelcontextprotocol/protocolVersion": MODERN}),
                     escape=True), code=-32600)
        assert image.read_bytes() == saved and client.caps() == before
        assert client.lookup(identity)["state"] == "not_retained"
        print("Rejected version changes and malformed offers preserved session, target, journal and budget", flush=True)

        pending = pool.submit(post, client, "tools/call", params)
        assert server.cmd("queued") == "queued " + identity
        assert server.cmd("dispatch") == "dispatched " + identity
        assert server.cmd("return") == "returned"
        http, sessions, reply = pending.result(timeout=45)
        assert http == 200 and not sessions and not reply["result"]["isError"]
        receipt = reply["result"]["_meta"]["knlivedbg/operation"]
        assert receipt["operation_id"] == identity and client.lookup(identity) == receipt
        assert other.lookup(identity)["state"] == "not_retained"
        _, second = other.query(pool, dict(operation_id=theirs, limit="1"))
        assert second["operation_id"] == theirs
        assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 1
        assert other.caps()["observe_budget"]["admitted_calls"]["used"] == 1
    rows = T["read_journal"](root, key, scoped=True)[2]
    assert [(r["operation_id"], r["state"]) for r in rows] == [(identity, "succeeded"), (theirs, "succeeded")]
    print("Two negotiated sessions, two original IDs and two charges, confirmed on disk", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled")
    exe = args.exe.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-version-") as directory:
        exercise(exe, Path(directory) / "journal")
    assert not Path(directory).exists() and digest == hashlib.sha256(exe.read_bytes()).hexdigest()
    print("Version fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
