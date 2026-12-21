"""Verify scoped 2025 stdio streams, explicit cancellation and receipt recovery over loopback TLS."""

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import re
import runpy
import shutil
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
Q = runpy.run_path(str(HERE / "test-mcp-session-scans.py"))
E = runpy.run_path(str(HERE / "test-mcp-oauth-expiry.py"))
F, P, A = Q["F"], Q["P"], E["A"]
W, S, T = P["W"], P["S"], P["T"]
VERSION, NOTICE, QUERY, RECEIPT = Q["VERSION"], Q["NOTICE"], Q["QUERY"], Q["RECEIPT"]


def request(identity, method, **params):
    return dict(jsonrpc="2.0", id=identity, method=method, params=params)


def query(identity, token, **args):
    return Q["scan"](QUERY, identity, token, **args)


def stop(identity, **extra):
    return dict(jsonrpc="2.0", method=NOTICE, params=dict(requestId=identity, **extra))


def result(read, identity):
    item = read()
    assert set(item) == {"jsonrpc", "id", "result"} and item["jsonrpc"] == "2.0"
    assert type(item["id"]) is type(identity) and item["id"] == identity and "resultType" not in item["result"]
    return item["result"]


def handshake(send, read):
    send(request("init", "initialize", protocolVersion=VERSION), dict(jsonrpc="2.0", method="notifications/initialized"))
    assert result(read, "init")["protocolVersion"] == VERSION


def command(port, folder, tools, index=0):
    endpoint = SimpleNamespace(url=f"https://127.0.0.1:{port}/mcp", server_port=port)
    template = S["command_lines"](endpoint, folder)[index]
    return [tools / p.name if isinstance(p, Path) and p.parent == HERE else p for p in template
            if p not in ("-StdioProtocol", "--stdio-protocol", S["REVISION"])]


class Relay:
    """Pass the actual stdio client's session, bearer, headers and POST body to HTTP.sys."""

    case = "relay"
    failed = False

    def __init__(self, product, openssl, token):
        self.product, self.openssl, self.token = product, openssl, token
        self.session = None
        self.calls, self.stops = [], []

    def resource_request(self, handler, data):
        message = json.loads(data)
        method, params = message["method"], message.get("params", {})
        headers = handler.headers
        assert handler.command == "POST" and handler.path == "/mcp/"
        assert headers.get_all("Authorization") == ["Bearer " + self.token]
        assert not headers.get_all("Mcp-Method") and not headers.get_all("Mcp-Name")
        if method == "initialize":
            assert not self.session and not headers.get_all("Mcp-Session-Id")
        else:
            assert self.session and headers.get_all("Mcp-Session-Id") == [self.session]
            assert headers.get_all("MCP-Protocol-Version") == [VERSION]
        if method == "tools/call" and params["name"] == QUERY:
            assert headers.get_all("Accept") == [Q["ACCEPT"]]
            assert set(params["_meta"]) == {"progressToken"}
            pair = message["id"], params["_meta"]["progressToken"]
            assert all(isinstance(v, str) and re.fullmatch("[0-9a-f]{32}", v) for v in pair)
            self.calls.append(pair)
        elif method == NOTICE:
            assert message == stop(params["requestId"])
            self.stops.append(params["requestId"])
        else:
            assert headers.get_all("Accept") == ["application/json"]
        upstream = http.client.HTTPConnection("127.0.0.1", self.product.port, timeout=40)
        try:
            fields = {k: v for k, v in headers.items() if k.lower() != "host"}
            upstream.request("POST", handler.path, data, fields)
            with upstream.getresponse() as response:
                if method == "initialize":
                    self.session = response.getheader("Mcp-Session-Id")
                    assert self.session
                    return 200, [("Mcp-Session-Id", self.session)], response.read()
                if response.getheader("Content-Type") != "text/event-stream":
                    return response.status, [], response.read()
                assert response.status == 200
                handler.send_response(200)
                handler.send_header("Content-Type", "text/event-stream")
                handler.end_headers()
                try:
                    while line := response.readline(1048577):
                        handler.wfile.write(line)
                        handler.wfile.flush()
                except (OSError, http.client.IncompleteRead):
                    assert message["id"] in self.stops
                # This handler already wrote the response, including the SSE headers.
                return 200, [], lambda *_: None
        finally:
            upstream.close()


def live(exe, root, tools, openssl):
    root.mkdir()
    for index in range(3):
        token, unlock = T["secret"](), T["secret"]()
        directory = root / str(index)
        with F["listener"](exe, directory, unlock, grants=[T["grant"](token)]) as product:
            relay = Relay(product, openssl, token)
            base = root / f"tls-{index}"
            base.mkdir()
            folder = base / "resource"
            with A["serve"](base, "resource", relay) as port, W["stdio_process"](
                    command(port, folder, tools, index), folder, token, ["fixture-private"]) as (send, read):
                def reserve():
                    send(request("next", "resources/read", uri=S["NEXT"]))
                    item, = result(read, "next")["contents"]
                    return json.loads(item["text"])["operation_id"]

                def lookup(key, outcome, examined):
                    send(request("get", "tools/call", name="operations.get", arguments=dict(operation_id=key)))
                    row = result(read, "get")["structuredContent"]
                    assert row["operation_id"] == key and row["state"] == outcome and row["operation_finished"]
                    assert row["observe_charge"]["examined_events"] == examined and not row["automatic_retry"]
                    return row

                handshake(send, read)
                first = reserve()
                call = query(0, "0", operation_id=first)
                call["params"]["_meta"]["private"] = "local-only"
                send(call)
                first_frame = read()
                assert not relay.failed, relay.failed
                assert first_frame == P["progress"]("0", 1)
                send(query("dupe", "0"), request(0, "ping"), request(15, "initialize", protocolVersion=VERSION))
                assert [read()["error"]["code"] for _ in range(3)] == [-32602, -32600, -32000]
                second = reserve()
                send(query("0", 0, operation_id=second))
                assert read() == P["progress"](0, 1)
                send(stop(False), stop(0, reason={}), stop(0, extra=True), stop("wrong"),
                     stop(0, _meta={S["VERSION"]: S["REVISION"]}), query("third", 3))
                assert read()["error"]["code"] == -32000 and not relay.stops
                send(stop(0, reason="local-reason"), stop(0))
                before = lookup(first, "cancelled_before_execution", 0)
                assert product.cmd("dispatch") == "dispatched " + second
                assert read() == P["progress"](0, 2)
                assert product.cmd("return") == "returned"
                body = result(read, "0")
                success = lookup(second, "succeeded", 2)
                assert body["_meta"] == {RECEIPT: success} and json.loads(body["content"][-1]["text"]) == success
                assert not body["isError"] and len(body["structuredContent"]["events"]) == 2
                third = reserve()
                send(query("after", "local-token", operation_id=third))
                assert read() == P["progress"]("local-token", 1)
                assert product.cmd("dispatch") == "dispatched " + third
                assert read() == P["progress"]("local-token", 2)
                assert product.cmd("hold-scan") == "examined 1"
                send(stop("0"), stop("local-token"), stop("after"), request("sync", "ping"))
                assert result(read, "sync") == {}
                assert product.cmd("resume") == "interrupted 1"
                after = lookup(third, "cancelled_after_dispatch", 1)
                assert product.cmd("dispatch") == "refused"
            assert not relay.failed and A["closed"](port), relay.failed
            assert len(relay.calls) == 3 and len({k for pair in relay.calls for k in pair}) == 6
            assert relay.stops == [relay.calls[i][0] for i in (0, 2)]
        saved = P["rows"](directory, unlock)
        for row in (before, success, after):
            row["journal"]["recovered"] = True
        assert saved == [before, success, after]
    print("Python and both PowerShell routes passed session checks, including nine reopened native receipts", flush=True)


def boundaries(root, tools, openssl):
    root.mkdir()
    tls = P["TLS"]
    tls["certificates"](root, openssl)
    token = T["secret"]()
    started, release, cancelled = threading.Event(), threading.Event(), threading.Event()
    posted, stops = [], []
    body = dict(isError=False, content=[dict(type="text", text="empty")], structuredContent={})

    def events(*frames):
        yield from frames

    def respond(message, observed):
        method, identity = message["method"], message.get("id")
        reply = dict(jsonrpc="2.0", id=identity, result=body)
        if method == "initialize":
            return 200, dict(reply, result=dict(protocolVersion=VERSION))
        assert observed[3:5] == (server.session, [VERSION])
        if method == "notifications/initialized":
            return 202, None
        if method == NOTICE:
            stops.append(message)
            cancelled.set()
            return 202, None
        if method == "ping":
            return 200, dict(reply, result={})
        posted.append(identity)
        remote = message["params"]["_meta"]["progressToken"]
        stage = P["frame"](P["progress"](remote, 1))
        if len(posted) == 1:
            started.set()
            assert release.wait(15)
            return 200, events(stage)
        if len(posted) == 2:
            return 200, reply
        if len(posted) == 3:
            return 200, events(P["frame"](dict(reply, id=0)))
        if len(posted) == 4:
            return 200, events(P["frame"](P["progress"]("other", 1)))
        if len(posted) == 5:
            return 200, events(stage, stage)
        if len(posted) == 6:
            return 200, events(P["frame"](dict(reply, result=dict(body, resultType="complete"))))
        if len(posted) == 7:
            return 200, events(P["frame"](reply))
        if len(posted) == 8:
            return 200, events(stage, b"data: {")
        if len(posted) == 9:
            return 200, dict(jsonrpc="2.0", id=identity, error=dict(code=-32602, message="upstream-only"))
        if len(posted) == 10:
            return 200, dict(reply, result=dict(body, structuredContent=dict(echo=token)))
        return 200, events(P["frame"](P["progress"](remote, 2)), P["frame"](reply))

    with tls["endpoint_fixture"](root, token, "valid", respond) as server:
        cmd = command(server.server_port, root, tools)
        with W["stdio_process"](cmd, root, token) as (send, read):
            send(query("before", 1))
            assert read()["error"]["code"] == -32000
            handshake(send, read)
            mixed = query(7, "mixed")
            mixed["params"]["_meta"][S["CAPS"]] = {}
            for bad in [mixed, query("x" * 257, 0), query(10**256, 0),
                        *(query(6, x) for x in (False, 1.0, None, {}, [], 10**256, "x" * 257))]:
                send(bad)
                assert read()["error"]["code"] == -32602
            send(Q["scan"](Q["GRAPH"], 7, 1))
            assert read()["error"]["code"] == -32601 and not posted
            send(query("early", 1))
            assert started.wait(10)
            send(stop("early"), stop("early"), request("sync", "ping"))
            try:
                assert result(read, "sync") == {} and not stops
            finally:
                release.set()
            assert cancelled.wait(10) and stops == [stop(posted[0])]
            send(query("fast", 2))
            assert result(read, "fast") == body
            for i in range(3, 11):
                args = dict(operation_id="1" * 32) if i == 7 else {}
                send(query(i, i, **args))
                if i in (5, 8):
                    assert read() == P["progress"](i, 1)
                failure = read()
                code = failure["error"]["code"]
                assert failure["id"] == i and code == (-32602 if i == 9 else -32603), (i, code)
                assert "upstream-only" not in json.dumps(failure)
            send(request("end", "ping"))
            assert read()["error"]["code"] == -32000
            assert len(posted) == 10 and len(stops) == 1
        # A pipe closing after the last command is not a cancellation.
        data = S["encode"]([request(1, "initialize", protocolVersion=VERSION),
                            dict(jsonrpc="2.0", method="notifications/initialized"), query(2, "last")])
        output = S["run"](cmd, data, root, token)
        assert output[1:] == [P["progress"]("last", 2), dict(jsonrpc="2.0", id=2, result=body)]
        assert len(set(posted)) == len(posted) == 11 and len(stops) == 1
    print("Pre-header stop, malformed events, credential echo, single JSON reply and EOF without cancellation", flush=True)


def oauth(exe, root, tools, openssl):
    class Resource(E["Resource"]):
        def resource_request(self, handler, data):
            headers = handler.headers
            if not headers.get("Authorization"):
                return super().resource_request(handler, data)
            message = json.loads(data)
            method = message["method"]
            if method in ("initialize", "notifications/initialized"):
                return A["Fixture"].resource_request(self, handler, data)
            assert headers.get_all("Authorization") == ["Bearer " + self.bearers["both"]]
            assert headers.get_all("Mcp-Session-Id") == [self.session]
            assert headers.get_all("MCP-Protocol-Version") == [VERSION]
            assert not headers.get_all("Mcp-Name") and not headers.get_all("Mcp-Method")
            if method == NOTICE:
                assert message == stop(self.remote)
                self.calls.append(method)
                self.denied = time.monotonic()
                return 401, [], dict(echo=self.bearers["both"])
            assert method == "tools/call" and headers["Accept"] == Q["ACCEPT"]
            self.remote = message["id"]
            self.calls.append(method)
            remote = message["params"]["_meta"]["progressToken"]
            return self.hold("progress", P["frame"](P["progress"](remote, 1)))

    root.mkdir()
    fixture = Resource(root, exe, openssl, tools)
    with A["serve"](root, "resource", fixture) as port, A["serve"](root, "issuer", fixture) as issuer:
        fixture.provision(issuer, port)
        for mode in ("expiry", "unauthorized"):
            with E["signed_client"](fixture, root, VERSION, mode) as (send, read):
                handshake(send, read)
                send(query("pending", "local"))
                fixture.observed("progress")
                assert read() == P["progress"]("local", 1)
                if mode == "expiry":
                    error = read()
                    assert error["id"] == "pending" and error["error"]["code"] == -32603
                send(stop("pending"), request("later", "tools/list"))
                error = read()
                assert error["id"] == "later" and error["error"]["code"] == -32000
                fixture.ended(["progress"])
            assert fixture.calls == ["initialize", "notifications/initialized", "tools/call"] + (
                [NOTICE] if mode == "unauthorized" else [])
    assert A["closed"](port) and A["closed"](issuer)
    print("OAuth session ended on expiry or 401 during cancellation, with one exchange and no replay", flush=True)


def lifecycle(tools):
    oauth = runpy.run_path(str(tools / "mcp-oauth-client.py"))
    wire = oauth["wire"]

    class Local(oauth["OAuthClient"]):
        def __init__(self):
            self._install_access(T["secret"](), None)
            self.session = "1" * 32

        def connection(self, timeout):
            self.current_token()
            raise AssertionError("a cancelled query used the new access token")

    client = Local()
    bridge = wire["SessionAdapter"](client, lambda _: None)
    with patch.object(wire["SessionProgress"], "start", side_effect=RuntimeError):
        assert bridge.request(query(0, 0))["error"]["code"] == -32000 and not bridge.streams
    # Force renewal after the original stream was bound but before the
    # reader tries to forward a cancellation. No new TLS connection is allowed.
    stream = wire["SessionProgress"](bridge, 0, "opaque", 0, {})
    assert stream.begin_events()
    bridge.streams[0] = stream
    client.token, client._generation = T["secret"](), object()
    with patch.object(stream, "is_alive", return_value=True), patch.object(stream, "join") as joined:
        assert bridge.request(stop(0)) is None
        joined.assert_called_once()
    assert stream.stopped and client.current_token()
    bridge.reap()
    assert not bridge.streams
    print("Worker startup failure left no slot and cancellation could not use a renewed credential", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--tools", type=Path, default=HERE)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl")
    tools, exe = args.tools.resolve(strict=True), args.exe.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    lifecycle(tools)
    with tempfile.TemporaryDirectory(prefix="kn-mcp-session-bridge-") as tmp:
        root = Path(tmp)
        boundaries(root / "edges", tools, args.openssl)
        live(exe, root / "live", tools, args.openssl)
        oauth(exe, root / "oauth", tools, args.openssl)
    assert not root.exists() and digest == hashlib.sha256(exe.read_bytes()).hexdigest()
    print("Session bridge fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
