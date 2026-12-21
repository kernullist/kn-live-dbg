"""Check per-request query progress on HTTP.sys and the authenticated stdio paths."""

import argparse
from contextlib import contextmanager
import hashlib
import http.client
import json
from pathlib import Path
import queue
import runpy
import shutil
import tempfile
import sys
import time


HERE = Path(__file__).resolve().parent
W = runpy.run_path(str(HERE / "test-mcp-streams.py"))
T, H, S, TLS, N = (W[key] for key in ("T", "H", "S", "TLS", "N"))
Client, lookup = W["Client"], N["lookup"]
QUERY, RECEIPT, META = H["QUERY"], H["RECEIPT"], H["META"]
CALL, PROGRESS = "tools/call", "notifications/progress"


def query(identity, token, operation=None, *, meta=META, **options):
    args = {"limit": "1", **options}
    if operation:
        args["operation_id"] = operation
    return S["request"](CALL, dict(name=QUERY, arguments=args), identity, dict(meta, progressToken=token))


def progress(token, stage):
    message = {1: "Query admitted", 2: "Dispatch authorized"}[stage]
    return dict(jsonrpc="2.0", method=PROGRESS, params=dict(progressToken=token, progress=stage, message=message))


@contextmanager
def wire(client, message, status=200):
    conn = http.client.HTTPConnection("127.0.0.1", client.server.port, timeout=45)
    headers = {"Authorization": "Bearer " + client.bearer, "MCP-Protocol-Version": H["REVISION"],
               "Mcp-Method": CALL, "Mcp-Name": QUERY, "Accept": W["ACCEPT"], "Content-Type": "application/json"}
    try:
        conn.request("POST", "/mcp/", json.dumps(message).encode(), headers)
        with conn.getresponse() as response:
            assert response.status == status, (response.status, status)
            assert not response.getheader("Mcp-Session-Id")
            if status == 200:
                assert response.getheader("Content-Type") == "text/event-stream"
                assert response.getheader("Cache-Control") == "no-store"
            yield response
    finally:
        conn.close()


def event(response):
    return W["event"](response)


def result(response, identity, key, state="succeeded"):
    envelope = event(response)
    assert set(envelope) == {"jsonrpc", "id", "result"} and envelope["jsonrpc"] == "2.0"
    assert type(envelope["id"]) is type(identity) and envelope["id"] == identity
    body = envelope["result"]
    assert body["resultType"] == "complete" and body["isError"] == (state != "succeeded")
    receipt = body["_meta"][RECEIPT]
    assert body["_meta"] == dict(N["NATIVE"], **{RECEIPT: receipt})
    assert receipt["operation_id"] == key and receipt["state"] == state and not receipt["automatic_retry"]
    assert response.read() == b"" and "fixture-private" not in json.dumps(body)
    return receipt


def wait_state(client, key, expected):
    # Observe the operation itself before dispatch, reopening, or reusing a slot.
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if lookup(client, key)["state"] == expected:
            return
        time.sleep(.04)
    raise AssertionError("operation never reached " + expected)


def rows(root, unlock):
    return T["read_journal"](root, unlock, scoped=True)[2]


def native(exe, root):
    unlock, key, other = [T["secret"]() for _ in range(3)]
    grants = [T["grant"](secret) for secret in (key, other)]
    image = root / "operations.knmcpjournal"
    with T["listener"](exe, root, unlock, grants=grants) as server:
        client, peer = Client(server, key), Client(server, other)
        first, alien = client.reserve(), peer.reserve()
        before = image.read_bytes()
        for invalid in (None, [], {}, False, True, 1.25, 1.0, "x" * 257, 10**256):
            client.call(QUERY, dict(limit="1", operation_id=first), meta=dict(META, progressToken=invalid),
                        status=400, error=-32602)
        assert image.read_bytes() == before and client.caps()["observe_budget"]["admitted_calls"]["used"] == 0
        with wire(client, query("call", 0, first)) as a:
            assert event(a) == progress(0, 1) and lookup(client, first)["state"] == "queued"
            second = client.reserve()
            with wire(client, query(0, "0", second)) as b, wire(peer, query("call", 0, alien)) as c:
                assert event(b) == progress("0", 1) and event(c) == progress(0, 1)
                third = client.reserve()
                before = image.read_bytes()
                for token, status, code in [(0, 400, -32602), ("0", 400, -32602), ("third", 429, -32000)]:
                    with wire(client, query(9, token, third), status) as refused:
                        assert json.loads(refused.read())["error"]["code"] == code
                assert image.read_bytes() == before
                assert server.cmd("dispatch") == "dispatched " + first
                assert event(a) == progress(0, 2) and lookup(client, first)["state"] == "running"
                assert server.cmd("return") == "returned"
                assert result(a, "call", first) == lookup(client, first)
                assert server.cmd("dispatch") == "dispatched " + second
                assert event(b) == progress("0", 2)
                assert server.cmd("return") == "returned"
                assert result(b, 0, second) == lookup(client, second)
                assert server.cmd("dispatch") == "dispatched " + alien
                assert event(c) == progress(0, 2)
                assert server.cmd("return") == "returned"
                assert result(c, "call", alien) == lookup(peer, alien)
        token = 'x"' + "\\" + "\n" + "\uac00" * 252
        with wire(client, query(-1, token, third)) as response:
            assert event(response) == progress(token, 1)
            assert server.cmd("dispatch") == "dispatched " + third and event(response) == progress(token, 2)
            assert server.cmd("return") == "returned"
            result(response, -1, third)
        denied = client.call(QUERY, dict(limit="1", operation_id=third), meta=dict(META, progressToken=0))
        H["denied"](denied, "reservation_unavailable")
        assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 3
        assert peer.caps()["observe_budget"]["admitted_calls"]["used"] == 1
        task = client.call(QUERY, dict(limit="1"), meta=dict(N["META"], progressToken="async"), result_type="task")
        assert W["control"](client, W["CANCEL"], task["taskId"]) == {}
    assert [r["operation_id"] for r in rows(root, unlock)] == [first, second, alien, third, task["taskId"]]
    print("Real queue and dispatch milestones, two grants, typed tokens, bounds, reservation and Tasks isolation", flush=True)


def interrupted(exe, root):
    unlock, key = T["secret"](), T["secret"]()
    grants = [T["grant"](key)]
    with T["listener"](exe, root, unlock, grants=grants) as server:
        client = Client(server, key)
        queued = client.reserve()
        with wire(client, query(0, "", queued)) as current:
            assert event(current) == progress("", 1)
        wait_state(client, queued, "cancelled_before_execution")
        assert server.cmd("dispatch") == "refused"
        running = client.reserve()
        with wire(client, query(1, -71, running)) as current:
            assert event(current) == progress(-71, 1)
            assert server.cmd("dispatch") == "dispatched " + running
            assert event(current) == progress(-71, 2)
        wait_state(client, running, "unknown_outcome")
        assert server.cmd("return") == "returned"
        wait_state(client, running, "cancelled_after_dispatch")
        stopped = lookup(client, running)
        assert stopped["engine_dispatched"] and stopped["engine_finished"] and stopped["operation_finished"]
        assert stopped["observe_charge"]["examined_events"] == stopped["observe_charge"]["payload_utf8_bytes"] == 0
        timed = client.reserve()
        with wire(client, query(2, 3, timed)) as current:
            assert event(current) == progress(3, 1) and server.cmd("dispatch") == "dispatched " + timed
            assert event(current) == progress(3, 2)
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline and current.peek(1).startswith(b":"):
                assert current.readline() == b":\n" and current.readline() == b"\n"
            result(current, 2, timed, "unknown_outcome")
        assert server.cmd("return") == "returned"
        wait_state(client, timed, "succeeded")
        final = client.reserve()
        with wire(client, query(3, 0, final)) as current:
            assert event(current) == progress(0, 1)
            server.send("stop")
            assert server.proc.wait(timeout=10) == 0
    states = ["cancelled_before_execution", "cancelled_after_dispatch", "succeeded", "cancelled_before_execution"]
    assert [(r["operation_id"], r["state"]) for r in rows(root, unlock)] == list(zip([queued, running, timed, final], states))
    with T["listener"](exe, root, unlock, grants=grants) as server:
        client = Client(server, key)
        assert [lookup(client, k)["state"] for k in (queued, running, timed, final)] == states
        assert server.cmd("dispatch") == "refused"
    print("Both disconnect orders, real timeout with late return, stop and four reopened receipts without replay", flush=True)


def revoked(exe, root):
    unlock, key = T["secret"](), T["secret"]()
    grant = (*T["grant"](key, "ti"), "b" * 32, "73", "100")
    with T["listener"](exe, root, unlock, grants=[grant], target_ttl=5) as server:
        client = Client(server, key)
        handle = client.caps()["target_session"]
        operation = client.reserve()
        with wire(client, query(1, "private", operation, target_session=handle)) as stream:
            assert event(stream) == progress("private", 1)
            assert server.cmd("queued") == "queued " + operation
            assert server.cmd("dispatch") == "dispatched " + operation
            assert event(stream) == progress("private", 2)
            new = T["Target"](server, key)
            assert new.handle != handle and server.cmd("return") == "returned"
            W["event"](stream, interrupted=True)
        assert new.lookup(operation)["operation_id"] == operation
        second = T["reserve"](new)
        with wire(client, query(2, 5, second, target_session=new.handle)) as stream:
            assert event(stream) == progress(5, 1)
            assert server.cmd("queued") == "queued " + second
            assert server.cmd("await-expiry") == "expired"
            W["event"](stream, interrupted=True)
        assert server.cmd("dispatch") == "refused"
    print("Rotation after dispatch and observed target expiry withheld further frames", flush=True)


def cli(exe, directory, tools):
    unlock, secret = T["secret"](), T["secret"]()
    root = directory / "bridge"
    closed, posted = queue.Queue(), []

    def relay(message, observed):
        path, method, authorized, session, versions, params = observed
        assert path == "/mcp/" and authorized and not session and versions == [H["REVISION"]]
        assert method == CALL and server.routes[-1] == ([CALL], [QUERY]) and server.accepts[-1] == [W["ACCEPT"]]
        remote = params["_meta"]["progressToken"]
        assert len(remote) == 32 and remote not in posted and bytes.fromhex(remote).hex() == remote
        assert params["_meta"] == {H["VERSION"]: H["REVISION"], H["CAPS"]: {},
                                   H["INFO"]: N["BRIDGE"][H["SERVER"]], "progressToken": remote}
        posted.append(remote)

        def frames():
            with wire(client, message) as response:
                try:
                    while line := response.readline(1048577):
                        yield line
                finally:
                    closed.put(message["id"])

        return 200, frames()

    expected = []
    for index in range(3):
        with (T["listener"](exe, root, unlock, grants=[T["grant"](secret)]) as product,
              TLS["endpoint_fixture"](directory, secret, "valid", relay) as server):
            client = Client(product, secret)
            template = S["command_lines"](server, directory)[index]
            command = [tools / p.name if isinstance(p, Path) and p.parent == HERE else p for p in template]
            first = client.reserve()
            count = len(posted)
            with W["stdio_process"](command, directory, secret) as (send, read):
                for invalid in (False, None, 2.25, [], {}, "x" * 257, -10**256):
                    send(query(6, invalid, first))
                    assert read()["error"]["code"] == -32602
                assert len(posted) == count
                send(query("left", 0, first, meta=dict(META, private="only-local")))
                assert read() == progress(0, 1)
                send(query("other", 0), query("left", "x"))
                assert read()["error"]["code"] == -32602 and read()["error"]["code"] == -32600
                second = client.reserve()
                send(query(0, "0", second))
                assert read() == progress("0", 1)
                send(query(7, 17), S["request"]("ping", {}, 8))
                assert read()["error"]["code"] == -32000 and S["complete"](read(), 8) == {}
                assert len(posted) == count + 2
                send(dict(jsonrpc="2.0", method="notifications/cancelled", params={"requestId": "left"}),
                     S["request"]("ping", {}, 9))
                assert S["complete"](read(), 9) == {}
                assert closed.get(timeout=12) == 1
                wait_state(client, first, "cancelled_before_execution")
                assert product.cmd("dispatch") == "dispatched " + second
                assert read() == progress("0", 2)
                assert product.cmd("return") == "returned"
                body = S["complete"](read(), 0)
                assert body["isError"] is False and body["_meta"][RECEIPT] == lookup(client, second)
                assert closed.get(timeout=12) == 2
                assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 2
            assert len(server.seen) == 2
            expected.extend([(first, "cancelled_before_execution"), (second, "succeeded")])
    assert [(r["operation_id"], r["state"]) for r in rows(root, unlock)] == expected
    print("Three stdio entry points, two live queries each, local token mapping, cancellation and six disk receipts", flush=True)


def frame(obj):
    return b"data: " + json.dumps(obj).encode() + b"\r\n\r\n"


def complete(identity, op):
    receipt = dict(schema="kn.mcp_operation.v1", operation_id=op, state="unknown_outcome", automatic_retry=False)
    result = dict(resultType="complete", isError=True, content=[dict(type="text", text="unknown")],
                  _meta=dict(N["NATIVE"], **{RECEIPT: receipt}))
    return dict(jsonrpc="2.0", id=identity, result=result)


def malformed(directory, tools):
    token, op = T["secret"](), "a" * 32
    cases = ["wrong", "wrong-method", "bool", "float", "out-of-range", "extra", "injected", "text", "partial",
             "no-result", "duplicate", "reverse", "bad-id", "mismatch", "bad-identity", "task", "redirect", "echo"]

    def stream(frames):
        yield from frames

    def respond(message, _):
        i = message["id"]
        remote = message["params"]["_meta"]["progressToken"]
        notice = progress(remote, 1)
        final = complete(i, op)
        if i == 1:
            return 200, final  # No notifications is a legal response.
        if i == 2:
            return 200, stream([frame(progress(remote, 2)), frame(final), frame(notice)])
        case = cases[i - 3]
        if case == "redirect":
            return 307, None
        if case == "wrong":
            notice["params"]["progressToken"] = "local"
        elif case == "wrong-method":
            notice["method"] = W["NOTICE"]
        elif case in ("bool", "float", "out-of-range"):
            notice["params"]["progress"] = {"bool": True, "float": 1.0, "out-of-range": 3}[case]
        elif case == "extra":
            notice["params"]["extra"] = "untrusted"
        elif case == "injected":
            notice["id"] = i
        elif case == "text":
            notice["params"]["message"] = "untrusted"
        elif case == "partial":
            return 200, stream([frame(notice)[:-2]])
        elif case == "no-result":
            return 200, stream([frame(notice)])
        elif case == "duplicate":
            return 200, stream([frame(notice), frame(notice), frame(final)])
        elif case == "reverse":
            return 200, stream([frame(progress(remote, 2)), frame(notice), frame(final)])
        elif case == "bad-id":
            final["id"] = str(i)
        elif case == "mismatch":
            final = complete(i, "b" * 32)
        elif case == "bad-identity":
            final["result"]["_meta"].pop(H["SERVER"])
        elif case == "task":
            final["result"]["resultType"] = "task"
        elif case == "echo":
            final["result"]["content"][0]["text"] = token
        return 200, stream([frame(notice), frame(final)])

    with TLS["endpoint_fixture"](directory, token, "valid", respond) as server:
        command = S["command_lines"](server, directory)[0]
        command[3] = tools / "mcp-observe-tls.py"
        with W["stdio_process"](command, directory, token) as (send, read):
            for number in (1, 2):
                send(query(number, "local", op))
                if number == 2:
                    assert read() == progress("local", 2)
                body = S["complete"](read(), number)
                assert body["isError"] and body["_meta"][RECEIPT]["state"] == "unknown_outcome"
            for number, case in enumerate(cases, 3):
                send(query(number, "local", op))
                if case in cases[9:16] or case == "echo":
                    assert read() == progress("local", 2 if case == "reverse" else 1)
                error = read()
                assert error.get("id") == number and error["error"]["code"] == -32603, case
                assert "untrusted" not in json.dumps(error)
            send(query("after", 1))
            assert read()["error"]["code"] == -32603
        assert len(server.seen) == len(cases) + 2
    print("JSON and SSE controls kept unknown outcomes, 18 invalid or interrupted replies refused without replay", flush=True)


def oauth(exe, root, tools, openssl):
    auth = runpy.run_path(str(HERE / "test-mcp-oauth-client.py"))
    op = "d" * 32

    class Resource(auth["Fixture"]):
        def resource_request(self, request, data):
            if not request.headers.get("Authorization"):
                return super().resource_request(request, data)
            assert request.headers["Authorization"] == "Bearer " + self.bearers["both"]
            assert request.headers["Mcp-Method"] == CALL and request.headers["Mcp-Name"] == QUERY
            assert request.headers["Accept"] == W["ACCEPT"] and not request.headers.get_all("Mcp-Session-Id")
            message = json.loads(data)
            meta = message["params"]["_meta"]
            remote = meta["progressToken"]
            assert meta[H["CAPS"]] == {} and len(remote) == 32
            self.calls.append(message["id"])
            if len(self.calls) == 2:
                return 401, [], dict(diagnostic=self.bearers["both"])
            body = frame(progress(remote, 1)) + frame(complete(message["id"], op))
            return 200, [("Content-Type", "text/event-stream")], body

    root.mkdir()
    f = Resource(root, exe, openssl, tools)
    f.case, f.access, f.routes, f.calls = "progress", "both", [], []
    f.code, f.unused, f.static = (T["secret"]() for _ in range(3))
    with auth["serve"](root, "resource", f) as port, auth["serve"](root, "issuer", f) as issuer:
        f.provision(issuer, port)
        command = [sys.executable, "-I", "-B", "-c", auth["BROWSER"], str(issuer), tools / "mcp-oauth-client.py",
                   "--endpoint", f.resource, "--issuer", f.issuer, "--client-id", auth["CLIENT_ID"],
                   "--stdio-protocol", H["REVISION"], "--access", "both",
                   "--ca-file", "resource/ca.pem", "--issuer-ca-file", "issuer/ca.pem"]
        with W["stdio_process"](command, root, f.static, [f.code, f.unused, *f.bearers.values()]) as (send, read):
            send(query(0, "local", op))
            assert read() == progress("local", 1)
            assert S["complete"](read(), 0)["_meta"][RECEIPT]["operation_id"] == op
            for i in (1, 2):
                send(query(i, i))
                error = read()
                assert error["id"] == i and error["error"]["code"] == -32603
        assert not f.failed and f.calls == [1, 2] and f.routes.count("token") == 1
        assert auth["closed"](f.callback)
    assert auth["closed"](port) and auth["closed"](issuer)
    print("OAuth progress after PKCE, no protected request after 401", flush=True)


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
    with tempfile.TemporaryDirectory(prefix="kn-progress-") as tmp:
        root = Path(tmp)
        native(exe, root / "native")
        interrupted(exe, root / "disconnect")
        revoked(exe, root / "target")
        TLS["certificates"](root, args.openssl)
        cli(exe, root, tools)
        malformed(root, tools)
        oauth(exe, root / "oauth", tools, args.openssl)
    assert not root.exists() and digest == hashlib.sha256(exe.read_bytes()).hexdigest()
    print("Progress fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
