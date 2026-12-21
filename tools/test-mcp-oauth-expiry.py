"""Exercise OAuth expiry and revocation while the real stdio client has live HTTPS requests."""

import argparse
from contextlib import contextmanager, redirect_stdout
from functools import partial
import hashlib
import io
import json
from pathlib import Path
import queue
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time


HERE = Path(__file__).resolve().parent
A = runpy.run_path(str(HERE / "test-mcp-oauth-client.py"))
P = runpy.run_path(str(HERE / "test-mcp-progress.py"))
W, S, T = P["W"], P["S"], P["T"]
MODERN, LEGACY = A["MODERN"], A["LEGACY"]
TASK = "1" * 32
SHORT = 5
ACK, CANCEL = W["ACK"], "notifications/cancelled"


def poll(identity):
    return S["request"]("tasks/get", dict(taskId=TASK), identity, W["META"])


def frame(event):
    return b"data: " + json.dumps(event).encode() + b"\n\n"


class Resource(A["Fixture"]):
    """Hold a real TLS connection until the client ends it or the test releases it."""

    def issuer_request(self, request, data):
        if request.path.startswith("/tenant/authorize?"):
            self.authorized = time.monotonic()
        status, fields, body = super().issuer_request(request, data)
        if request.path == "/tenant/token":
            self.issued = time.monotonic()
            if self.mode in ("unauthorized", "signed"):
                del body["expires_in"]
            else:
                body["expires_in"] = 2147483647 if self.mode == "forbidden" else SHORT
        return status, fields, body

    def verify(self, auth, message):
        # Ask the product handler to authorize this exact bearer and method.
        # Its in-process HTTP fixture returns the catalog for an allowed call.
        frame = "\n".join(("kn.mcp_oauth.v1", self.issuer, self.resource, A["CLIENT_ID"], A["NATIVE"]["SUBJECT"]))
        principal = hashlib.sha256(frame.encode("ascii")).hexdigest()
        command = [self.exe, "--self-test", "mcp-oauth-fixture", str(self.signer.port), "--tls", "--oauth",
                   self.issuer, self.signer.n, "--principal", principal, "alpha"]
        params = {k: v for k, v in message["params"].items() if k != "_meta"}
        request = dict(authorization=auth, method=message["method"], params=params)
        run = subprocess.run(command, cwd=self.root, input=A["encode"]([request]), capture_output=True, timeout=12)
        assert run.returncode == 0 and not run.stderr
        self.signer.check_private(run.stdout)
        metadata, response = map(json.loads, run.stdout.splitlines())
        assert metadata == self.metadata
        return response

    def hold(self, name, prefix=b"", media="text/event-stream"):
        def stream(handler, status, fields):
            assert status == 200 and not fields
            if media:
                handler.send_response(status)
                handler.send_header("Content-Type", media)
                handler.send_header("Connection", "close")
                handler.end_headers()
                handler.wfile.write(prefix)
                handler.wfile.flush()
            self.started.put((name, time.monotonic()))
            if self.mode == "forbidden":
                assert self.advance.wait(12)
                handler.wfile.write(frame(cancelled(1)) + frame(W["end"](1)))
                return
            # No further response bytes. Closing on time requires an active
            # local decision, even if the server offers no terminal message.
            handler.connection.settimeout(13)
            try:
                assert handler.rfile.read(1) == b""
            except (ConnectionResetError, ConnectionAbortedError, ssl.SSLEOFError):
                pass
            self.closed.put((name, time.monotonic()))

        return 200, [], stream

    def resource_request(self, request, data):
        auth = request.headers.get("Authorization")
        if not auth:
            return super().resource_request(request, data)
        assert auth == "Bearer " + self.bearers["both"] and "token" in self.routes
        assert request.path == "/mcp/" and request.command == "POST"
        message = json.loads(data)
        method, identity = message["method"], message["id"]
        if method == "initialize":
            return super().resource_request(request, data)
        if method == "tools/list":
            _, _, reply = super().resource_request(request, data)
            return self.hold("legacy", json.dumps(reply).encode()[:-1], "application/json")
        assert request.headers.get_all("Mcp-Method") == [method]
        assert request.headers.get("MCP-Protocol-Version") == MODERN and not request.headers.get("Mcp-Session-Id")
        if method == "tasks/get":
            if self.mode == "signed":
                self.calls.append(method)
                verdict = self.verify(auth, message)
                assert verdict == {"status": 401, "challenge": self.challenge + ', error="invalid_token"'}
                self.denied = time.monotonic()
                return verdict["status"], [("WWW-Authenticate", verdict["challenge"])], b""
            if self.mode in ("unauthorized", "forbidden"):
                self.calls.append(method)
                self.denied = time.monotonic()
                return (401 if self.mode == "unauthorized" else 403), [], {"diagnostic": self.bearers["both"]}
            response = super().resource_request(request, data)
            if self.calls == [method]:
                return response
            _, _, reply = response
            return self.hold("poll", json.dumps(reply).encode()[:-1], "application/json")
        self.calls.append(method)
        if method == W["LISTEN"]:
            assert message["params"]["notifications"] == {"taskIds": [TASK]}
            if self.mode == "signed":
                allowed = self.verify(auth, message)
                assert json.loads(allowed["result"]["contents"][0]["text"])["observe_access"] == "both"
            ack = frame(W["notification"](ACK, identity, **W["filters"]([TASK])))
            if self.calls.count(method) == 1:
                return self.hold("open", ack + b": heartbeat\n\n")
            return self.hold("partial", ack[:-1])
        assert method == "tools/call" and message["params"]["name"] == P["QUERY"]
        if self.calls.count(method) == 2:
            return self.hold("headers", media=None)
        token = message["params"]["_meta"]["progressToken"]
        return self.hold("progress", frame(P["progress"](token, 1)))

    def observed(self, label):
        name, at = self.started.get(timeout=15)
        assert name == label
        if self.mode in ("expiry", "legacy"):
            assert at < self.issued + SHORT, "request missed the live window"

    def ended(self, expected):
        observed = {}
        for _ in expected:
            name, at = self.closed.get(timeout=15)
            observed[name] = at
        assert set(observed) == set(expected)
        if self.mode in ("expiry", "legacy"):
            # The client starts its clock between approval and the token
            # response. Reject premature closure and the 8 s network timeout.
            assert all(self.authorized + SHORT <= stamp < self.issued + SHORT + 2 for stamp in observed.values())
        else:
            assert all(self.denied <= stamp < self.denied + 5 for stamp in observed.values())


@contextmanager
def signed_client(f, root, revision, mode):
    f.mode, f.case, f.access = mode, "task", "both"
    f.routes, f.calls = [], []
    f.code, f.unused, f.static = (T["secret"]() for _ in range(3))
    f.started, f.closed, f.advance = queue.Queue(), queue.Queue(), threading.Event()
    f.session = "2" * 32
    command = [sys.executable, "-I", "-B", "-c", A["BROWSER"], str(f.issuer_port), f.tools / "mcp-oauth-client.py",
               "--endpoint", f.resource, "--issuer", f.issuer, "--client-id", A["CLIENT_ID"],
               "--stdio-protocol", revision, "--access", "both",
               "--ca-file", "resource/ca.pem", "--issuer-ca-file", "issuer/ca.pem"]
    with W["stdio_process"](command, root, f.static, [f.code, f.unused, *f.bearers.values()]) as pair:
        try:
            yield pair
        finally:
            f.advance.set()
    assert not f.failed and f.routes.count("token") == 1 and A["closed"](f.callback)


def concurrent(f, root, mode):
    with signed_client(f, root, MODERN, mode) as (send, read):
        if mode == "expiry":
            send(poll("before"))
            result = read()
            assert result["id"] == "before" and result["result"]["status"] == "completed"
            assert result["result"]["result"]["isError"] is True
        send(W["watch"](TASK, "open"))
        f.observed("open")
        assert read() == W["notification"](ACK, "open", **W["filters"]([TASK]))
        send(W["watch"](TASK, "partial"))
        f.observed("partial")
        send(P["query"]("progress", 0))
        f.observed("progress")
        assert read() == P["progress"](0, 1)
        send(P["query"]("headers", "another"))
        f.observed("headers")
        send(poll("poll"))
        active = ["open", "partial", "progress", "headers"]
        if mode == "expiry":
            f.observed("poll")
            active.append("poll")
        replies = [read() for _ in range(5)]
        f.ended(active)
        expected = W["notification"](CANCEL, "open", requestId="open")
        assert replies.count(expected) == 1
        results = [row for row in replies if row != expected]
        assert all("result" not in row for row in results)
        assert {r["id"]: r["error"]["code"] for r in results} == {
            "partial": -32603, "progress": -32603, "headers": -32603, "poll": -32000}
        send(poll(6), S["request"]("ping", {}, 7))
        assert read()["error"]["code"] == -32000 and S["complete"](read(), 7) == {}
    first = ["tasks/get"] if mode == "expiry" else []
    assert f.calls == first + [W["LISTEN"]] * 2 + ["tools/call"] * 2 + ["tasks/get"]
    print(mode, "ended active reads, discarded partial replies and refused the next protected POST", flush=True)


def signed_expiry(f, root):
    # No expires_in. Use the resource's native JWT decision as the only
    # source of revocation while a subscription is still waiting.
    deadline = int(time.time()) + 6
    f.bearers["both"] = f.signer.issue(iss=f.issuer, scope=A["SCOPE"]["both"], exp=deadline, jti=T["secret"]())
    with signed_client(f, root, MODERN, "signed") as (send, read):
        send(W["watch"](TASK, "signed"))
        f.observed("open")
        assert read() == W["notification"](ACK, "signed", **W["filters"]([TASK]))
        assert time.time() < deadline
        limit = time.monotonic() + 8
        while time.time() < deadline:
            assert time.monotonic() < limit
            time.sleep(.03)
        send(poll("expired"))
        replies = [read(), read()]
        replies.remove(W["notification"](CANCEL, "signed", requestId="signed"))
        denied, = replies
        assert denied["id"] == "expired" and denied["error"]["code"] == -32000
        f.ended(["open"])
        send(poll("after"))
        assert read()["error"]["code"] == -32000
    assert f.calls == [W["LISTEN"], "tasks/get"]
    print("Native signed token accepted before expiry, its later 401 ended the open subscription", flush=True)


def legacy(f, root):
    with signed_client(f, root, LEGACY, "legacy") as (send, read):
        send(A["request"](1, "initialize", LEGACY, protocolVersion=LEGACY))
        assert read()["result"]["protocolVersion"] == LEGACY
        send(A["request"](2, "tools/list", LEGACY))
        f.observed("legacy")
        reply = read()
        assert reply["id"] == 2 and reply["error"]["code"] == -32000 and "result" not in reply
        f.ended(["legacy"])
        send(A["request"](3, "tools/list", LEGACY))
        assert read()["error"]["code"] == -32000
    assert f.calls == ["initialize", "tools/list"]
    print("Legacy session withheld the pending catalog and ended without replay", flush=True)


def cancelled(identity):
    return W["notification"](W["NOTICE"], identity, taskId=TASK, status="cancelled", ttlMs=300000,
                             createdAt="2026-01-01T00:00:00.000Z", lastUpdatedAt="2026-01-01T00:00:01.000Z")


def scope_denial(f, root):
    with signed_client(f, root, MODERN, "forbidden") as (send, read):
        send(W["watch"](TASK, "live"))
        f.observed("open")
        assert read() == W["notification"](ACK, "live", **W["filters"]([TASK]))
        send(poll("denied"))
        reply = read()
        assert reply["id"] == "denied" and "denied" in reply["error"]["message"]
        f.advance.set()
        assert read() == cancelled("live")
        assert read() == W["end"]("live", True)
        send(poll("again"))
        assert read()["id"] == "again"
    assert f.calls == [W["LISTEN"], "tasks/get", "tasks/get"]
    print("403 kept a live subscription usable with the longest accepted lifetime", flush=True)


def embedded(tools):
    wire = runpy.run_path(str(tools / "mcp-observe-tls.py"))
    calls, output = [], []

    class Local(wire["ObserveSession"]):
        def connection(self, timeout):
            calls.append(timeout)
            raise ValueError("unexpected connection")

        def _post(self, message, per_request=False):
            assert per_request and message["method"] == "tasks/cancel"
            body = dict(resultType="complete", _meta=W["N"]["NATIVE"])
            return dict(jsonrpc="2.0", id=message["id"], result=body)

    client = Local("https://127.0.0.1:51766/mcp/", None)
    client.token = T["secret"]()
    bridge = wire["StdioAdapter"](client, output.append)
    request = S["request"]("tasks/cancel", {"taskId": TASK}, "local", W["META"])
    assert S["complete"](bridge.request(request), "local") == {} and not output
    stream = wire["TaskSubscription"](bridge, "embedded", 1, [TASK])
    stream.emit(stream.translate(W["notification"](ACK, 1, **W["filters"]([TASK]))))
    assert output.pop() == W["notification"](ACK, "embedded", **W["filters"]([TASK]))
    # The UTF-8 input fits, but JSON escaping takes the forwarded body over 1 MiB.
    request = P["query"]("large", 0, source="\ud55c" * 190000)
    assert len(json.dumps(request, ensure_ascii=False).encode()) < wire["LIMIT"]
    assert bridge.request(request) is None
    bridge.streams["large"].join(timeout=5)
    assert not bridge.streams["large"].is_alive() and not calls
    error, = output
    assert error["id"] == "large" and error["error"]["code"] == -32603
    bridge.close()
    print("Embedded event callback, synchronous return and oversized body refusal before connect", flush=True)


def publication(tools):
    # Expiry between validation and local output must not turn a never-sent
    # acknowledgement into a cancellation notice.
    api = runpy.run_path(str(tools / "mcp-oauth-client.py"))
    wire = api["wire"]
    client = api["OAuthClient"].__new__(api["OAuthClient"])
    client._install_access(T["secret"](), None)
    writer = wire["write_stdio"]
    adapter = wire["StdioAdapter"](client, writer, protected_output=partial(writer, upstream=client))
    stream = wire["TaskSubscription"](adapter, "delayed", 1, [TASK])
    ack = W["notification"](ACK, 1, **W["filters"]([TASK]))
    stream.check(ack)
    pending = stream.translate(ack)
    client.expires = time.monotonic()
    with io.TextIOWrapper(io.BytesIO(), encoding="utf-8") as output, redirect_stdout(output):
        try:
            stream.emit(pending)
        except wire["AccessFailure"]:
            pass
        else:
            raise AssertionError("published after expiry")
        assert output.buffer.getvalue() == b"" and not stream.acknowledged
        stream.failure()
        assert json.loads(output.buffer.getvalue())["error"]["code"] == -32603
    assert client.token is None and not client._sockets
    print("Delayed acknowledgement refused at the final stdio write check", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--tools", type=Path, default=HERE)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl")
    exe, tools = args.exe.resolve(strict=True), args.tools.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    embedded(tools)
    publication(tools)
    with tempfile.TemporaryDirectory(prefix="kn-expiry-") as tmp:
        root = Path(tmp)
        fixture = Resource(root, exe, args.openssl, tools)
        with A["serve"](root, "resource", fixture) as port, A["serve"](root, "issuer", fixture) as issuer:
            fixture.provision(issuer, port)
            concurrent(fixture, root, "expiry")
            concurrent(fixture, root, "unauthorized")
            legacy(fixture, root)
            scope_denial(fixture, root)
            signed_expiry(fixture, root)
        assert not fixture.failed and A["closed"](port) and A["closed"](issuer)
    assert not root.exists() and hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("OAuth expiry fixtures and temporary keys removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
