"""Exercise task subscriptions with native HTTP.sys, a temporary TLS relay and real stdio clients."""
import argparse
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import queue
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import time


HERE = Path(__file__).resolve().parent
N = runpy.run_path(str(HERE / "test-mcp-tasks.py"))
H, T, S, TLS = (N[k] for k in ("H", "T", "S", "TLS"))
Client, start, control = N["Client"], N["start"], N["control"]
META, CAPS = N["META"], N["CAPS"]
GET, CANCEL, QUERY = N["GET"], N["CANCEL"], N["QUERY"]
LISTEN = "subscriptions/listen"
ACK = "notifications/subscriptions/acknowledged"
NOTICE = "notifications/tasks"
SUB = "io.modelcontextprotocol/subscriptionId"
ACCEPT = "application/json, text/event-stream"


def filters(ids):
    return {"notifications": {"taskIds": ids}}


def notification(method, request, **params):
    return dict(jsonrpc="2.0", method=method, params={**params, "_meta": {SUB: request}})


def end(request, stdio=False):
    meta = {SUB: request, **(N["BRIDGE"] if stdio else {})}
    return dict(jsonrpc="2.0", id=request, result=dict(resultType="complete", _meta=meta))


@contextmanager
def wire(client, message, method=LISTEN, accept=ACCEPT):
    conn = http.client.HTTPConnection("127.0.0.1", client.server.port, timeout=15)
    try:
        headers = {"MCP-Protocol-Version": H["REVISION"], "Content-Type": "application/json", "Accept": accept,
                   "Authorization": "Bearer " + client.bearer, "Mcp-Method": method}
        conn.request("POST", "/mcp/", json.dumps(message).encode(), headers)
        with conn.getresponse() as response:
            assert not response.headers.get_all("Mcp-Session-Id")
            if response.status == 200:
                assert response.headers.get_all("Content-Type") == ["text/event-stream"]
                assert response.headers.get_all("Cache-Control") == ["no-store"]
            yield response
    finally:
        conn.close()


def event(response, *, interrupted=False):
    data = None
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            line = response.readline(1048577)
        except (ConnectionResetError, ConnectionAbortedError, http.client.IncompleteRead):
            if interrupted and data is None:
                return
            raise
        if interrupted and not line:
            assert data is None
            return
        assert line.endswith(b"\n") and len(line) <= 1048576
        if line.startswith(b":"):
            assert line == b":\n"
            continue
        if line == b"\n":
            if data is None:  # A comment-only heartbeat has no event to dispatch.
                continue
            assert not interrupted
            return json.loads(data, object_pairs_hook=H["unique"])
        assert line.startswith(b"data: ") and data is None and not interrupted
        data = line[6:]
    raise AssertionError("missing event")


@contextmanager
def subscribe(client, ids, identity, retries=False):
    args = dict(filters(ids), _meta=META)
    args["notifications"]["toolsListChanged"] = True
    message = dict(jsonrpc="2.0", id=identity, method=LISTEN, params=args)
    deadline = time.monotonic() + 15
    while True:
        with wire(client, message) as resp:
            if resp.status == 200:
                assert event(resp) == notification(ACK, identity, **filters(ids))
                yield resp
                return
            assert retries and resp.status == 429 and time.monotonic() < deadline, resp.status
            assert json.loads(resp.read())["error"]["code"] == -32000
        # Retry only a refused subscription until the listener observes the old disconnect.
        time.sleep(0.1)


def snapshot(stream, identity, client, key):
    polled = control(client, GET, key)
    assert event(stream) == notification(NOTICE, identity, **polled)
    return polled


def finish(stream, identity):
    assert event(stream) == end(identity) and stream.read() == b""


def exercise(exe, root):
    unlock, key, other, evidence, audit = [T["secret"]() for _ in range(5)]
    grants = [T["grant"](token) for token in (key, other, evidence, audit)]
    access = [(grants[2][0], "evidence"), (grants[3][0], "operations")]
    image = root / "operations.knmcpjournal"
    with T["listener"](exe, root, unlock, grants=grants, access=access) as server:
        client, peer = Client(server, key), Client(server, other)
        a = start(client, operation_id=client.reserve())["taskId"]
        b, foreign = start(client)["taskId"], start(peer)["taskId"]
        before = image.read_bytes()
        assert client.post(LISTEN, filters([a]), status=400, error=-32021)["data"] == {"requiredCapabilities": CAPS}
        client.post(LISTEN, filters([a]), meta=META, extra=[("Mcp-Name", a)], status=400, error=-32020)
        client.post(LISTEN, filters([a]), meta=META, extra=[("Mcp-Session-Id", "1" * 32)], status=400, error=-32600)
        for params in ({}, {"notifications": []}, filters([]), filters(None), filters("bad"), filters([1]),
                       filters([a, a]), filters(["A" * 32, b]), filters([a, "f" * 31]), filters([a, foreign]),
                       dict(filters([a]), taskId=a), filters([f"{i:032x}" for i in range(9)])):
            client.post(LISTEN, params, meta=META, status=400, error=-32602)
        for token in (other, evidence, audit):
            hidden = Client(server, token)
            assert hidden.post(LISTEN, filters([a]), meta=META, status=400, error=-32602) == hidden.post(
                LISTEN, filters(["f" * 32]), meta=META, status=400, error=-32602)
        with wire(client, S["request"](LISTEN, filters([a]), 9, META), accept="application/json") as resp:
            assert resp.status == 406 and json.loads(resp.read())["error"]["code"] == -32602
        assert before == image.read_bytes()
        identity = 'stream-한글"\\\n'
        with subscribe(client, [a, b], identity) as both, subscribe(client, [a], 0) as single:
            for task in (a, b):
                assert snapshot(both, identity, client, task)["status"] == "working"
            assert snapshot(single, 0, client, a)["status"] == "working"
            client.post(LISTEN, filters([a]), meta=META, status=429, error=-32000)
            assert before == image.read_bytes()
            with subscribe(peer, [foreign], 0) as separate:
                assert snapshot(separate, 0, peer, foreign)["status"] == "working"
                assert server.cmd("dispatch") == "dispatched " + a
                assert server.cmd("hold-result") == "finished 1"
                assert control(client, CANCEL, a) == {} and control(client, CANCEL, b) == {}
                assert snapshot(both, identity, client, b)["status"] == "cancelled"
                assert control(peer, CANCEL, foreign) == {}
                assert snapshot(separate, 0, peer, foreign)["status"] == "cancelled"
                finish(separate, 0)
            assert server.cmd("resume") == "returned 1"
            done = snapshot(both, identity, client, a)
            assert done["status"] == "completed" and snapshot(single, 0, client, a) == done
            assert done["result"]["_meta"][N["RECEIPT"]] == N["lookup"](client, a)
            assert "fixture-private" not in json.dumps(done)
            finish(both, identity)
            finish(single, 0)
        saved = image.read_bytes()
        with subscribe(client, [b, a], 1, retries=True) as late:
            snapshot(late, 1, client, b)
            snapshot(late, 1, client, a)
            finish(late, 1)
        assert image.read_bytes() == saved and client.caps()["observe_budget"]["admitted_calls"]["used"] == 2
        assert server.cmd("dispatch") == "refused"
    assert [r["operation_id"] for r in T["read_journal"](root, unlock, scoped=True)[2]] == [a, b, foreign]
    with T["listener"](exe, root, unlock, grants=grants, access=access) as server:
        client = Client(server, key)
        client.post(LISTEN, filters([a]), meta=META, status=400, error=-32602)
        assert N["lookup"](client, a)["state"] == "succeeded" and image.read_bytes() == saved
    print("Three concurrent HTTP streams, isolated identities, exact polling results, late subscriber and restart", flush=True)


def lifetime(exe, root):
    unlock, key = T["secret"](), T["secret"]()
    with T["listener"](exe, root, unlock, grants=[T["grant"](key)]) as server:
        client = Client(server, key)
        task = start(client)["taskId"]
        for attempt in range(3):
            with subscribe(client, [task], 11, retries=True) as first, subscribe(client, [task], 12, retries=True) as second:
                assert snapshot(first, 11, client, task)["status"] == "working"
                assert snapshot(second, 12, client, task)["status"] == "working"
                assert first.readline(128) == b":\n" and first.readline(128) == b"\n"
                client.post(LISTEN, filters([task]), meta=META, status=429, error=-32000)
                if attempt == 2:
                    assert server.cmd("queued") == "queued " + task
                    server.send("stop")
                    assert server.proc.wait(timeout=10) == 0
    row, = T["read_journal"](root, unlock, scoped=True)[2]
    assert row["operation_id"] == task and row["state"] == "cancelled_before_execution"
    print("Disconnected subscriptions released both slots without cancelling work, stop drained two active streams", flush=True)


def revoke(exe, directory):
    unlock, key = T["secret"](), T["secret"]()
    grant = (*T["grant"](key, "ti"), "b" * 32, "73", "100")
    with T["listener"](exe, directory / "targets", unlock, grants=[grant], target_ttl=4) as server:
        client = Client(server, key)
        handle = client.caps()["target_session"]
        task = start(client, target_session=handle)["taskId"]
        with subscribe(client, [task], 1) as active:
            snapshot(active, 1, client, task)
            assert server.cmd("dispatch") == "dispatched " + task
            current = T["Target"](server, key)
            assert current.handle != handle and server.cmd("return") == "returned"
            event(active, interrupted=True)
        assert current.lookup(task)["operation_id"] == task
        new = start(client, target_session=current.handle)["taskId"]
        with subscribe(client, [new], 2) as active:
            snapshot(active, 2, client, new)
            assert server.cmd("queued") == "queued " + new and server.cmd("await-expiry") == "expired"
            event(active, interrupted=True)
        assert server.cmd("dispatch") == "refused"
    root = directory / "blocked"
    with T["listener"](exe, root, unlock, grants=[T["grant"](key)]) as server:
        client = Client(server, key)
        task = start(client)["taskId"]
        with subscribe(client, [task], 3) as active:
            snapshot(active, 3, client, task)
            with (root / "operations.knmcpjournal").open("rb"):
                control(client, CANCEL, task, status=500, error=-32603)
            event(active, interrupted=True)
        assert server.cmd("dispatch") == "refused"
    print("Handle rotation, observed expiry and a failed journal write ended open streams without disclosing data", flush=True)


@contextmanager
def stdio_process(command, directory, token, secrets=()):
    env = dict(os.environ, KNLIVEDBG_TOKEN=token, KNLIVEDBG_TLS_CA=str(directory / "ca.pem"),
               SSLKEYLOGFILE=str(directory / "keylog"), PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
    proc = subprocess.Popen(command, cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env)
    pending = queue.Queue()

    def pump():
        for line in proc.stdout:
            pending.put(line)
        pending.put(None)

    reader = threading.Thread(target=pump)
    reader.start()

    def send(*messages):
        proc.stdin.write(S["encode"](messages))
        proc.stdin.flush()

    def read():
        line = pending.get(timeout=25)
        assert line is not None and all(value.encode() not in line for value in (token, *secrets))
        return json.loads(line, object_pairs_hook=H["unique"])

    try:
        yield send, read
        proc.stdin.close()
        assert proc.wait(timeout=15) == 0
        assert pending.get(timeout=5) is None and not proc.stderr.read()
        assert not (directory / "keylog").exists()
    finally:
        # The PowerShell wrapper shares this pipe with the Python bridge.
        # Signal EOF on failure too, before waiting on either process.
        if not proc.stdin.closed:
            proc.stdin.close()
        if proc.poll() is None:
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
        reader.join(timeout=5)
        assert not reader.is_alive()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            stream.close()


def watch(task, identity, meta=META):
    return S["request"](LISTEN, filters([task]), identity, meta)


def cli(exe, directory, tools):
    unlock, token = T["secret"](), T["secret"]()
    root = directory / "bridge"
    posted = []
    closed = queue.Queue()

    def relay(message, observed):
        path, method, authorized, session, versions, params = observed
        assert path == "/mcp/" and authorized and not session and versions == [H["REVISION"]]
        assert server.routes[-1] == ([LISTEN], []) and method == LISTEN
        assert server.accepts[-1] == [ACCEPT]
        assert params["_meta"] == {H["VERSION"]: H["REVISION"], H["CAPS"]: CAPS, H["INFO"]: N["BRIDGE"][H["SERVER"]]}
        posted.append(message["id"])

        def frames():
            with wire(client, message) as response:
                assert response.status == 200, (response.status, len(posted), message["id"])
                try:
                    while line := response.readline(1048577):
                        yield line
                finally:
                    closed.put(message["id"])

        return 200, frames()

    keys = []
    # Closing the relay does not imply that HTTP.sys has observed the disconnect.
    # Give each frontend its own listener lifetime. lifetime() exercises reuse
    # of both slots on the same running listener after a real disconnect.
    for index in range(3):
        with (T["listener"](exe, root, unlock, grants=[T["grant"](token)]) as product,
              TLS["endpoint_fixture"](directory, token, "valid", relay) as server):
            client = Client(product, token)
            raw = S["command_lines"](server, directory)[index]
            command = [tools / p.name if isinstance(p, Path) and p.parent == HERE else p for p in raw]
            task = start(client)["taskId"]
            keys.append(task)
            initial = control(client, GET, task)
            count = len(posted)
            with stdio_process(command, directory, token) as (send, read):
                send(watch(task, 1, H["META"]), watch("A" * 32, 2), S["request"](LISTEN, filters([task, task]), 3, META))
                assert read()["error"]["data"] == {"requiredCapabilities": CAPS}
                assert read()["error"]["code"] == -32602 and read()["error"]["code"] == -32602
                assert len(posted) == count
                for identity in ("same-job", 0):
                    send(watch(task, identity))
                    assert read() == notification(ACK, identity, **filters([task]))
                    assert read() == notification(NOTICE, identity, **initial)
                send(watch(task, "third"), S["request"]("ping", {}, 9))
                assert read()["error"]["code"] == -32000 and S["complete"](read(), 9) == {}
                assert posted[count:] == [1, 2]
                send(dict(jsonrpc="2.0", method="notifications/cancelled", params={"requestId": "same-job"}),
                     S["request"]("ping", {}, 10))
                assert S["complete"](read(), 10) == {}
                assert closed.get(timeout=12) == 1
                assert control(client, GET, task) == initial
                assert product.cmd("dispatch") == "dispatched " + task and product.cmd("return") == "returned"
                final = control(client, GET, task)
                assert final["status"] == "completed"
                assert read() == notification(NOTICE, 0, **final)
                assert read() == end(0, True)
                assert closed.get(timeout=12) == 2 and len(posted) == count + 2
            assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 1
    assert [row["operation_id"] for row in T["read_journal"](root, unlock, scoped=True)[2]] == keys
    print("Three stdio entry points, two open subscriptions each, isolated cancellation and exact TLS results", flush=True)


def bad_streams(directory, tools):
    token, key = T["secret"](), "e" * 32
    task = dict(taskId=key, status="working", pollIntervalMs=1000, ttlMs=300000,
                createdAt="2026-01-01T00:00:00.000Z", lastUpdatedAt="2026-01-01T00:00:00.000Z")
    cases = ("early", "wrong-id", "wrong-filter", "duplicate", "foreign", "wrong-type",
             "injected", "inconsistent", "cut", "no-end", "misrouted", "token")

    def respond(message, _):
        index = message["id"]
        case = cases[index - 1]
        ack = notification(ACK, index, **filters([key]))

        def frames():
            def encode(obj):
                return b"data: " + json.dumps(obj).encode() + b"\r\n\r\n"

            if case == "early":
                yield encode(notification(NOTICE, index, **task))
            elif case == "wrong-id":
                yield encode(notification(ACK, str(index), **filters([key])))
            elif case == "wrong-filter":
                yield encode(notification(ACK, index, **filters(["d" * 32])))
            else:
                yield b": test\r\n\r\n" + encode(ack)
                if case == "duplicate":
                    yield encode(ack)
                elif case == "foreign":
                    yield encode(notification(NOTICE, index, **dict(task, taskId="d" * 32)))
                elif case == "wrong-type":
                    yield encode(notification("notifications/progress", index, **task))
                elif case == "injected":
                    yield encode(dict(notification(NOTICE, index, **task), id="other"))
                elif case == "inconsistent":
                    yield encode(notification(NOTICE, index, **dict(task, status="completed")))
                elif case == "cut":
                    yield encode(notification(NOTICE, index, **task))[:-2]
                elif case == "misrouted":
                    yield encode(end(index + 1))
                elif case == "token":
                    yield encode(notification(NOTICE, index, **dict(task, diagnostic=token)))
                # no-end closes after acknowledgment without a response

        return 200, frames()

    with TLS["endpoint_fixture"](directory, token, "valid", respond) as server:
        command = [sys.executable, "-I", "-B", tools / "mcp-observe-tls.py", "--endpoint", server.url + "/",
                   "--stdio-protocol", H["REVISION"]]
        with stdio_process(command, directory, token) as (send, read):
            for i, case in enumerate(cases, 1):
                local = "id-" + str(i)
                send(watch(key, local))
                if case in cases[:3]:
                    failure = read()
                    assert failure["id"] == local and failure["error"]["code"] == -32603
                else:
                    assert read() == notification(ACK, local, **filters([key]))
                    assert read() == notification("notifications/cancelled", local, requestId=local)
            send(watch(key, "after"))
            assert read()["error"]["code"] == -32603
        assert len(server.seen) == len(cases)
    print("Twelve malformed or interrupted TLS streams withheld, including an echoed bearer, with no replay", flush=True)


def overlapping_denial(directory, tools):
    token, key = T["secret"](), "d" * 32
    requested = threading.Event()
    release = threading.Event()

    def respond(message, _):
        identity = message["id"]
        if message["method"] == LISTEN:
            def stream():
                ack = notification(ACK, identity, **filters([key]))
                yield b"data: " + json.dumps(ack).encode() + b"\n\n"
                assert requested.wait(15)
                diagnostic = notification(NOTICE, identity, diagnostic=token)
                yield b"data: " + json.dumps(diagnostic).encode() + b"\n\n"
            return 200, stream()
        assert message["method"] == "tools/list"
        requested.set()
        assert release.wait(15)
        # The subscription has revoked this access while a valid catalog
        # response was still in flight. The reply must still be screened.
        tool = dict(name=QUERY, inputSchema={"type": "object"}, description=token)
        return 200, dict(jsonrpc="2.0", id=identity, result=dict(tools=[tool], resultType="complete", _meta=N["NATIVE"]))

    with TLS["endpoint_fixture"](directory, token, "valid", respond) as server:
        command = [sys.executable, "-I", "-B", tools / "mcp-observe-tls.py", "--endpoint", server.url + "/",
                   "--stdio-protocol", H["REVISION"]]
        with stdio_process(command, directory, token) as (send, read):
            send(watch(key, "sub"))
            assert read() == notification(ACK, "sub", **filters([key]))
            send(S["request"]("tools/list", {}, "catalog", META))
            try:
                assert read() == notification("notifications/cancelled", "sub", requestId="sub")
            finally:
                release.set()
            reply = read()
            assert reply["id"] == "catalog" and reply["error"]["code"] == -32000
        assert [r[1] for r in server.seen] == [LISTEN, "tools/list"]
    print("Subscription revocation also withheld the previously authorized in-flight catalog", flush=True)


def oauth(exe, root, tools, openssl):
    # Real temporary issuer discovery, loopback callback and PKCE exchange.
    # The protected resource substitutes only the task response after sign-in.
    auth = runpy.run_path(str(HERE / "test-mcp-oauth-client.py"))
    task = "c" * 32

    class StreamingResource(auth["Fixture"]):
        def resource_request(self, request, data):
            if not request.headers.get("Authorization"):
                return super().resource_request(request, data)
            assert request.path == "/mcp/" and request.command == "POST"
            assert request.headers["Authorization"] == "Bearer " + self.bearers["both"]
            assert request.headers["Accept"] == ACCEPT and request.headers["Mcp-Method"] == LISTEN
            assert not request.headers.get_all("Mcp-Session-Id") and not request.headers.get_all("Mcp-Name")
            message = json.loads(data)
            assert message["method"] == LISTEN and message["params"]["notifications"] == {"taskIds": [task]}
            identity = message["id"]
            self.calls.append(identity)
            if len(self.calls) == 2:
                return 401, [], dict(diagnostic=self.bearers["both"])
            notice = notification(NOTICE, identity, taskId=task, status="cancelled", ttlMs=300000,
                                  createdAt="2026-01-01T00:00:00.000Z", lastUpdatedAt="2026-01-01T00:00:01.000Z")
            rows = [notification(ACK, identity, **filters([task])), notice, end(identity)]
            data = b"".join(b"data: " + json.dumps(row).encode() + b"\n\n" for row in rows)
            return 200, [("Content-Type", "text/event-stream")], data

    root.mkdir()
    f = StreamingResource(root, exe, openssl, tools)
    f.case, f.access, f.routes, f.calls = "streams", "both", [], []
    f.code, f.unused, f.static = (T["secret"]() for _ in range(3))
    with auth["serve"](root, "resource", f) as port, auth["serve"](root, "issuer", f) as issuer:
        f.provision(issuer, port)
        command = [sys.executable, "-I", "-B", "-c", auth["BROWSER"], str(issuer), tools / "mcp-oauth-client.py",
                   "--endpoint", f.resource, "--issuer", f.issuer, "--client-id", auth["CLIENT_ID"],
                   "--stdio-protocol", H["REVISION"], "--access", "both",
                   "--ca-file", "resource/ca.pem", "--issuer-ca-file", "issuer/ca.pem"]
        with stdio_process(command, root, f.static, [f.code, f.unused, *f.bearers.values()]) as (send, read):
            send(watch(task, "oauth"))
            assert read() == notification(ACK, "oauth", **filters([task]))
            assert read() == notification(NOTICE, "oauth", taskId=task, status="cancelled", ttlMs=300000,
                                          createdAt="2026-01-01T00:00:00.000Z", lastUpdatedAt="2026-01-01T00:00:01.000Z")
            assert read() == end("oauth", True)
            for number in (2, 3):
                send(watch(task, number))
                reply = read()
                assert reply["id"] == number and reply["error"]["code"] == -32603
        assert not f.failed and f.calls == [1, 2] and f.routes.count("token") == 1
        assert auth["closed"](f.callback)
    assert auth["closed"](port) and auth["closed"](issuer)
    print("OAuth task stream correlated after PKCE, no fallback or protected request after a 401", flush=True)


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
    with tempfile.TemporaryDirectory(prefix="kn-streams-") as tmp:
        root = Path(tmp)
        exercise(exe, root / "lifecycle")
        lifetime(exe, root / "drain")
        revoke(exe, root)
        TLS["certificates"](root, args.openssl)
        cli(exe, root, tools)
        bad_streams(root, tools)
        overlapping_denial(root, tools)
        oauth(exe, root / "oauth", tools, args.openssl)
    assert not root.exists() and digest == hashlib.sha256(exe.read_bytes()).hexdigest()
    print("Stream fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
