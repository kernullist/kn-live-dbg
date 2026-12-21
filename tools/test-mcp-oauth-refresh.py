"""Check opt-in rotation across the real OAuth stdio and HTTPS boundaries."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import queue
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
E = runpy.run_path(str(HERE / "test-mcp-oauth-expiry.py"))
A, W, S, T = (E[key] for key in ("A", "W", "S", "T"))
MODERN, LEGACY, TASK = E["MODERN"], E["LEGACY"], E["TASK"]
SCOPE = A["SCOPE"]["both"]
poll, secret = E["poll"], T["secret"]


class Resource(E["Resource"]):
    def issuer_request(self, request, data):
        if request.path == "/tenant/token" and "token" in self.routes:
            assert request.command == "POST" and not request.headers.get("Authorization")
            assert request.headers.get_content_type() == "application/x-www-form-urlencoded"
            form = A["unique"](data.decode())
            i = self.routes.count("rotate")
            assert form == dict(grant_type="refresh_token", client_id=A["CLIENT_ID"], resource=self.resource,
                                scope=SCOPE, refresh_token=self.grants[i])
            self.routes.append("rotate")
            if self.mode == "denied":
                return 400, [], dict(error="invalid_grant", error_description=self.grants[i])
            if self.mode == "redirect":
                return 307, [("Location", self.resource)], {}
            if self.mode == "truncated":
                self.case = "short-token"
            response = dict(token_type="Bearer", access_token=self.accesses[i+1], expires_in=self.lifetime,
                            scope="mcp:operations mcp:evidence", refresh_token=self.grants[i+1])
            if self.mode == "reused":
                response["refresh_token"] = self.grants[i]
            if self.mode == "scope":
                response["scope"] = A["SCOPE"]["operations"]
            if self.mode == "missing":
                del response["refresh_token"]
            self.issued = time.monotonic()
            self.bearers["both"] = self.accesses[i+1]
            return 200, [], response
        status, fields, body = A["Fixture"].issuer_request(self, request, data)
        if request.path in A["DISCOVERY"] and self.mode != "unadvertised":
            body["grant_types_supported"] = ["authorization_code", "refresh_token"]
        if request.path == "/tenant/token":
            self.issued = time.monotonic()
            if self.mode == "no-lifetime":
                del body["expires_in"]
            else:
                body["expires_in"] = self.lifetime
            if self.mode == "unissued":
                del body["refresh_token"]
        return status, fields, body

    def resource_request(self, request, data):
        auth = request.headers.get("Authorization")
        assert all(value.encode() not in data + str(request.headers).encode() for value in self.grants)
        if not auth:
            return super().resource_request(request, data)
        i = self.routes.count("rotate")
        assert auth == "Bearer " + self.accesses[i]
        message = json.loads(data)
        method = message["method"]
        self.observed_calls.append((i, method))
        if method == W["LISTEN"]:
            return super().resource_request(request, data)
        if not i and self.mode == "no-lifetime":
            return 401, [], {}
        if method == "tasks/get" and self.mode == "live":
            verdict = self.verify(auth, message)
            assert json.loads(verdict["result"]["contents"][0]["text"])["observe_access"] == "both"
            self.verified.append(i)
        status, fields, body = A["Fixture"].resource_request(self, request, data)
        if method in ("tasks/get", "tools/list") and i:
            if self.mode in ("401", "403") and self.calls.count(method) == 1:
                return int(self.mode), [], {"detail": self.grants[i]}
            if self.mode == "echo":
                body["diagnostic"] = self.grants[i]
            if self.mode == "old-echo":
                body["result"]["result"]["content"][0]["text"] = "prefix" + self.accesses[i-1] + "suffix"
        return status, fields, body


@contextmanager
def client(f, mode, revision=MODERN, *, enabled=True):
    f.mode, f.case, f.access = mode, "task", "both"
    # The launcher counts the exchange itself. On Windows the fixture's
    # explicit callback-port refusal check alone can take over two seconds.
    f.lifetime = 6
    f.routes, f.calls, f.observed_calls, f.verified = [], [], [], []
    f.started, f.closed = queue.Queue(), queue.Queue()
    f.session, f.code, f.static = secret()[:32], secret(), secret()
    f.grants = [secret() + "+/==" for _ in range(3)]
    f.unused, f.bearers["both"] = f.grants[0], f.accesses[0]
    command = [sys.executable, "-I", "-B", "-c", A["BROWSER"], str(f.issuer_port), f.tools / "mcp-oauth-client.py",
               "--endpoint", f.resource, "--issuer", f.issuer, "--client-id", A["CLIENT_ID"],
               "--stdio-protocol", revision, "--access", "both",
               "--ca-file", "resource/ca.pem", "--issuer-ca-file", "issuer/ca.pem"]
    if enabled:
        command.append("--refresh")
    with W["stdio_process"](command, f.root, f.static, [f.code, *f.grants, *f.accesses]) as pair:
        yield pair
    assert not f.failed and A["closed"](f.callback)
    assert f.routes[:5] == ["probe", A["PATH"], A["DISCOVERY"][0], "browser", "token"]
    assert all(route == "rotate" for route in f.routes[5:])


def after_deadline(f):
    # Expiry starts before the token endpoint sends its reply.
    until = f.issued + f.lifetime
    while time.monotonic() < until:
        time.sleep(min(.03, max(0, until - time.monotonic())))


def modern(f):
    with client(f, "live") as (send, read):
        for i in range(2):
            key = "open" + str(i)
            send(W["watch"](TASK, key))
            f.observed("open" if not i else "partial")
            if not i:
                assert read() == W["notification"](E["ACK"], key, **W["filters"]([TASK]))
            send(poll(i))
            reply = read()
            assert reply["id"] == i and reply["result"]["status"] == "completed"
            assert f.verified == list(range(i+1))
            ended = read()
            if not i:
                assert ended == W["notification"](E["CANCEL"], key, requestId=key)
            else:
                assert ended["id"] == key and ended["error"]["code"] == -32603
            assert f.closed.get(timeout=5)[0] == ("open" if not i else "partial")
            after_deadline(f)
            # Neither expiry, local calls nor malformed requests can consume a grant.
            send(S["request"]("ping", {}, "local"), S["request"]("tasks/get", {}, "bad", W["META"]))
            assert S["complete"](read(), "local") == {} and read()["error"]["code"] == -32602
            assert f.routes.count("rotate") == i
        send(poll(2), poll(3))
        for i in (2, 3):
            reply = read()
            assert reply["id"] == i and reply["result"]["status"] == "completed"
    assert f.verified == [0, 1, 2, 2] and f.routes.count("rotate") == 2
    assert f.observed_calls == [(0, W["LISTEN"]), (0, "tasks/get"), (1, W["LISTEN"]), (1, "tasks/get"),
                                (2, "tasks/get"), (2, "tasks/get")]
    print("Two rotations, native bearer checks, live and partial subscription expiry, no background POST", flush=True)


def session(f, revision):
    with client(f, "session", revision) as (send, read):
        if revision == LEGACY:
            send(A["request"](0, "initialize", LEGACY, protocolVersion=LEGACY))
            assert read()["result"]["protocolVersion"] == LEGACY
            send(dict(jsonrpc="2.0", method="notifications/initialized"))
        for i in (0, 1):
            send(A["request"](i+1, "tools/list", revision))
            reply = read()
            assert reply["id"] == i+1 and reply["result"]["tools"]
            if not i:
                after_deadline(f)
    assert f.observed_calls == [(0, "initialize"), (0, "notifications/initialized"),
                                (0, "tools/list"), (1, "tools/list")]
    print(revision, "kept one authenticated HTTPS session across rotation", flush=True)


def boundary(f, mode):
    with client(f, mode, enabled=mode != "disabled") as (send, read):
        send(S["request"]("ping", {}, 1))
        assert S["complete"](read(), 1) == {}
        after_deadline(f)
        send(poll(2), poll(3))
        first, second = read(), read()
        assert first["id"] == 2 and second["id"] == 3 and "result" not in first
        if mode == "403":
            assert "denied" in first["error"]["message"] and second["result"]["status"] == "completed"
        else:
            assert first["error"]["code"] == second["error"]["code"] == -32000
            if mode in ("echo", "old-echo"):
                assert "withheld" in first["error"]["message"]
    rotates = 0 if mode in ("disabled", "unadvertised", "unissued", "no-lifetime") else 1
    assert f.routes.count("rotate") == rotates
    calls = {"403": 2, "401": 1, "echo": 1, "old-echo": 1}.get(mode, 0)
    expected = [(0, "tasks/get")] if mode == "no-lifetime" else [(1, "tasks/get")] * calls
    assert f.observed_calls == expected
    print(mode, "checked exchange and protected POST counts", flush=True)


def require_error(kind, action, *args):
    try:
        action(*args)
    except kind:
        return
    raise AssertionError("unexpected acceptance")


def local_checks(tools):
    api = runpy.run_path(str(tools / "mcp-oauth-client.py"))
    wire = api["wire"]
    issuer, resource = "https://127.0.0.1", "https://127.0.0.1:443/mcp/"
    target = issuer + "/token"
    meta = dict(issuer=issuer, authorization_endpoint=issuer + "/authorize",
                response_types_supported=["code"], code_challenge_methods_supported=["S256"],
                token_endpoint_auth_methods_supported=["none"])
    discover = api["discover_issuer"]
    discover.__globals__["first_metadata"] = lambda *_: meta
    for name in ("mcp", "mcp/", "MCP/token"):
        meta["token_endpoint"] = issuer + "/" + name
        require_error(ValueError, discover, issuer, None, urlsplit(resource))
    meta["token_endpoint"] = target
    assert discover(issuer, None, urlsplit(resource)) == meta

    def bearer():
        return ".".join(secret() for _ in range(3))

    def rotation():
        return api["Rotation"](target, None, A["CLIENT_ID"], resource, SCOPE)

    first, last = bearer(), bearer()
    r = rotation()
    until = time.monotonic() + 60
    r.accept(dict(refresh_token=last), first, until)
    r.accept(dict(refresh_token=secret()), bearer(), until)
    assert all(r.reflected("prefix" + x + "suffix") for x in (first, last))
    assert not r.reflected(first[:-1] + "!")
    for value in (last, first, "", None, True, "x" * 8193, "x" * 32 + "\n"):
        require_error(ValueError, r.accept, dict(refresh_token=value), bearer(), until)
    for value in first, last:
        require_error(ValueError, r.accept, dict(refresh_token=secret()), value, until)
    require_error(ValueError, r.accept, dict(refresh_token=secret()), bearer(), None)
    require_error(ValueError, r.accept, dict(refresh_token=secret()), bearer(), time.monotonic())
    cyclic = bearer()
    require_error(ValueError, r.accept, dict(refresh_token=cyclic), cyclic, until)
    print("Same-origin path separation, spent grant reflection, reuse, type and lifetime checks passed", flush=True)

    def expired():
        obj = api["OAuthClient"].__new__(api["OAuthClient"])
        obj._install_access(first, until)
        obj.session = "2" * 32
        obj._rotation = rotation()
        obj._rotation.accept(dict(refresh_token=last), first, until)
        return obj

    obj = expired()
    error = wire["AccessFailure"]
    calls, output = [], []
    bridge = wire["StdioAdapter"](obj, output.append)
    early = wire["TaskSubscription"](bridge, "late", 1, [TASK])
    delayed = wire["TaskSubscription"](bridge, "delayed", 2, [TASK])
    issued = bearer()
    reply = dict(token_type="Bearer", access_token=issued, refresh_token=secret(), expires_in=60)

    def exchange(*args, **kwargs):
        calls.append(True)
        return reply

    api["Rotation"].renew.__globals__["exchange"] = exchange
    with early.guard:
        ack = W["notification"](E["ACK"], 1, **W["filters"]([TASK]))
        early.check(ack)
        pending = early.translate(ack)
        obj.expires = time.monotonic()
        # Simulate the reader renewing while an old worker waits for stdout.
        reader = threading.Thread(target=obj.prepare_access)
        reader.start()
        reader.join(timeout=5)
        assert not reader.is_alive() and obj.token == issued
        require_error(error, early.emit, pending)
        assert not early.acknowledged and not output
    # A second worker scheduled only after rotation cannot start an old POST.
    with delayed.guard:
        require_error(error, obj.current_token)
    assert obj.current_token() == issued and len(calls) == 1
    print("Old workers withheld a translated acknowledgement and refused a delayed start", flush=True)

    obj = expired()
    obj.expires = time.monotonic()

    def revoke(*args, **kwargs):
        calls.append(True)
        require_error(error, obj.prepare_access)
        require_error(error, obj.check_status, 401)
        return reply

    api["Rotation"].renew.__globals__["exchange"] = revoke
    require_error(error, obj.prepare_access)
    obj.prepare_access()
    require_error(error, obj.current_token)
    assert len(calls) == 2 and obj.token is obj.session is obj._rotation is None
    print("Concurrent renewal refused and a 401 during exchange prevented credential reinstatement", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--tools", type=Path, default=HERE)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl")
    exe, tools = args.exe.resolve(strict=True), args.tools.resolve(strict=True)
    help_run = subprocess.run([sys.executable, "-I", "-B", tools / "mcp-oauth-client.py", "--help"],
                              capture_output=True, timeout=10)
    assert not help_run.returncode and b"--refresh" in help_run.stdout and not help_run.stderr
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    local_checks(tools)
    with tempfile.TemporaryDirectory(prefix="kn-refresh-") as tmp:
        root = Path(tmp)
        f = Resource(root, exe, args.openssl, tools)
        with A["serve"](root, "resource", f) as port, A["serve"](root, "issuer", f) as issuer:
            f.provision(issuer, port)
            f.accesses = [f.signer.issue(iss=f.issuer, scope=SCOPE, jti=secret()) for _ in range(3)]
            modern(f)
            for revision in LEGACY, MODERN:
                session(f, revision)
            for mode in ("disabled", "unadvertised", "unissued", "no-lifetime", "denied", "redirect", "truncated", "missing",
                         "reused", "scope", "401", "403", "echo", "old-echo"):
                boundary(f, mode)
        assert not f.failed and A["closed"](port) and A["closed"](issuer)
    assert not root.exists() and hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("Refresh fixtures and temporary keys removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
