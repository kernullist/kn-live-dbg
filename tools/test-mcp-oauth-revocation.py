"""Exercise OAuth sign-out with independent TLS origins and the actual stdio launcher."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
R = runpy.run_path(str(HERE / "test-mcp-oauth-refresh.py"))
A, W, MODERN, LEGACY, secret = (R[k] for k in ("A", "W", "MODERN", "LEGACY", "secret"))
NOTICE = b"OAuth revocation unconfirmed. Check grants at the issuer.\n"
PAIR = ["refresh_token", "access_token"]
DISCOVER = ["probe", A["PATH"], A["DISCOVERY"][0]]
LOGIN = DISCOVER + ["browser", "token"]


class Issuer(R["Resource"]):
    def command(self, case, revision=MODERN):
        self.mode, self.case, self.access = case, "task", "both"
        self.callback, self.verifier, self.state = None, None, None
        self.routes, self.calls, self.observed_calls, self.seen = [], [], [], []
        self.session, self.code, self.static = secret()[:32], secret(), secret()
        self.grants = [secret() + "+/==" for _ in range(2)]
        self.accesses = [self.signer.issue(iss=self.issuer, scope=R["SCOPE"], jti=secret()) for _ in self.grants]
        self.unused, self.bearers["both"] = self.grants[0], self.accesses[0]
        self.live = set()
        self.interrupted = threading.Event()
        self.lifetime = 5 if case == "rotate" else 120
        cmd = [sys.executable, "-I", "-B", "-c", A["BROWSER"], str(self.issuer_port),
               self.tools / "mcp-oauth-client.py", "--endpoint", self.resource, "--issuer", self.issuer,
               "--client-id", A["CLIENT_ID"], "--stdio-protocol", revision, "--access", "both",
               "--ca-file", "resource/ca.pem", "--issuer-ca-file", "issuer/ca.pem"]
        if case != "disabled":
            cmd.append("--revoke-on-exit")
        if case in ("rotate", "disabled"):
            cmd.append("--refresh")
        return cmd

    def slow_headers(self, handler, *_):
        # Keep the read active well past the five-second deadline. Check for
        # an actual close instead of inferring one from the child's exit.
        handler.connection.settimeout(.25)
        handler.wfile.write(b"HTTP/1.1 200 OK\r\nX-Wait: ")
        until = time.monotonic() + 9
        try:
            while time.monotonic() < until:
                try:
                    assert not handler.connection.recv(1)
                    self.interrupted.set()
                    return
                except TimeoutError:
                    handler.wfile.write(b".")
            handler.wfile.write(b"\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            self.interrupted.set()

    def issuer_request(self, request, data):
        if request.path == "/tenant/revoke":
            assert request.command == "POST" and not request.headers.get("Authorization")
            assert not request.headers.get("Cookie") and not request.headers.get("Mcp-Session-Id")
            assert request.headers.get_content_type() == "application/x-www-form-urlencoded"
            form = A["unique"](data.decode("ascii"))
            hint = form["token_type_hint"]
            position = self.routes.count("rotate")
            value = (self.grants if hint == PAIR[0] else self.accesses)[position]
            assert form == dict(client_id=A["CLIENT_ID"], token=value, token_type_hint=hint)
            assert hint in PAIR and hint not in self.seen and value in self.live
            self.seen.append(hint)
            if hint == PAIR[0]:
                if self.mode == "redirect":
                    return 307, [("Location", self.resource)], {}
                if self.mode in ("unavailable", "oversized"):
                    return 503, [], {"description": value}
                if self.mode == "lost":
                    return 200, [], lambda handler, *_: setattr(handler, "close_connection", True)
                if self.mode == "slow":
                    return 200, [], self.slow_headers
            if hint == PAIR[1] and self.mode == "unsupported":
                return 400, [], {"error": "unsupported_token_type", "detail": value}
            self.live.remove(value)
            # The returned body is deliberately empty or untrusted non-JSON.
            return 200, [("Content-Type", "text/plain")], value.encode() if hint == PAIR[0] else b""

        status, fields, body = super().issuer_request(request, data)
        if request.path in A["DISCOVERY"]:
            body.update(revocation_endpoint=self.issuer + "/revoke",
                        revocation_endpoint_auth_methods_supported=["none"])
            if self.mode == "missing":
                del body["revocation_endpoint"]
            if self.mode == "implicit":
                del body["revocation_endpoint_auth_methods_supported"]
            if self.mode == "foreign":
                body["revocation_endpoint"] = self.resource
            if self.mode == "collision":
                body["revocation_endpoint"] = self.issuer + "/TOKEN/"
        if request.path == "/tenant/token":
            if self.mode == "unbounded":
                del body["expires_in"]
            self.live = {body[key] for key in PAIR if key in body}
        return status, fields, body

    def resource_request(self, request, data):
        auth = request.headers.get("Authorization")
        if auth:
            assert not self.seen and auth == "Bearer " + self.accesses[self.routes.count("rotate")]
            assert auth[7:] in self.live
        status, headers, body = super().resource_request(request, data)
        if auth and json.loads(data)["method"] == "tasks/get":
            assert "result" in self.verify(auth, json.loads(data))
            if self.mode == "unauthorized":
                return 401, [], {}
            if self.mode == "reflected":
                body["detail"] = self.grants[0]
        return status, headers, body

    def check(self, expected, *, routes=LOGIN, remaining=()):
        assert not self.failed, self.failed
        assert self.routes == routes and self.seen == expected, self.mode
        assert self.live == set(remaining), self.mode
        if self.callback:
            assert A["closed"](self.callback)
        assert not (self.root / "keylog").exists()

    def run(self, case):
        cmd = self.command(case)
        env = dict(os.environ, KNLIVEDBG_TOKEN=self.static, SSLKEYLOGFILE=str(self.root / "keylog"))
        reject = case in ("missing", "implicit", "foreign", "collision")
        data = A["encode"]([R["poll"](1)])
        if case == "oversized":
            data += b"x" * (1024 * 1024 + 1)
        done = subprocess.run(cmd, cwd=self.root, input=data, capture_output=True, env=env, timeout=40)
        for value in (self.static, self.code, self.state, self.verifier, *self.grants, *self.accesses):
            assert not value or value.encode() not in done.stdout + done.stderr
        if reject:
            assert done.returncode == 2 and not done.stdout and b"OAuth sign-in failed" in done.stderr
            assert not self.callback and not self.calls
            self.check([], routes=DISCOVER)
            return
        reply, = map(json.loads, done.stdout.splitlines())
        assert reply["id"] == 1 and self.observed_calls == [(0, "tasks/get")]
        if case in ("unauthorized", "reflected"):
            assert reply["error"]["code"] == -32000 and "result" not in reply
        else:
            assert reply["result"]["status"] == "completed"
        err = done.stderr.replace(b"\r\n", b"\n")
        if case in ("unavailable", "redirect", "unsupported", "lost", "slow", "oversized"):
            if case == "slow":
                assert self.interrupted.wait(3)
            if case == "oversized":
                assert done.returncode == 2 and err == b"MCP stdio frame exceeds 1 MiB.\n" + NOTICE
            else:
                assert done.returncode == 3 and err == NOTICE
            self.check(PAIR, remaining=[self.accesses[0] if case == "unsupported" else self.grants[0]])
        else:
            assert done.returncode == 0 and not err
            if case == "disabled":
                self.check([], remaining=[self.grants[0], self.accesses[0]])
            else:
                self.check(PAIR[1:] if case == "unissued" else PAIR)
            if case == "pair":
                # No further network use of the token. The local verifier has
                # the same public key and no access to the issuer's live set.
                assert "result" in self.verify("Bearer " + self.accesses[0], R["poll"](1))
                print("Issuer removed both tokens while the offline verifier still accepted the JWT", flush=True)

    def rotate(self, revision):
        cmd = self.command("rotate", revision)
        with W["stdio_process"](cmd, self.root, self.static, [self.code, *self.grants, *self.accesses]) as (send, read):
            if revision == LEGACY:
                send(A["request"](0, "initialize", LEGACY, protocolVersion=LEGACY))
                assert read()["result"]["protocolVersion"] == LEGACY
                send(dict(jsonrpc="2.0", method="notifications/initialized"))
            for i in (1, 2):
                send(A["request"](i, "tools/list", revision))
                assert read()["result"]["tools"] and not self.seen
                if i == 1:
                    R["after_deadline"](self)
        self.check(PAIR, routes=LOGIN + ["rotate"])
        assert self.observed_calls == [(0, "initialize"), (0, "notifications/initialized"),
                                       (0, "tools/list"), (1, "tools/list")]
        print(revision, "signed out the replacement pair only after EOF", flush=True)

    def wrong_trust(self):
        api = runpy.run_path(str(self.tools / "mcp-oauth-client.py"))
        context = api["wire"]["tls_context"](str(self.root / "resource" / "ca.pem"))
        self.command("wrong-trust")
        try:
            api["exchange"](self.issuer + "/revoke", context, form={"token": secret()}, revocation=True)
        except ssl.SSLCertVerificationError:
            pass
        else:
            raise AssertionError("accepted issuer under resource trust")
        self.check([], routes=[])
        print("Separate issuer trust enforced before the revocation POST", flush=True)


def metadata(tools):
    api = runpy.run_path(str(tools / "mcp-oauth-client.py"))
    issuer, resource = "https://127.0.0.1/tenant", urlsplit("https://127.0.0.1:443/mcp/")
    doc = dict(issuer=issuer, authorization_endpoint=issuer + "/authorize", token_endpoint=issuer + "/token",
               code_challenge_methods_supported=["S256"], response_types_supported=["code"],
               token_endpoint_auth_methods_supported=["none"], revocation_endpoint_auth_methods_supported=["none"])
    discover = api["discover_issuer"]
    discover.__globals__["first_metadata"] = lambda *_: doc
    endpoint = issuer + "/revoke"
    bad = ["https://127.0.0.1/MCP/child", "https://127.0.0.1/mcp", issuer + "/authorize",
           issuer + "/.well-known/openid-configuration", issuer + "/../revoke", endpoint + "?token",
           endpoint + "#fragment", endpoint.replace("https:", "http:"), "https://127.0.0.1:444/revoke"]
    for target in bad:
        doc["revocation_endpoint"] = target
        assert discover(issuer, None, resource) == doc
        R["require_error"](ValueError, lambda: discover(issuer, None, resource, revoke_on_exit=True))
    doc["revocation_endpoint"] = endpoint
    assert discover(issuer, None, resource, revoke_on_exit=True) == doc
    for methods in (["client_secret_basic"], "none", ["none", None]):
        doc["revocation_endpoint_auth_methods_supported"] = methods
        R["require_error"](ValueError, lambda: discover(issuer, None, resource, revoke_on_exit=True))
    print("Twelve invalid issuer routes or methods refused, separate paths on a shared origin allowed", flush=True)


def concurrent(tools, uncertain):
    # Deterministically interleave a previous worker's HTTP 401 with renewal.
    api = runpy.run_path(str(tools / "mcp-oauth-client.py"))
    wire = api["wire"]
    client = api["OAuthClient"].__new__(api["OAuthClient"])
    first, second = (".".join(secret() for _ in range(3)) for _ in range(2))
    before, after = secret(), secret()
    expires = time.monotonic() + 60
    client._install_access(first, expires)
    client._rotation = api["Rotation"]("token", None, A["CLIENT_ID"], "resource", R["SCOPE"])
    client._rotation.accept(dict(refresh_token=before), first, expires)
    client._exit = api["ExitRevocation"]("logout", None, A["CLIENT_ID"], first, before)
    client.expires = time.monotonic()
    sent = []
    error = wire["AccessFailure"]

    def exchange(url, context, *, form, revocation=False):
        if url == "token":
            assert not revocation and form["refresh_token"] == before
            if uncertain:
                raise OSError
            R["require_error"](error, client.check_status, 401)
            return dict(access_token=second, refresh_token=after, token_type="Bearer", expires_in=60)
        assert revocation and url == "logout" and client.token is client.session is client._rotation is None
        R["require_error"](error, client.current_token)
        sent.append(form["token"])
        return True

    api["Rotation"].renew.__globals__["exchange"] = exchange
    R["require_error"](error, client.prepare_access)
    R["require_error"](error, client.current_token)
    wire["serve_stdio"] = lambda *_: None

    class Parser:
        def exit(self, status, message):
            assert status == 3 and message.encode() == NOTICE
            raise SystemExit(status)

    if uncertain:
        R["require_error"](SystemExit, client.serve, LEGACY, Parser())
    else:
        client.serve(LEGACY, Parser())
    client.serve(LEGACY, Parser())
    assert sent == ([before, first] if uncertain else [after, second])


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
    metadata(tools)
    concurrent(tools, False)
    concurrent(tools, True)
    print("Concurrent 401 preserved only sign-out, lost renewal stayed unconfirmed, no repeated submission", flush=True)
    with tempfile.TemporaryDirectory(prefix="kn-revoke-") as tmp:
        root = Path(tmp)
        f = Issuer(root, exe, args.openssl, tools)
        with A["serve"](root, "resource", f) as port, A["serve"](root, "issuer", f) as issuer:
            f.provision(issuer, port)
            short = f.command("short")
            short[-1] = "--revo"
            result = subprocess.run(short, cwd=root, capture_output=True, timeout=12)
            assert result.returncode == 2 and b"unrecognized arguments" in result.stderr and not f.routes
            f.wrong_trust()
            for case in ("missing", "implicit", "foreign", "collision", "disabled", "pair", "unissued", "unbounded",
                         "unauthorized", "reflected", "unavailable", "redirect", "unsupported", "lost", "slow", "oversized"):
                f.run(case)
                print(case, "verified issuer state, request counts and exit status", flush=True)
            for revision in LEGACY, MODERN:
                f.rotate(revision)
        assert not f.failed and A["closed"](port) and A["closed"](issuer)
    assert not root.exists() and hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("Revocation fixtures and temporary keys removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
