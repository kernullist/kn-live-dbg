"""Exercise browser authorization and the stdio client on two isolated HTTPS origins."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from urllib.parse import parse_qsl, urlsplit, urlencode

HERE = Path(__file__).resolve().parent
TLS = runpy.run_path(str(HERE / "test-mcp-observe-tls.py"))
NATIVE = runpy.run_path(str(HERE / "test-mcp-oauth.py"))
CLIENT_ID = NATIVE["CLIENT"]
PATH = NATIVE["PATH"]
ROOT = "/.well-known/oauth-protected-resource"
DISCOVERY = ["/.well-known/oauth-authorization-server/tenant",
             "/.well-known/openid-configuration/tenant",
             "/tenant/.well-known/openid-configuration"]
SCOPE = {"evidence": "mcp:evidence", "operations": "mcp:operations", "both": "mcp:evidence mcp:operations"}
MODERN = "2026-07-28"
LEGACY = "2025-06-18"

# Substitute only Windows browser launch in an isolated child. Perform a
# real HTTPS navigation and follow only this test's loopback redirect.
BROWSER = r"""
import os,sys,threading,http.client,ssl,runpy,urllib.parse
def navigate(url):
    try:
        parsed=urllib.parse.urlsplit(url)
        assert parsed.scheme=='https' and parsed.netloc=='127.0.0.1:'+port
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile='issuer/ca.pem')
        conn=http.client.HTTPSConnection('127.0.0.1',parsed.port,context=ctx,timeout=15)
        conn.request('GET',parsed.path+'?'+parsed.query)
        reply=conn.getresponse()
        assert reply.status==302
        target=urllib.parse.urlsplit(reply.getheader('Location'))
        assert target.scheme=='http' and target.hostname=='127.0.0.1' and target.path=='/oauth/callback'
        conn.close()
        conn=http.client.HTTPConnection('127.0.0.1',target.port,timeout=15)
        conn.request('GET',target.path+'?'+target.query)
        reply=conn.getresponse()
        assert reply.status in (200,400) and reply.getheader('Cache-Control')=='no-store'
        assert reply.getheader('Referrer-Policy')=='no-referrer'
        assert reply.read()==b'Return to the MCP client. You may close this tab.'
        conn.close()
    except BaseException:
        os._exit(71)
def launch(url):
    threading.Thread(target=navigate,args=(url,)).start()
os.startfile=launch
port=sys.argv.pop(1)
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name='__main__')
"""


def unique(encoded):
    fields = parse_qsl(encoded, strict_parsing=True, keep_blank_values=True)
    assert len(fields) == len(dict(fields))
    return dict(fields)


def closed(port):
    with socket.socket() as sock:
        # Wait for an explicit refusal. Windows may take more than two seconds.
        sock.settimeout(6)
        try:
            sock.connect(("127.0.0.1", port))
        except ConnectionRefusedError:
            return True
        return False


@contextmanager
def serve(root, role, fixture):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle_request(self):
            try:
                size = int(self.headers.get("Content-Length", "0"))
                data = self.rfile.read(size)
                method = fixture.resource_request if role == "resource" else fixture.issuer_request
                status, fields, obj = method(self, data)
                if callable(obj):
                    # A streaming fixture controls the headers and the exact
                    # point at which a read can advance.
                    obj(self, status, fields)
                    return
                body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
                self.send_response(status)
                if not any(name.lower() == "content-type" for name, _ in fields):
                    self.send_header("Content-Type", "application/json")
                incomplete = fixture.case == "short-token" and self.path == "/tenant/token"
                # Stream the oversized document to exercise the read limit.
                # A declared oversize allows the client to close before a write.
                if len(body) != 65537:
                    self.send_header("Content-Length", str(len(body) + int(incomplete)))
                for key, value in fields:
                    self.send_header(key, value)
                self.end_headers()
                if body:
                    self.wfile.write(body)
            except Exception as error:
                frame = error.__traceback__
                while frame.tb_next:
                    frame = frame.tb_next
                fixture.failed = (role, type(error).__name__, frame.tb_lineno)
                self.close_connection = True

        do_GET = handle_request
        do_POST = handle_request

    folder = root / role
    folder.mkdir()
    TLS["certificates"](folder, fixture.openssl)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.daemon_threads = False
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(folder / "valid.pem", folder / "valid.key")
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join(timeout=10)
            assert not thread.is_alive()


class Fixture:
    def __init__(self, root, exe, openssl, tools):
        self.root, self.exe, self.openssl, self.tools = root, exe, openssl, tools
        self.states, self.challenges = set(), set()
        self.failed = False

    def provision(self, issuer_port, port):
        self.issuer_port = issuer_port
        self.issuer = f"https://127.0.0.1:{issuer_port}/tenant"
        self.signer = NATIVE["Issuer"](self.root, self.openssl, port)
        self.resource = self.signer.resource
        self.bearers = {k: self.signer.issue(iss=self.issuer, scope=v, jti=secrets.token_hex(16))
                        for k, v in SCOPE.items()}
        # Ask the native controller for the exact discovery response, challenge
        # and catalog produced for each signed access token.
        frame = "\n".join(("kn.mcp_oauth.v1", self.issuer, self.resource, CLIENT_ID, NATIVE["SUBJECT"]))
        fp = hashlib.sha256(frame.encode("ascii")).hexdigest()
        args = [self.exe, "--self-test", "mcp-oauth-fixture", str(port), "--tls", "--oauth",
                self.issuer, self.signer.n, "--principal", fp, "alpha"]
        batch = [dict(authorization=auth, method="tools/list", params={}) for auth in
                 ["", *("Bearer " + t for t in self.bearers.values())]]
        proc = subprocess.run(args, input=encode(batch), capture_output=True, timeout=35, cwd=self.root)
        assert proc.returncode == 0 and not proc.stderr
        self.signer.check_private(proc.stdout)
        self.metadata, denied, *answers = map(json.loads, proc.stdout.splitlines())
        assert self.metadata["resource"] == self.resource and self.metadata["authorization_servers"] == [self.issuer]
        assert denied["status"] == 401 and len(answers) == 3
        self.challenge = denied["challenge"]
        self.catalog = {}
        for access, reply in zip(self.bearers, answers):
            caps = json.loads(reply["result"]["contents"][0]["text"])
            assert caps["observe_access"] == access
            self.catalog[access] = caps

    def resource_request(self, request, data):
        auth = request.headers.get("Authorization")
        if request.command == "GET":
            assert auth is None and not data
            self.routes.append(request.path)
            assert request.path in (ROOT, PATH)
            if self.case == "root" and request.path == PATH:
                return 404, [], {}
            if self.case == "resource-redirect":
                return 302, [("Location", self.issuer)], {}
            if self.case == "wrong-resource":
                return 200, [], dict(self.metadata, resource=self.resource.rstrip("/"))
            if self.case == "wrong-issuer":
                return 200, [], dict(self.metadata, authorization_servers=[self.issuer + "/other"])
            if self.case == "no-scope":
                return 200, [], dict(self.metadata, scopes_supported=["other"])
            return 200, [], self.metadata
        assert request.path == "/mcp/"
        if auth is None:
            assert not data
            self.routes.append("probe")
            challenge = [("WWW-Authenticate", self.challenge)]
            if self.case == "root":
                challenge = []
            if self.case == "foreign-challenge":
                challenge = [("WWW-Authenticate", 'Bearer resource_metadata="' + self.issuer + '"')]
            if self.case == "duplicate-challenge":
                challenge *= 2
            if self.case == "probe-redirect":
                return 302, [("Location", self.issuer)], {}
            return 401, challenge, b""
        assert auth == "Bearer " + self.bearers[self.access] and "token" in self.routes
        message = json.loads(data)
        method = message["method"]
        self.calls.append(method)
        if method == "tasks/get":
            assert self.case == "task" and self.access == "both"
            assert request.headers.get_all("Mcp-Session-Id") is None
            assert request.headers.get_all("MCP-Protocol-Version") == [MODERN]
            assert request.headers.get_all("Mcp-Method") == [method]
            identity = message["params"]["taskId"]
            assert request.headers.get_all("Mcp-Name") == [identity]
            caps = message["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]
            assert caps == {"extensions": {"io.modelcontextprotocol/tasks": {}}}
            meta = {"io.modelcontextprotocol/serverInfo": {"name": "knlivedbg", "version": "0.1.0"}}
            receipt = dict(schema="kn.mcp_operation.v1", operation_id=identity,
                           state="unknown_outcome", automatic_retry=False)
            original = dict(content=[dict(type="text", text="Check operation ID")], isError=True,
                            resultType="complete", _meta={**meta, "knlivedbg/operation": receipt})
            result = dict(taskId=identity, status="completed", ttlMs=300000, result=original,
                          createdAt="2026-01-01T00:00:00.123Z", lastUpdatedAt="2026-01-01T00:00:00.456Z",
                          resultType="complete", _meta=meta)
        elif method == "initialize":
            assert request.headers.get("Mcp-Session-Id") is None
            result = dict(protocolVersion=LEGACY, capabilities={})
        else:
            assert request.headers.get("Mcp-Session-Id") == self.session
            assert request.headers["MCP-Protocol-Version"] == LEGACY
            if method == "notifications/initialized":
                return 202, [], b""
            if method == "tools/list":
                result = self.catalog[self.access]["tools"]
            elif method == "resources/read":
                assert message["params"]["uri"] == "kn://capabilities"
                text = json.dumps(self.catalog[self.access])
                if self.case == "form-echo":
                    # Decoding the embedded manifest makes the synthetic bearer contiguous.
                    token = self.bearers[self.access]
                    escaped = "\\u%04x" % ord(token[0]) + token[1:]
                    text = text[:-1] + ', "diagnostic":"' + escaped + '"}'
                    assert token not in text and json.loads(text)["diagnostic"] == token
                result = dict(contents=[dict(uri="kn://capabilities", mimeType="application/json",
                                             text=text)])
            else:
                assert method == "tools/call" and message["params"]["name"] == "timeline.query"
                if self.case == "form":
                    assert message["params"] == dict(name="timeline.query", arguments={"operation_id": "1" * 32, "limit": "7"})
                if self.case in ("unauthorized", "forbidden"):
                    return (401 if self.case == "unauthorized" else 403), [], {"message": self.code}
                if self.case == "query-redirect":
                    return 307, [("Location", self.issuer)], {}
                receipt = dict(schema="kn.mcp_operation.v1", operation_id="1" * 32,
                               state="unknown_outcome", automatic_retry=False)
                result = dict(content=[dict(type="text", text="Check operation ID")], isError=True,
                              _meta={"knlivedbg/operation": receipt})
        if self.case == "echo" and method == "resources/read":
            result["diagnostic"] = auth
        fields = [("Mcp-Session-Id", self.session)] if method == "initialize" else []
        return 200, fields, dict(jsonrpc="2.0", id=message["id"], result=result)

    def issuer_request(self, request, data):
        assert not request.headers.get("Authorization")
        url = urlsplit(request.path)
        if url.path in DISCOVERY:
            assert request.command == "GET" and not url.query and not data
            self.routes.append(url.path)
            if DISCOVERY.index(url.path) < {"oidc": 1, "appended": 2}.get(self.case, 0):
                return 404, [], {}
            meta = dict(issuer=self.issuer, authorization_endpoint=self.issuer + "/authorize",
                        token_endpoint=self.issuer + "/token", code_challenge_methods_supported=["S256"],
                        response_types_supported=["code"], token_endpoint_auth_methods_supported=["none"],
                        authorization_response_iss_parameter_supported=True)
            if self.case == "implicit-basic":
                del meta["token_endpoint_auth_methods_supported"]
            changes = {"issuer-substitution": dict(issuer=self.issuer + "/"),
                       "missing-pkce": dict(code_challenge_methods_supported=[]),
                       "foreign-token": dict(token_endpoint=self.resource),
                       "foreign-browser": dict(authorization_endpoint=self.resource),
                       "issuer-optional": dict(authorization_response_iss_parameter_supported=False),
                       "issuer-different": dict(authorization_response_iss_parameter_supported=False)}
            if self.case == "oversized":
                # This would be valid metadata if the size bound were missing.
                return 200, [], json.dumps(meta).encode("ascii").ljust(65537)
            if self.case == "invalid-json":
                return 200, [], b'{"issuer":1,"issuer":2}'
            return 200, [], dict(meta, **changes.get(self.case, {}))
        if url.path == "/tenant/authorize":
            assert request.command == "GET" and not data
            self.routes.append("browser")
            query = unique(url.query)
            self.proof = query.pop("code_challenge")
            self.state = query.pop("state")
            assert re.fullmatch("[A-Za-z0-9_-]{43}", self.proof)
            assert re.fullmatch("[A-Za-z0-9_-]{43}", self.state)
            assert self.state not in self.states and self.proof not in self.challenges
            self.states.add(self.state)
            self.challenges.add(self.proof)
            redirect = query["redirect_uri"]
            self.callback = urlsplit(redirect).port
            assert redirect == f"http://127.0.0.1:{self.callback}/oauth/callback"
            self.public = dict(client_id=CLIENT_ID, resource=self.resource, redirect_uri=redirect)
            assert query == dict(self.public, response_type="code", scope=SCOPE[self.access], code_challenge_method="S256")
            response = dict(code=self.code, state=self.state, iss=self.issuer)
            if self.case == "wrong-state":
                response["state"] += "other"
            if self.case in ("issuer-different", "mix-up"):
                response["iss"] += "/"
            if self.case in ("issuer-absent", "issuer-optional"):
                response.pop("iss")
            if self.case == "cancel":
                response.pop("code")
                response.update(error="access_denied", error_description=self.code)
            suffix = "&state=" + self.state if self.case == "duplicate-state" else ""
            return 302, [("Location", redirect + "?" + urlencode(response) + suffix)], b""
        assert request.command == "POST" and request.path == "/tenant/token"
        assert request.headers.get_content_type() == "application/x-www-form-urlencoded"
        assert closed(self.callback)
        self.routes.append("token")
        form = unique(data.decode())
        self.verifier = form.pop("code_verifier")
        expected = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode("ascii")).digest()).rstrip(b"=")
        assert self.proof == expected.decode("ascii") and 43 <= len(self.verifier) <= 128
        assert form == dict(self.public, code=self.code, grant_type="authorization_code")
        if self.case == "token-redirect":
            return 307, [("Location", self.resource)], {}
        if self.case == "token-denied":
            return 400, [], dict(error="invalid_grant", error_description=self.code)
        response = dict(token_type="Bearer", access_token=self.bearers[self.access], expires_in=300,
                        scope=SCOPE[self.access], refresh_token=self.unused)
        changes = {"scope-drift": dict(scope=SCOPE["both"]), "token-kind": dict(token_type="other"),
                   "expired": dict(expires_in=0), "opaque": dict(access_token=self.static)}
        return 200, [], dict(response, **changes.get(self.case, {}))

    def run(self, case, *, access="evidence", revision=MODERN, reject=False, query=False):
        self.case, self.access = case, access
        self.routes, self.calls = [], []
        self.callback = None
        self.verifier = self.state = None
        self.session = secrets.token_hex(16)
        self.code, self.unused, self.static = (secrets.token_hex(32) for _ in range(3))
        command = [sys.executable, "-I", "-B", "-c", BROWSER, str(self.issuer_port), self.tools / "mcp-oauth-client.py",
                   "--endpoint", self.resource, "--issuer", self.issuer, "--client-id", CLIENT_ID, "--stdio-protocol", revision,
                   "--ca-file", "resource/ca.pem", "--issuer-ca-file", "issuer/ca.pem"]
        if access != "evidence":
            command.extend(["--access", access])
        if case == "issuer-ca":
            command[-1] = "resource/ca.pem"
        if case == "resource-ca":
            command[-3] = "issuer/ca.pem"
        if case == "http":
            command[command.index("--endpoint") + 1] = self.resource.replace("https:", "http:")
        if case == "slash":
            command[command.index("--endpoint") + 1] = self.resource[:-1]
        messages = []
        if revision == LEGACY:
            messages.extend([dict(jsonrpc="2.0", id=0, method="initialize", params=dict(protocolVersion=LEGACY)),
                             dict(jsonrpc="2.0", method="notifications/initialized", params={})])
        if case == "form":
            args = dict(name="timeline.query", arguments={"operation_id": "1" * 32, "limit": "ask"})
            messages.append(request(0, "tools/call", revision, **args))
            messages.append(request(1, "tools/call", revision, **args,
                                    inputResponses={"window": {"action": "accept", "content": {"limit": 7}}}))
            for row in messages:
                row["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = {"elicitation": {"form": {}}}
        elif query:
            messages.append(request(1, "tools/call", revision, name="timeline.query",
                                    arguments={"operation_id": "1" * 32, "limit": "1"}))
        messages.extend([request(2, "tools/list", revision), request(3, "resources/read", revision, uri="kn://capabilities")])
        if case == "task":
            # Alternate session, per-request and session calls on one authenticated adapter.
            poll = request(4, "tasks/get", revision, taskId="1" * 32)
            poll["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = {
                "extensions": {"io.modelcontextprotocol/tasks": {}}}
            messages.insert(-1, poll)
        if case == "form-echo":
            messages[-1]["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = {"elicitation": {}}
        env = dict(os.environ, SSLKEYLOGFILE=str(self.root / "keylog"), KNLIVEDBG_TOKEN=self.static)
        proc = subprocess.run(command, cwd=self.root, input=encode(messages), capture_output=True, env=env, timeout=55)
        assert not self.failed, (case, self.failed)
        assert not (self.root / "keylog").exists(), case
        assert self.callback is None or closed(self.callback), case
        for value in [self.static, self.code, self.unused, self.verifier, self.state, *self.bearers.values()]:
            if value:
                assert value.encode() not in proc.stdout + proc.stderr, case
        if reject:
            assert proc.returncode == 2 and not proc.stdout and not self.calls, (case, proc.returncode)
            assert proc.stderr.strip() == b"OAuth sign-in failed. Check HTTPS trust, registration, consent and requested scopes."
            return
        assert proc.returncode == 0 and not proc.stderr, (case, proc.returncode)
        path = ["probe", PATH]
        if case == "root":
            path.append(ROOT)
        discovery = DISCOVERY[:{"oidc": 2, "appended": 3}.get(case, 1)]
        assert self.routes == path + discovery + ["browser", "token"], case
        replies = [json.loads(entry) for entry in proc.stdout.splitlines()]
        assert [row["id"] for row in replies] == [m["id"] for m in messages if "id" in m]
        posted = ["initialize", "notifications/initialized"] + (["tools/call"] if query else [])
        if case != "unauthorized":
            posted.extend(("tools/list", "resources/read"))
        if case == "task":
            posted.insert(-1, "tasks/get")
            task = replies.pop(-2)["result"]
            assert task["status"] == "completed" and task["result"]["isError"] is True
            receipt = task["result"]["_meta"]["knlivedbg/operation"]
            assert receipt["operation_id"] == task["taskId"] == "1" * 32
            assert receipt["state"] == "unknown_outcome" and receipt["automatic_retry"] is False
        assert self.calls == posted, (case, self.calls)
        if case == "form":
            assert replies[0]["result"]["resultType"] == "input_required"
            assert replies[0]["result"]["inputRequests"]["window"]["method"] == "elicitation/create"
        if query:
            result = next(row for row in replies if row["id"] == 1)
            if case in ("unauthorized", "forbidden"):
                assert result["error"]["code"] == -32000
                assert ("ended" if case == "unauthorized" else "denied") in result["error"]["message"]
            elif case == "query-redirect":
                assert "error" in result
            else:
                receipt = result["result"]["_meta"]["knlivedbg/operation"]
                assert receipt["state"] == "unknown_outcome" and receipt["automatic_retry"] is False
        if case == "unauthorized":
            assert all("error" in row for row in replies[-2:])
            return
        if case in ("echo", "form-echo"):
            assert replies[-1]["error"] == {"code": -32000, "message":
                                            "Sensitive response withheld. Restart this client to sign in again."}
            return
        catalog, resource = (r["result"] for r in replies[-2:])
        if revision == MODERN:
            assert catalog["resultType"] == resource["resultType"] == "complete"
        assert catalog["tools"] == self.catalog[access]["tools"]["tools"]
        assert json.loads(resource["contents"][0]["text"]) == self.catalog[access]


def request(identity, method, revision, **params):
    if revision == MODERN:
        params["_meta"] = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {}}
    return dict(jsonrpc="2.0", method=method, id=identity, params=params)


def encode(batch):
    return b"".join(json.dumps(row).encode("ascii") + b"\n" for row in batch)


def local_checks(tools):
    api = runpy.run_path(str(tools / "mcp-oauth-client.py"))
    issuer = "https://issuer.example/tenant"
    host = "127.0.0.1:50001"
    raw = f"GET /oauth/callback?code=example&state=expected&iss={issuer} HTTP/1.1\r\nHost: {host}"
    assert api["callback_code"](raw.encode(), host, "expected", issuer, True) == "example"
    for invalid in (raw.replace("GET ", "POST "), raw.replace("callback?", "other?"), raw + "\r\nHost: " + host,
                    raw.replace("50001", "50002"), raw.replace("example&", "example&code=other&"),
                    raw.replace("expected", "%ZZ"), raw + "\r\nTransfer-Encoding: chunked"):
        try:
            api["callback_code"](invalid.encode(), host, "expected", issuer, True)
        except ValueError:
            continue
        raise AssertionError("invalid callback accepted")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        try:
            api["receive_code"](sock, "expected", issuer, True, timeout=0.05)
        except TimeoutError:
            pass
        else:
            raise AssertionError("callback timeout did not terminate")
    obj = api["OAuthClient"].__new__(api["OAuthClient"])
    obj._install_access("unused", 0)
    try:
        _ = obj.authorization
    except api["wire"]["AccessFailure"]:
        assert obj.token is None
    else:
        raise AssertionError("expired token remained usable")
    print("Bounded callback, invalid host, framing, duplicate parameters and local expiration passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True, help="controller with the native OAuth fixture")
    parser.add_argument("--tools", type=Path, default=HERE, help="directory containing the client and transport under test")
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl")
    tools = args.tools.resolve(strict=True)
    local_checks(tools)
    with tempfile.TemporaryDirectory(prefix="kn-oauth-client-") as folder:
        root = Path(folder)
        f = Fixture(root, args.exe.resolve(strict=True), args.openssl, tools)
        with serve(root, "resource", f) as resource, serve(root, "issuer", f) as issuer:
            f.provision(issuer, resource)
            f.run("normal")
            f.run("root", revision=LEGACY, access="both", query=True)
            f.run("oidc", access="operations")
            f.run("appended", access="both", query=True)
            f.run("issuer-optional")
            print("Native signed catalogs over two HTTPS origins, both stdio revisions and all discovery routes passed", flush=True)
            f.run("form", access="both", query=True)
            f.run("form-echo")
            print("Form submitted once with the numeric limit, nested bearer echo withheld", flush=True)
            f.run("task", access="both")
            print("OAuth task poll kept the session separate and preserved the nested uncertain outcome", flush=True)
            before_sign_in = ("http", "slash", "resource-ca", "issuer-ca", "probe-redirect", "foreign-challenge",
                              "duplicate-challenge", "resource-redirect", "wrong-resource", "wrong-issuer", "no-scope",
                              "issuer-substitution", "missing-pkce", "implicit-basic", "foreign-token", "foreign-browser",
                              "oversized", "invalid-json")
            for case in before_sign_in:
                f.run(case, reject=True)
                assert "browser" not in f.routes and "token" not in f.routes, case
            print(f"{len(before_sign_in)} configuration, TLS and discovery failures stopped before sign-in", flush=True)
            for case in ("wrong-state", "duplicate-state", "mix-up", "issuer-absent", "issuer-different", "cancel"):
                f.run(case, reject=True)
                assert f.routes[-1] == "browser" and "token" not in f.routes, case
            for case in ("token-redirect", "token-denied", "scope-drift", "expired", "opaque", "token-kind", "short-token"):
                f.run(case, reject=True)
                assert f.routes[-1] == "token" and f.routes.count("token") == 1, case
            print("Six callback denials and seven token failures without protected requests or credential output", flush=True)
            for revision in (LEGACY, MODERN):
                f.run("echo", revision=revision)
            print("Echoed bearer withheld from both stdio revisions", flush=True)
            for case in ("unauthorized", "forbidden", "query-redirect"):
                f.run(case, access="both", query=True)
            assert not f.failed
            print("No replay on 401, 403, redirect or unknown outcome; no session fallback to static bearer", flush=True)
        assert closed(resource) and closed(issuer)
    assert not root.exists()
    print("OAuth client fixtures, listeners and temporary keys removed")


if __name__ == "__main__":
    main()
