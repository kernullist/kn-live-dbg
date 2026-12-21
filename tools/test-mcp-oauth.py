"""Check the OAuth protected resource with temporary signed tokens and loopback fixtures."""

import argparse
import base64
import hashlib
import http.client
import json
from pathlib import Path
import runpy
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

HERE = Path(__file__).resolve().parent
FIXTURE = runpy.run_path(str(HERE / "test-mcp-operation-recovery.py"))
HELPER = HERE / "mcp-oauth-principal.py"
ISSUER = "https://issuer.example/retained"
CLIENT = "synthetic-local-client"
SUBJECT = "synthetic-owner"
PATH = "/.well-known/oauth-protected-resource/mcp/"
SCOPE = "mcp:evidence mcp:operations"
QUERY, LOOKUP = "timeline.query", "operations.get"
NEXT = "kn://operations/next"
MANIFEST = "kn://capabilities"


def encoded(binary):
    return base64.urlsafe_b64encode(binary).rstrip(b"=")


def document(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


class Issuer:
    def __init__(self, root, openssl, port):
        self.resource = f"https://127.0.0.1:{port}/mcp/"
        self.port = port
        self.metadata = {"resource": self.resource, "authorization_servers": [ISSUER],
                         "scopes_supported": SCOPE.split(), "bearer_methods_supported": ["header"]}
        self.challenge = f'Bearer resource_metadata="https://127.0.0.1:{port}{PATH}"'
        self.key = root / "temporary.pem"
        self.openssl = openssl
        self.run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.key)
        modulus = self.run("rsa", "-in", self.key, "-modulus", "-noout").decode().strip().split("=")[1]
        self.n = encoded(bytes.fromhex(modulus)).decode()
        self.oauth = (ISSUER, self.n)
        self.grants = [(self.principal(name), src) for name, src in
                       [(SUBJECT, "alpha"), ("synthetic-reader", "beta"), ("synthetic-auditor", "alpha")]]
        self.access = [(self.grants[1][0], "evidence"), (self.grants[2][0], "operations")]
        now = int(time.time())
        self.claims = dict(iss=ISSUER, aud=self.resource, iat=now - 1, exp=now + 600,
                           sub=SUBJECT, client_id=CLIENT, scope=SCOPE, jti=secrets.token_hex(16))
        self.header = dict(alg="RS256", typ="at+jwt")
        self.tokens = []

    def run(self, *args, data=None):
        return subprocess.run([self.openssl, *args], input=data, capture_output=True, check=True, timeout=30).stdout

    def principal(self, name):
        expected = hashlib.sha256(f"kn.mcp_oauth.v1\n{ISSUER}\n{self.resource}\n{CLIENT}\n{name}".encode()).hexdigest()
        reply = subprocess.run([sys.executable, "-I", "-B", HELPER, ISSUER, self.resource],
                               input=document(dict(client_id=CLIENT, sub=name)), capture_output=True, timeout=20)
        assert reply.returncode == 0 and not reply.stderr and reply.stdout.decode().strip() == expected
        return expected

    def issue(self, header=None, raw=None, **changes):
        claims = dict(self.claims, **changes)
        body = document(claims) if raw is None else raw
        protected = encoded(document(self.header if header is None else header)) + b"." + encoded(body)
        signature = self.run("dgst", "-sha256", "-sign", self.key, data=protected)
        token = (protected + b"." + encoded(signature)).decode()
        self.tokens.append(token)
        return token

    def scope_error(self, scope):
        return self.challenge + f', error="insufficient_scope", scope="{scope}"'

    def check_private(self, body):
        for text in [CLIENT, SUBJECT, self.claims["jti"], self.n, *self.tokens]:
            assert text.encode() not in body, "authorization material escaped the fixture"


def offline(exe, issuer):
    grants = [arg for fp, src in issuer.grants for arg in ("--principal", fp, src)]
    access = [arg for fp, cap in issuer.access for arg in ("--principal-access", fp, cap)]
    base = [exe, "--self-test", "mcp-oauth-fixture", str(issuer.port)]
    flags = ["--oauth", *issuer.oauth]
    for bad in (flags, ["--tls"], ["--tls", *flags, *flags], ["--tls", *flags, "--allow-write"],
                ["--tls", "--oauth", ISSUER, "bad"], ["--tls", "--oauth", ISSUER, issuer.n + "="],
                ["--tls", *flags, "--bind", "0.0.0.0"], ["--tls", "--oauth", ISSUER, ""]):
        result = subprocess.run([*base, *bad, *grants], input=b"", capture_output=True, timeout=25)
        assert result.returncode == 2 and not result.stdout
    for bad in ("http://issuer.example", ISSUER + "?x", "https://name@issuer", ISSUER + "/..", "https://a:0"):
        result = subprocess.run([*base, "--tls", "--oauth", bad, issuer.n, *grants],
                                input=b"", capture_output=True, timeout=25)
        assert result.returncode == 2 and not result.stdout
    for ip in ("0.0.0.1", "127.0.0.2", "255.255.255.255"):
        result = subprocess.run([sys.executable, "-I", "-B", HELPER, ISSUER, f"https://{ip}:51766/mcp/"],
                                input=b'{"client_id":"c","sub":"s"}', capture_output=True, timeout=15)
        assert result.returncode == 2 and not result.stdout
        result = subprocess.run([*base, "--tls", *flags, *grants, "--bind", ip],
                                input=b"", capture_output=True, timeout=25)
        assert result.returncode == 2 and not result.stdout
    for url, subject in ((issuer.resource, b'{"client_id":"c","sub":"x","sub":"y"}'),
                         (issuer.resource, b'{"client_id":"c","sub":"x\\ny"}'),
                         (issuer.resource[:-1], b'{"client_id":"c","sub":"x"}')):
        result = subprocess.run([sys.executable, "-I", "-B", HELPER, ISSUER, url],
                                input=subject, capture_output=True, timeout=15)
        assert result.returncode == 2 and not result.stdout

    requests, expected = [], []

    def check(token, status, value, method="tools/list", params=None, prefix="Bearer "):
        auth = prefix + token if token else ""
        requests.append(document(dict(authorization=auth, method=method, params=params or {})))
        expected.append((status, value))

    both = issuer.issue()
    read = issuer.issue(scope="mcp:evidence", jti=secrets.token_hex(16))
    audit = issuer.issue(scope="mcp:operations", jti=secrets.token_hex(16))
    check(both, 200, "both")
    check(issuer.issue(header=dict(issuer.header, typ="application/at+jwt", kid="fixture-key"),
                       aud=[issuer.resource], nbf=int(time.time()) - 1), 200, "both", prefix="bEaReR ")
    check(read, 200, "evidence", "tools/call", {"name": QUERY})
    check(audit, 200, "operations", "tools/call", {"name": LOOKUP})
    check(issuer.issue(sub="synthetic-reader"), 200, "evidence-beta")
    check(issuer.issue(sub="synthetic-auditor"), 200, "operations")
    check(issuer.issue(scope="other mcp:evidence"), 200, "evidence")
    check(issuer.issue(jti=secrets.token_hex(16)), 200, "both")
    check("", 401, issuer.challenge)
    invalid = issuer.challenge + ', error="invalid_token"'
    check(both, 401, invalid, prefix="Basic ")
    check(secrets.token_hex(32), 401, invalid)
    check(both + "=", 401, invalid)
    check("x" * 8193, 401, invalid)
    for wrong in (dict(iss=ISSUER + "/other"), dict(aud=issuer.resource[:-1]), dict(aud=issuer.resource.replace("https:", "http:")),
                  dict(aud=[issuer.resource, ISSUER]), dict(cnf={}), dict(iat=int(time.time()) + 500),
                  dict(nbf=int(time.time()) + 500), dict(exp=1), dict(exp="3000000000"), dict(exp=False),
                  dict(scope=[]), dict(scope="mcp:evidence  mcp:operations"), dict(scope="mcp:evidence\n"),
                  dict(sub="a\nb"), dict(client_id=""), dict(jti=None)):
        check(issuer.issue(**wrong), 401, invalid)
    for field in ("aud", "iss", "exp", "iat", "client_id", "sub", "jti"):
        check(issuer.issue(raw=document({k: v for k, v in issuer.claims.items() if k != field})), 401, invalid)
    check(issuer.issue(raw=document(issuer.claims)[:-1] + b',"\\u0073ub":"other"}'), 401, invalid)
    check(issuer.issue(raw=document(issuer.claims)[:-1] + b',"other":"\xff"}'), 401, invalid)
    for header in (dict(alg="RS256", typ="JWT"), dict(alg="RS256"), dict(issuer.header, crit=["future"]),
                   dict(issuer.header, alg="PS256"), dict(issuer.header, kid=42)):
        check(issuer.issue(header=header), 401, invalid)
    check(issuer.issue(client_id="synthetic-other-client"), 403, issuer.challenge)
    check(issuer.issue(sub="synthetic-other-subject"), 403, issuer.challenge)
    empty = issuer.issue(scope="unrelated")
    check(empty, 403, issuer.scope_error("mcp:evidence"))
    check(empty, 403, issuer.scope_error("mcp:operations"), "tools/call", {"name": LOOKUP})
    check(empty, 403, issuer.scope_error(SCOPE), "resources/read", {"uri": NEXT})
    check(issuer.issue(sub="synthetic-reader", scope="unrelated"), 403, issuer.challenge, "tools/call", {"name": LOOKUP})
    check(issuer.issue(raw=document({k: v for k, v in issuer.claims.items() if k != "scope"})),
          403, issuer.scope_error("mcp:evidence"))
    check(read, 403, issuer.scope_error("mcp:operations"), "tools/call", {"name": LOOKUP})
    check(audit, 403, issuer.scope_error("mcp:evidence"), "tools/call", {"name": QUERY})
    check(read, 403, issuer.scope_error(SCOPE), "resources/read", {"uri": NEXT})
    check(audit, 403, issuer.scope_error(SCOPE), "tools/call", {"name": QUERY, "arguments": {"operation_id": "1" * 32}})
    check(issuer.issue(sub="synthetic-reader"), 403, issuer.challenge, "tools/call", {"name": LOOKUP})
    check(issuer.issue(sub="synthetic-auditor"), 403, issuer.challenge, "tools/call", {"name": QUERY})
    check(issuer.issue(sub="synthetic-auditor", scope="mcp:evidence"), 403, issuer.scope_error("mcp:operations"))
    for method in ("tasks/get", "tasks/update", "tasks/cancel", "subscriptions/listen"):
        params = {"taskId": "1" * 32}
        if method == "tasks/update":
            params["inputResponses"] = {}
        elif method == "subscriptions/listen":
            params = {"notifications": {"taskIds": ["1" * 32]}}
        check(both, 200, "both", method, params)
        for token in (audit, read, empty):
            check(token, 403, issuer.scope_error(SCOPE), method, params)
        for subject in ("synthetic-reader", "synthetic-auditor"):
            check(issuer.issue(sub=subject), 403, issuer.challenge, method, params)
    check(issuer.issue(), 200, "both")

    result = subprocess.run([*base, "--tls", *flags, *grants, *access], input=b"\n".join(requests) + b"\n",
                            capture_output=True, timeout=45)
    issuer.check_private(result.stdout + result.stderr)
    assert result.returncode == 0 and not result.stderr, result.returncode
    replies = [json.loads(row) for row in result.stdout.splitlines()]
    assert replies.pop(0) == issuer.metadata and len(replies) == len(expected)
    for index, (reply, (status, value)) in enumerate(zip(replies, expected)):
        if status != 200:
            assert reply == dict(status=status, challenge=value), (index, status, reply.get("status"))
            continue
        assert reply.get("id") == 1 and reply["result"]["resultType"] == "complete", index
        content, = reply["result"]["contents"]
        assert content["uri"] == MANIFEST and content["mimeType"] == "application/json"
        caps = json.loads(content["text"])
        grant, _, source = value.partition("-")
        assert caps["observe_access"] == grant and caps["transport"] == "https" and caps["writeEnabled"] is False
        assert caps.get("evidence_source") == (None if grant == "operations" else source or "alpha")
        assert ("observe_budget" in caps) == (grant != "operations")
        if grant != "operations":
            assert caps["observe_budget"]["admitted_calls"] == dict(limit=64, used=0, remaining=64)
        tools = {"both": {QUERY, LOOKUP}, "evidence": {QUERY}, "operations": {LOOKUP}}[grant]
        assert {t["name"] for t in caps["tools"]["tools"]} == tools
    print(f"native OAuth verifier and catalog passed {len(expected)} synthetic cases with exact challenges and private outputs")

    # Independent signing key with otherwise matching issuer and subject.
    with tempfile.TemporaryDirectory(dir=issuer.key.parent) as other:
        other_key = Issuer(Path(other), issuer.openssl, issuer.port)
        token = other_key.issue()
        row = document(dict(authorization="Bearer " + token, method="tools/list", params={}))
        result = subprocess.run([*base, "--tls", *flags, *grants], input=row + b"\n", capture_output=True, timeout=20)
        assert result.returncode == 0 and not result.stderr
        assert json.loads(result.stdout.splitlines()[1]) == dict(status=401, challenge=invalid)
        other_key.check_private(result.stdout)
    print("issuer pin, listener option validation and principal helper passed")


def product(exe, root, issuer, provisioned, ca):
    """Never install or change a certificate, HTTP.sys binding, URL ACL or trusted CA."""
    journal = root / "journal"
    password = secrets.token_urlsafe(32)
    server = FIXTURE["Listener"](exe, journal, password, grants=issuer.grants, access=issuer.access,
                                 tls=True, port=issuer.port, oauth=issuer.oauth)
    try:
        marker = server.lines.get(timeout=30)
        if not provisioned:
            assert marker.startswith("unavailable: exact HTTP.sys SSL certificate binding unavailable"), marker
            assert server.proc.wait(timeout=15) == 1 and not journal.exists()
            print("native OAuth listener refused unprovisioned TLS before journal creation")
            return
        assert marker == "ready", marker
        ctx = ssl.create_default_context(cafile=ca)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        def request(method=None, params=None, token=None, status=200, challenge=None, session=None, legacy=False):
            conn = http.client.HTTPSConnection("127.0.0.1", issuer.port, context=ctx, timeout=50)
            try:
                headers = {"Accept": "application/json", "Content-Type": "application/json"}
                if token:
                    headers["Authorization"] = "Bearer " + token
                if method:
                    params = dict(params or {})
                    if not legacy:
                        revision = "2026-07-28"
                        headers.update({"MCP-Protocol-Version": revision, "Mcp-Method": method})
                        if "uri" in params or "name" in params:
                            headers["Mcp-Name"] = params.get("uri") or params["name"]
                        params["_meta"] = {"io.modelcontextprotocol/protocolVersion": revision,
                                           "io.modelcontextprotocol/clientCapabilities": {}}
                    if session:
                        headers["Mcp-Session-Id"] = session
                    body = document(dict(jsonrpc="2.0", id=1, method=method, params=params))
                    conn.request("POST", "/mcp/", body, headers)
                else:
                    conn.request("GET", PATH, headers=headers)
                response = conn.getresponse()
                body = response.read()
                assert response.status == status, (method, response.status)
                assert response.getheader("WWW-Authenticate") == challenge
                assert response.getheader("Cache-Control") == "no-store"
                issuer.check_private(body)
                if status != 200:
                    assert not body
                    return
                if not method:
                    return json.loads(body)
                reply = json.loads(body)["result"]
                if method == "initialize":
                    return response.getheader("Mcp-Session-Id")
                if not legacy:
                    assert reply["resultType"] == "complete"
                return reply
            finally:
                conn.close()

        assert request() == issuer.metadata
        request("tools/list", status=401, challenge=issuer.challenge)
        invalid = issuer.challenge + ', error="invalid_token"'
        request("tools/list", token=issuer.issue(exp=1), status=401, challenge=invalid)
        request("tools/list", token=password, status=401, challenge=invalid)
        read = issuer.issue(scope="mcp:evidence")
        audit = issuer.issue(scope="mcp:operations", jti=secrets.token_hex(16))
        both = issuer.issue(jti=secrets.token_hex(16))
        session = request("initialize", token=both, legacy=True)
        assert session and [t["name"] for t in request("tools/list", token=read, legacy=True, session=session)["tools"]] == [QUERY]
        assert [t["name"] for t in request("tools/list", token=audit)["tools"]] == [LOOKUP]
        request("resources/read", {"uri": NEXT}, read, status=403, challenge=issuer.scope_error(SCOPE))
        item = request("resources/read", {"uri": NEXT}, both)
        operation = json.loads(item["contents"][0]["text"])["operation_id"]
        reserved = dict(name=QUERY, arguments=dict(operation_id=operation, limit="1"))
        request("tools/call", reserved, read, status=403, challenge=issuer.scope_error(SCOPE))
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(request, "tools/call", reserved, both)
            assert server.cmd("queued") == "queued " + operation
            assert server.cmd("dispatch") == "dispatched " + operation
            assert server.cmd("return") == "returned"
            assert future.result(timeout=50)["isError"] is False
        lookup = dict(name=LOOKUP, arguments=dict(operation_id=operation))
        request("tools/call", lookup, read, status=403, challenge=issuer.scope_error("mcp:operations"))
        assert request("tools/call", lookup, audit)["structuredContent"]["state"] == "succeeded"
        other = issuer.issue(sub="synthetic-auditor")
        assert request("tools/call", lookup, other)["structuredContent"]["state"] == "not_retained"
        caps = request("resources/read", {"uri": MANIFEST}, read)
        assert json.loads(caps["contents"][0]["text"])["observe_budget"]["admitted_calls"]["used"] == 1
        issuer.check_private((journal / "fixture-audit.jsonl").read_bytes())
        print("provisioned loopback OAuth discovery, challenges, renewal, receipt ownership and shared charge passed")
    finally:
        server.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    parser.add_argument("--native-port", type=int, help="pre-provisioned loopback HTTPS port with both URL prefixes")
    parser.add_argument("--ca-file", help="trusted CA file for the pre-provisioned listener")
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl for the temporary issuer")
    if args.native_port is not None and not 1 <= args.native_port <= 65535:
        parser.error("invalid --native-port")
    if args.ca_file and not args.native_port:
        parser.error("--ca-file requires --native-port")
    with tempfile.TemporaryDirectory(prefix="kn-mcp-oauth-") as folder:
        root = Path(folder)
        issuer = Issuer(root, args.openssl, args.native_port or FIXTURE["free_port"]())
        offline(args.exe.resolve(), issuer)
        product(args.exe.resolve(), root, issuer, bool(args.native_port), args.ca_file)
    assert not root.exists()


if __name__ == "__main__":
    main()
