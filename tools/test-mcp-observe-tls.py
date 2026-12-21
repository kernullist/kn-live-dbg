"""Exercise the scoped HTTPS bridge and the product's HTTP.sys binding boundary on loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading


TOOLS = Path(__file__).resolve().parent
CLIENT = TOOLS / "mcp-observe-tls.py"
client_module = runpy.run_path(str(CLIENT))
fixture = runpy.run_path(str(TOOLS / "test-mcp-operation-recovery.py"))
ObserveClient = client_module["ObserveClient"]
VERSION = "2025-06-18"
NEXT = "kn://operations/next"


def rpc(method, params=None):
    return {"jsonrpc": "2.0", "id": 7, "method": method, "params": params or {}}


def certificates(directory, openssl):
    def run(*args):
        subprocess.run([openssl, *args], cwd=directory, capture_output=True, check=True)

    common = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    run("req", "-x509", *common, "-days", "1", "-subj", "/CN=fixture CA", "-keyout", "ca.key", "-out", "ca.pem",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name, san in (("valid", "127.0.0.1"), ("other", "192.0.2.10")):
        run("req", "-new", *common, "-subj", "/CN=fixture.invalid", "-keyout", name + ".key", "-out", name + ".csr")
        ext = directory / (name + ".ext")
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                       f"extendedKeyUsage=serverAuth\nsubjectAltName=IP:{san}\n", encoding="ascii")
        run("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", str(ext), "-out", name + ".pem")


@contextmanager
def endpoint_fixture(directory, token, cert=None, responder=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = message["method"]
            observed = (self.path, method, self.headers.get("Authorization") == "Bearer " + token,
                        self.headers.get("Mcp-Session-Id"), self.headers.get_all("MCP-Protocol-Version", []),
                        message.get("params", {}))
            self.server.seen.append(observed)
            self.server.routes.append((self.headers.get_all("Mcp-Method", []), self.headers.get_all("Mcp-Name", [])))
            self.server.accepts.append(self.headers.get_all("Accept", []))
            if responder:
                status, reply = responder(message, observed) if observed[2] else (403, None)
            else:
                status = self.server.code if self.server.code != 200 else (202 if "id" not in message else 200)
                result = self.server.handshake if method == "initialize" else {"method": method}
                reply = {"id": message["id"], "jsonrpc": "2.0", "result": result} if "id" in message else None
            self.send_response(status)
            if hasattr(reply, "__next__"):
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    for frame in reply:
                        self.wfile.write(frame)
                        self.wfile.flush()
                except (OSError, ssl.SSLError):
                    pass
                finally:
                    reply.close()
                return
            if self.server.location:
                self.send_header("Location", self.server.location)
            if method == "initialize":
                self.send_header("Mcp-Session-Id", self.server.session)
            payload = json.dumps(reply).encode() if reply is not None else b""
            if method == "initialize" and self.server.duplicate:
                payload = payload.replace(b'"protocolVersion":', br'"protocol\u0056ersion":"2026-07-28","protocolVersion":')
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.seen, server.routes, server.code, server.location, server.session = [], [], 200, "", secrets.token_hex(16)
        server.accepts = []
        server.handshake, server.duplicate = {"protocolVersion": VERSION}, False
        server.url = f"{'https' if cert else 'http'}://127.0.0.1:{server.server_port}/mcp"
        if cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(directory / (cert + ".pem"), directory / (cert + ".key"))
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def negotiation(trusted, client):
    original = trusted.handshake
    for result in ({}, None, [], {"protocolVersion": False}, {"protocolVersion": "2026-07-28"}, original):
        trusted.handshake, trusted.duplicate = original, False
        assert "result" in client.request(rpc("initialize", {"protocolVersion": "2025-03-26"}))
        assert trusted.seen[-1][3:5] == (None, []) and trusted.seen[-1][5]["protocolVersion"] == "2025-03-26"
        assert client.session == trusted.session
        trusted.handshake, trusted.duplicate = result, result is original
        before = len(trusted.seen)
        failure = client.request(rpc("initialize"))
        assert "error" in failure and client.session is None, "unnegotiated session accepted"
        assert "error" in client.request(rpc("resources/read", {"uri": NEXT}))
        assert len(trusted.seen) == before + 1 and trusted.seen[-1][3:5] == (None, [])
    trusted.handshake, trusted.duplicate = original, False
    before = len(trusted.seen)
    for params in ({"clientInfo": {}}, {"protocolVersion": None}, {"protocolVersion": 1},
                   {"protocolVersion": "2025-02-29"}, {"protocolVersion": "2025-6-8"},
                   {"protocolVersion": VERSION, "_meta": {"io.modelcontextprotocol/clientCapabilities": {}}}):
        assert "error" in client.request(rpc("initialize", params)) and client.session is None
    assert len(trusted.seen) == before
    assert "result" in client.request(rpc("initialize"))
    assert trusted.seen[-1][5]["protocolVersion"] == VERSION
    for params in ({"protocolVersion": VERSION}, {"_meta": 1},
                   {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}},
                   {"_meta": {"io.modelcontextprotocol/clientInfo": {}}}):
        assert "error" in client.request(rpc("ping", params))
    assert len(trusted.seen) == before + 1
    assert "result" in client.request(rpc("ping", {"_meta": {"progressToken": 1}}))
    assert trusted.seen[-1][3:5] == (trusted.session, [VERSION])
    print("HTTPS version negotiation, failed reinitialization and incompatible framing checked", flush=True)


def exercise_client(directory, openssl):
    certificates(directory, openssl)
    token, ca = secrets.token_hex(32), directory / "ca.pem"
    with (endpoint_fixture(directory, token, "valid") as trusted, endpoint_fixture(directory, token, "valid") as other_trusted,
          endpoint_fixture(directory, token, "other") as wrong_name, endpoint_fixture(directory, token) as plaintext):
        for url in (plaintext.url, trusted.url.replace("127.0.0.1", "127.1"), trusted.url + "?x=1",
                    trusted.url + "#x", trusted.url.replace("127.0.0.1", "user@127.0.0.1"),
                    trusted.url.replace("127.0.0.1", "0.0.0.0"), trusted.url.replace("127.0.0.1", "127.0.0.1%00")):
            try:
                ObserveClient(url, token, ca)
            except ValueError:
                continue
            raise AssertionError("invalid authority accepted")
        assert "error" in ObserveClient(trusted.url, token).request(rpc("initialize"))
        assert "error" in ObserveClient(wrong_name.url, token, ca).request(rpc("initialize"))
        assert not trusted.seen and not wrong_name.seen
        client = ObserveClient(trusted.url, token, ca)
        for status in (301, 302, 303, 307, 308):
            for destination in (plaintext.url, other_trusted.url):
                trusted.code, trusted.location = status, destination
                assert "error" in client.request(rpc("initialize")) and client.session is None
        assert len(trusted.seen) == 10 and not plaintext.seen and not other_trusted.seen
        trusted.code, trusted.location = 200, ""
        negotiation(trusted, client)
        notification = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        messages = [rpc("initialize"), notification, rpc("resources/read", {"uri": "kn://capabilities"}),
                    rpc("resources/read", {"uri": NEXT}),
                    rpc("tools/call", {"name": "timeline.query"}), rpc("tools/call", {"name": "operations.get"}),
                    rpc("tools/call", {"name": "fixture.unlisted"}), rpc("resources/read", {"uri": "kn://private"}),
                    rpc("resources/read", {"uri": NEXT + "/extra"})]
        data = "".join(json.dumps(m) + "\n" for m in messages).encode()
        data += br'{"jsonrpc":"2.0","id":8,"method":"ping","method":"initialize"}' + b"\n"
        env = dict(os.environ, KNLIVEDBG_TOKEN=token, KNLIVEDBG_TLS_CA=str(ca), HTTPS_PROXY=plaintext.url, NO_PROXY="",
                   PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"], SSLKEYLOGFILE=str(directory / "keylog"))
        bridge = TOOLS / "mcp-bridge.ps1"
        ps = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", bridge]
        descriptor = directory / "endpoint.json"
        exact = trusted.url + "/"
        fields = {"transport": "https", "url": exact, "remote_url": "", "client_url": exact, "bind": "127.0.0.1",
                  "port": trusted.server_port, "write": False, "token_source": "principal"}
        descriptor.write_text(json.dumps(fields), encoding="utf-8")
        for command in ([sys.executable, "-I", "-B", CLIENT, "--endpoint", trusted.url],
                        [*ps, "-TlsEndpoint", trusted.url], [*ps, "-EndpointPath", descriptor, "-PreferRemote"]):
            trusted.seen.clear()
            run = subprocess.run(command, input=data, capture_output=True, env=env, timeout=30)
            assert run.returncode == 0, "stdio bridge failed to start"
            replies = [json.loads(line) for line in run.stdout.splitlines()]
            assert ["error" in reply for reply in replies] == [False] * 5 + [True] * 4
            assert replies[-1]["error"]["code"] == -32700
            assert len(trusted.seen) == 6 and all(s[0] == "/mcp/" and s[2] for s in trusted.seen)
            assert [s[3] for s in trusted.seen] == [None] + [trusted.session] * 5
            assert [s[4] for s in trusted.seen] == [[]] + [[VERSION]] * 5
            assert trusted.seen[0][5]["protocolVersion"] == VERSION
            assert trusted.seen[3][5] == {"uri": NEXT}
            assert token.encode() not in run.stdout + run.stderr
        for changed in ({"transport": "http"}, {"transport": ""}, {"url": plaintext.url}, {"client_url": plaintext.url},
                        {"remote_url": plaintext.url}, {"token_source": "password"}, {"write": True}):
            descriptor.write_text(json.dumps(dict(fields, **changed)), encoding="utf-8")
            run = subprocess.run([*ps, "-EndpointPath", descriptor, "-PrintEndpoint"], capture_output=True, env=env, timeout=15)
            assert run.returncode != 0 and token.encode() not in run.stdout + run.stderr
        assert not (directory / "keylog").exists() and not plaintext.seen and not wrong_name.seen and not other_trusted.seen
    print("verified TLS stdio session and retained reads; untrusted CA, wrong IP, ten redirects and off-scope requests denied")


def retained_query(server, client):
    with ThreadPoolExecutor(1) as pool:
        query = pool.submit(client.request, rpc("tools/call", {"name": "timeline.query", "arguments": {}}))
        phase, identity = server.cmd("queued").split()
        assert phase == "queued" and server.cmd("dispatch") == "dispatched " + identity
        assert server.cmd("return") == "returned"
        result = query.result(timeout=45)["result"]
        assert not result["isError"]
        return identity, result


def lookup_message(identity):
    return rpc("tools/call", {"name": "operations.get", "arguments": {"operation_id": identity}})


def exercise_product(exe, directory, native_port, ca):
    recovery = subprocess.run([exe, "--self-test", "mcp-journal-transport-fixture", directory],
                              input=secrets.token_urlsafe(32) + "\n", text=True, capture_output=True, timeout=30)
    assert recovery.returncode == 0 and "transport journal isolation and recovery passed" in recovery.stdout
    print("native TLS and loopback journals recovered source and target receipts only in their original transport")
    token, other, reader_token = (secrets.token_hex(32) for _ in range(3))
    fingerprints = [hashlib.sha256(key.encode()).hexdigest() for key in (token, other, reader_token)]
    password = secrets.token_urlsafe(32)
    grants = list(zip(fingerprints, ["alpha", "beta", "alpha"]))
    access = [(fingerprints[0], "both"), (fingerprints[2], "evidence")]
    root = directory / "journal"
    server = fixture["Listener"](exe, root, password, grants=grants, access=access, tls=True, port=native_port)
    try:
        marker = server.lines.get(timeout=30)
        if native_port is None:
            assert marker.startswith("unavailable: exact HTTP.sys SSL certificate binding unavailable"), marker
            assert server.proc.wait(timeout=15) == 1 and not (directory / "journal").exists()
            print("product refused an unprovisioned HTTPS port before journal creation; no listener survived")
            return
        assert marker == "ready", marker
        url = f"https://127.0.0.1:{native_port}/mcp"
        alice, bob, reader = (ObserveClient(url, key, ca) for key in (token, other, reader_token))
        for client in (alice, bob, reader):
            assert "result" in client.request(rpc("initialize"))
        assert len({alice.session, bob.session, reader.session}) == 3
        assert "error" in ObserveClient(url, secrets.token_hex(32), ca).request(rpc("initialize"))
        clear = http.client.HTTPConnection("127.0.0.1", native_port, timeout=5)
        try:
            clear.request("POST", "/mcp/", json.dumps(rpc("initialize")), {"Content-Type": "application/json"})
            assert clear.getresponse().status >= 400
        except (OSError, http.client.HTTPException):
            pass
        finally:
            clear.close()
        caps = alice.request(rpc("resources/read", {"uri": "kn://capabilities"}))
        policy = json.loads(caps["result"]["contents"][0]["text"])
        assert policy["transport"] == "https" and policy["evidence_source"] == "alpha" and policy["observe_access"] == "both"
        for extra in ({"Origin": "https://127.0.0.1"}, {"Host": "example.invalid"}):
            conn = http.client.HTTPSConnection("127.0.0.1", native_port, context=alice.context, timeout=5)
            try:
                conn.request("POST", "/mcp/", b"{}", dict(extra, Authorization="Bearer " + token))
                assert conn.getresponse().status in (400, 403, 404)
            finally:
                conn.close()
        identity, result = retained_query(server, alice)
        assert result["_meta"]["knlivedbg/operation"]["operation_id"] == identity
        lookup = lookup_message(identity)
        receipt = alice.request(lookup)["result"]["structuredContent"]
        assert receipt["state"] == "succeeded" and receipt["journal"]["approved_scope"] == "https_observe_source"
        assert bob.request(lookup)["result"]["structuredContent"]["state"] == "not_retained"
        reader_id, evidence = retained_query(server, reader)
        assert evidence["structuredContent"]["schema"] == "kn.mcp_source_timeline.v1"
        assert "_meta" not in evidence and reader_id not in json.dumps(evidence) and reader_id != identity
        reader_lookup = lookup_message(reader_id)
        denied = reader.request(reader_lookup)["result"]
        assert denied["isError"] and denied["structuredContent"]["status"] == "blocked_by_policy"
        assert "_meta" not in denied and reader_id not in json.dumps(denied)
        print("verified native HTTP.sys TLS, scoped evidence, receipt isolation and Host/Origin rejection")
    finally:
        server.close()
    restarted = fixture["Listener"](exe, root, password, grants=grants,
                                    access=[(fingerprints[0], "both"), (fingerprints[2], "operations")],
                                    tls=True, port=native_port)
    try:
        assert restarted.lines.get(timeout=30) == "ready"
        for key, expected in ((token, "succeeded"), (other, "not_retained")):
            client = ObserveClient(url, key, ca)
            assert "result" in client.request(rpc("initialize"))
            receipt = client.request(lookup)["result"]["structuredContent"]
            assert receipt["state"] == expected
            if key == token:
                assert receipt["journal"]["recovered"] and receipt["journal"]["approved_scope"] == "https_observe_source"
        print("native TLS restart recovered the original principal's receipt")
        receipts = ObserveClient(url, reader_token, ca)
        assert "result" in receipts.request(rpc("initialize"))
        own = receipts.request(reader_lookup)["result"]["structuredContent"]
        assert own["state"] == "succeeded" and own["journal"]["recovered"] and own["journal"]["approved_access"] == "evidence"
        assert receipts.request(lookup)["result"]["structuredContent"]["state"] == "not_retained"
        blocked = receipts.request(rpc("tools/call", {"name": "timeline.query", "arguments": {}}))["result"]
        assert blocked["isError"] and blocked["structuredContent"]["status"] == "blocked_by_policy"
        print("verified HTTPS evidence-only query, operations-only recovery by its owner, and same-source receipt isolation")
    finally:
        restarted.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    parser.add_argument("--native-port", type=int, help="pre-provisioned loopback HTTP.sys HTTPS port")
    parser.add_argument("--ca-file", help="CA for the pre-provisioned native listener")
    args = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled")
    if not args.openssl:
        parser.error("supply --openssl to generate the temporary fixture certificates")
    with tempfile.TemporaryDirectory(prefix="kn-observe-tls-") as tmp:
        directory = Path(tmp)
        exercise_client(directory, args.openssl)
        exercise_product(args.exe.resolve(), directory, args.native_port, args.ca_file)


if __name__ == "__main__":
    main()
