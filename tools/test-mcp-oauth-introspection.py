"""Verify the optional issuer status check with temporary signed tokens and local fixtures."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import queue
import runpy
import secrets
import shutil
import subprocess
import tempfile
import threading
import time


HERE = Path(__file__).resolve().parent
J = runpy.run_path(str(HERE / "test-mcp-oauth-jwks.py"))
R = runpy.run_path(str(HERE / "test-mcp-oauth-revocation.py"))
O, A = J["O"], R["A"]
FLAG, URL = "--oauth-introspect", J["ISSUER"] + "/status"
PROMPT = dict(introspect=True)
OUTAGE = dict(status=503)
REVOKED = dict(active=False)
STOP = dict(active=False, final=False)


def fixed(exe, key):
    cmd = J["command"](exe, key)
    cmd[5:8] = ["--oauth", *key.oauth]
    return cmd


def invalid(key):
    return dict(status=401, challenge=key.challenge + ', error="invalid_token"')


def options(exe, key, root):
    base = J["command"](exe, key)
    targets = ["", "http://issuer.example/status", "https://other.example/status",
               "https://issuer.example:444/status", "https://issuer.example", URL + "?q", URL + "#status",
               URL + "/../status", URL + "%2fstatus", URL + "//status", "https://name@issuer.example/status",
               "https://issuer.example/MCP", "https://issuer.example/mcp/child",
               "https://issuer.example/.well-known/metadata", "https://issuer.example/.well-known",
               J["URL"], J["ISSUER"] + "/KEYS/"]
    for bad in targets:
        J["execute"]([*base, FLAG, bad], [], False)
    for cmd in [base[:5] + base[8:], base[:4] + base[5:], base[:8], base + [FLAG, URL], base + ["--allow-write"]]:
        J["execute"]([*cmd, FLAG, URL], [], False)
    J["execute"]([*base, FLAG], [], False)
    # Exercise listener credential validation before starting HTTP or creating a journal.
    cmd = [exe, "--self-test", "mcp-journal-fixture", "journal", *fixed(exe, key)[3:], FLAG, URL]
    password = secrets.token_hex(20)
    for value in ("", password, password[:15], password + " x", password + "=x", "x" * 2049):
        data = (password + "\n" + value + "\n").encode("ascii")
        run = subprocess.run(cmd, cwd=root, input=data, capture_output=True, timeout=15)
        assert run.returncode == 1 and not run.stderr and not (root / "journal").exists()
        assert password.encode() not in run.stdout and (not value or value.encode() not in run.stdout)
        assert b"introspection" in run.stdout
    print("Rejected 23 invalid configurations and six absent, shared or malformed credentials", flush=True)


def catalog(reply, access="both"):
    item, = reply["result"]["contents"]
    caps = json.loads(item["text"])
    assert item["uri"] == O["MANIFEST"] and caps["observe_access"] == access
    assert caps["transport"] == "https" and not caps["writeEnabled"]


def decisions(exe, key):
    token = key.issue()
    active = dict(key.claims, active=True)
    request = J["request"]
    rows, expected = [], []

    def check(bearer, response, status, **options):
        rows.append(O["document"](dict(request(bearer), **options)))
        if response is not None:
            rows.append(response if isinstance(response, bytes) else O["document"](response))
            expected.append(PROMPT)
        expected.append(status)

    # An invalid JWT, unknown principal or absent local scope never goes to the issuer.
    for bad in ["", "x.y.z", token[:-4] + ("A" if token[-4] != "A" else "B") + token[-3:], key.issue(exp=1), key.issue(aud=key.resource[:-1])]:
        check(bad, None, invalid(key))
    check(key.issue(sub="unregistered"), None, dict(status=403, challenge=key.challenge))
    check(key.issue(scope="unrelated"), None, dict(status=403, challenge=key.scope_error("mcp:evidence")))
    check(token, active, "both")
    check(token, REVOKED, invalid(key))
    check(token, dict(active, aud=[key.resource], scope="mcp:operations mcp:evidence", token_type="bearer"), "both")
    check(token, {k: v for k, v in active.items() if k != "iat"}, "both")
    read = dict(active, scope="other mcp:evidence")
    limited = key.issue(scope=read["scope"])
    check(limited, read, "evidence")
    check(limited, read, dict(status=403, challenge=key.scope_error("mcp:operations")),
          method="tools/call", params=dict(name="operations.get"))
    check(limited, dict(read, scope="mcp:evidence"), invalid(key))
    for field in ("iss", "aud", "sub", "jti", "client_id", "exp", "scope"):
        check(token, {k: v for k, v in active.items() if k != field}, invalid(key))
    for change in [dict(iss=URL), dict(aud=[key.resource, URL]), dict(sub="other"), dict(client_id="other"),
                   dict(jti="other"), dict(exp=active["exp"] - 1), dict(iat=active["iat"] - 1),
                   dict(nbf=active["exp"]), dict(token_type="DPoP"), dict(cnf={}), dict(scope="mcp:operations"),
                   dict(scope=active["scope"] + " other"), dict(scope=active["scope"] + " "), dict(scope=[])]:
        check(token, dict(active, **change), invalid(key))
    document = O["document"](active)
    check(token, document.ljust(16384), "both")
    for bad in (b"", b"{", b"[]", {}, dict(active="true"), dict(active=1), document.ljust(16385),
                document[:-1] + b',"\\u0061ctive":false}', document + b"{}"):
        check(token, bad, OUTAGE)
    check(token, active, "both")
    cmd = fixed(exe, key)
    cmd[5:5] = [FLAG, URL]
    result = subprocess.run(cmd, input=b"\n".join(rows) + b"\n", capture_output=True, timeout=45)
    key.check_private(result.stdout + result.stderr)
    assert not result.stderr and result.returncode == 0
    metadata, *replies = map(json.loads, result.stdout.splitlines())
    assert metadata == key.metadata and len(replies) == len(expected), (len(replies), len(expected))
    for i, (got, want) in enumerate(zip(replies, expected)):
        if isinstance(want, dict):
            assert got == want, i
        else:
            catalog(got, want)
    print(len(rows) - expected.count(PROMPT), "fixed-key decisions,", expected.count(PROMPT),
          "issuer checks including independent requests, bound claims, scopes, malformed and oversized replies", flush=True)


def lifetime(exe, key):
    proc = subprocess.Popen([*J["command"](exe, key), FLAG, URL], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    output = queue.Queue()

    def pump():
        for line in proc.stdout:
            output.put(line)
        output.put(b"")

    def read():
        line = output.get(timeout=15)
        key.check_private(line)
        assert line, "unexpected fixture exit"
        return json.loads(line)

    def send(row):
        proc.stdin.write((row if isinstance(row, bytes) else O["document"](row)) + b"\n")
        proc.stdin.flush()

    active = dict(key.claims, active=True)
    token = J["token"](key, "current")
    kid = J["public"](key, "current")
    other = dict(kid, kid="replacement")
    recheck = dict(recheck=True)
    worker = threading.Thread(target=pump, daemon=True)
    worker.start()
    try:
        assert read() == key.metadata
        send(J["request"](token))
        assert read() == invalid(key)
        send(J["install"](kid))
        assert read() == dict(STOP, installed=True)
        for retire in (False, True):
            send(J["request"](token, retain=True))
            assert read() == PROMPT
            send(active)
            catalog(read())
            send(recheck)
            assert read() == dict(active=True, final=True)
            if retire:
                send(J["install"](other))
                assert read() == dict(STOP, installed=True)
            else:
                time.sleep(5.2)  # The observed stream was active. Cross its five-second status deadline.
                send(recheck)
                assert read() == PROMPT
                send(REVOKED)
                assert read() == STOP
            send(recheck)
            assert read() == STOP
        send(J["install"](kid))
        assert read() == dict(STOP, installed=True)
        for status, expected in [(REVOKED, invalid(key)), (b"", OUTAGE)]:
            send(J["request"](token, pauseOnRead=True))
            assert read() == PROMPT
            send(active)
            assert read() == dict(reading=True)
            time.sleep(5.2)
            send(b"continue")
            assert read() == PROMPT
            send(status)
            assert read() == expected
        send(J["request"](token))
        assert read() == PROMPT
        time.sleep(5.2)
        send(active)
        assert read() == OUTAGE
        proc.stdin.close()
        assert proc.wait(timeout=12) == 0 and not proc.stderr.read()
        assert output.get(timeout=5) == b""
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        worker.join(timeout=5)
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            pipe.close()
    print("JWKS retirement and issuer revocation closed progress and final sends, delayed reads and late status denied",
          flush=True)


class Issuer(R["Issuer"]):
    def verify(self, auth, message):
        # Feed the issuer's live state to the real request handler over the private fixture pipe.
        # The independent HTTPS login and sign-out run unchanged. No network replay after logout.
        offline = super().verify(auth, message)
        frame = "\n".join(("kn.mcp_oauth.v1", self.issuer, self.resource, A["CLIENT_ID"], O["SUBJECT"]))
        principal = hashlib.sha256(frame.encode("ascii")).hexdigest()
        cmd = [self.exe, "--self-test", "mcp-oauth-fixture", str(self.signer.port), "--tls", "--oauth",
               self.issuer, self.signer.n, "--principal", principal, "alpha", FLAG, self.issuer + "/status"]
        token = auth[7:]
        assert token == self.accesses[0]
        active = token in self.live
        reply = dict(active=active)
        if active:
            reply.update(json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==")))
        params = {k: v for k, v in message["params"].items() if k != "_meta"}
        row = dict(authorization=auth, method=message["method"], params=params)
        raw = J["execute"](cmd, [row, reply])
        self.signer.check_private(raw)
        metadata, marker, decision = map(json.loads, raw.splitlines())
        assert metadata == self.metadata and marker == PROMPT
        if active:
            catalog(decision)
        else:
            assert self.seen == R["PAIR"] and decision == invalid(self.signer)
        self.history.append(active)
        return offline


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    parser.add_argument("--tools", type=Path, default=HERE)
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl")
    exe, tools = args.exe.resolve(strict=True), args.tools.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-status-") as tmp:
        root = Path(tmp)
        key = O["Issuer"](root, args.openssl, O["FIXTURE"]["free_port"]())
        options(exe, key, root)
        decisions(exe, key)
        lifetime(exe, key)
        fixture = Issuer(root, exe, args.openssl, tools)
        fixture.history = []
        with A["serve"](root, "resource", fixture) as port, A["serve"](root, "issuer", fixture) as issuer:
            fixture.provision(issuer, port)
            fixture.run("pair")
        assert not fixture.failed and A["closed"](port) and A["closed"](issuer)
        assert fixture.history == [True, False]
        print("Native status fixture admitted the live JWT and rejected the same JWT after HTTPS sign-out", flush=True)
    assert not root.exists() and hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("Private fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
