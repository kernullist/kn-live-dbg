"""Exercise the controller's rotating OAuth keys with two disposable RSA issuers."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import socket
import ssl
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent
O = runpy.run_path(str(HERE / "test-mcp-oauth.py"))
TLS = runpy.run_path(str(HERE / "test-mcp-observe-tls.py"))
ISSUER = O["ISSUER"]
URL = ISSUER + "/keys"


def command(exe, issuer, origin=ISSUER):
    fp, source = issuer.grants[0]
    return [exe, "--self-test", "mcp-oauth-fixture", str(issuer.port), "--tls", "--oauth-jwks",
            origin, origin + "/keys", "--principal", fp, source]


def encode(rows):
    return b"".join(O["document"](row) + b"\n" for row in rows)


def execute(args, rows, ok=True):
    result = subprocess.run(args, input=encode(rows), capture_output=True, timeout=35)
    assert not result.stderr and result.returncode == (0 if ok else 2)
    if not ok:
        assert not result.stdout
    return result.stdout


def options(exe, old):
    base = command(exe, old)
    for url in ["", "http://issuer.example/keys", "https://other.example/keys",
                "https://issuer.example:444/keys", "https://issuer.example", URL + "?q", URL + "#key",
                URL + "/../keys", URL + "%2fkeys", URL + "//keys", "https://name@issuer.example/keys"]:
        execute([*base[:7], url, *base[8:]], [], False)
    for origin in ["https://127.1", "https://0177.0.0.1", "https://0x7f000001"]:
        execute(command(exe, old, origin), [], False)
    for args in [base[:4] + base[5:], base[:8], base + base[5:8], [*base, "--oauth", ISSUER, old.n],
                 [*base, "--allow-write"]]:
        execute(args, [], False)
    print("19 invalid endpoints, mixed grants and incompatible listener options rejected", flush=True)


def public(issuer, kid):
    return dict(kty="RSA", kid=kid, alg="RS256", use="sig", key_ops=["verify"], n=issuer.n, e="AQAB")


def token(issuer, kid, **changes):
    return issuer.issue(header=dict(issuer.header, kid=kid), **changes)


def request(value, **controls):
    return dict(authorization="Bearer " + value, method="tools/list", params={}, **controls)


def install(*keys):
    return dict(jwks=json.dumps(dict(keys=keys)))


def rotation(exe, old, new):
    a, b = public(old, "old"), public(new, "new")
    one, two = token(old, "old"), token(new, "new")
    alias = token(new, "old", scope="mcp:evidence")
    denied = dict(status=401, challenge=old.challenge + ', error="invalid_token"')
    rows, expected = [], []

    def check(row, reply):
        rows.append(row)
        expected.append(reply)

    def update(*keys, live=False):
        check(install(*keys), dict(installed=True, active=live, final=live))

    check(request(one), denied)
    update(a)
    check(request(one, retain=True), "both")
    check(request(two), denied)
    check(request(old.issue()), denied)
    check(request(token(old, "OLD")), denied)
    check(request(token(new, "old")), denied)
    check(request(old.issue(header=dict(old.header, kid="old", jku=URL))), denied)
    update(b, a, live=True)
    check(request(two), "both")
    check(request(one), "both")
    check(request(token(new, "new", iss=ISSUER + "/other")), denied)
    check(request(token(new, "new", aud=new.resource.rstrip("/"))), denied)
    check(request(token(new, "new", sub="different")), dict(status=403, challenge=old.challenge))
    update(b)
    check(request(one), denied)
    check(request(two), "both")
    update(a, b)
    check(request(one, retain=True), "both")
    update(dict(b, kid="old"))
    check(request(one), denied)
    check(request(alias), "evidence")
    update(dict(kty="RSA", kid="old", e="AQAB", n=old.n))
    check(request(one, retain=True), "both")
    check(request(one, retireOnRead=True), denied)
    check(request(one), denied)
    update(a)
    check(request(one), "both")
    raw = execute(command(exe, old), rows)
    for signer in (old, new):
        signer.check_private(raw)
    metadata, *replies = map(json.loads, raw.splitlines())
    assert metadata == old.metadata and len(replies) == len(expected)
    for n, (got, want) in enumerate(zip(replies, expected)):
        if isinstance(want, dict):
            assert got == want, n
        else:
            body, = got["result"]["contents"]
            caps = json.loads(body["text"])
            assert body["uri"] == O["MANIFEST"] and caps["observe_access"] == want, n
            assert caps["transport"] == "https" and not caps["writeEnabled"]
            assert caps["evidence_source"] == "alpha" and caps["observe_budget"]["admitted_calls"]["used"] == 0
    print(len(rows), "native decisions including overlap, replacement, removal, re-addition and retirement during read",
          flush=True)


def malformed(exe, old, new):
    first = public(old, "a")
    other = public(new, "b")
    valid = token(old, "a")
    bad = [install(), install(first, first), install(first, dict(other, kid="a")),
           install(*[dict(first, kid=str(n)) for n in range(17)]),
           dict(jwks='{"keys":[],"keys":[]}'), dict(jwks='{"keys":[null]}'), dict(jwks='{"keys":['),
           dict(jwks=install(first)["jwks"].ljust(65537)),
           dict(jwks=install(first)["jwks"].replace('"kid":', '"\\u006bid":"x","kid":'))]
    for change in (dict(kid=None), dict(kid=""), dict(kid="a b"), dict(kid="x" * 513),
                   dict(kty="EC"), dict(n="bad"), dict(n=other["n"] + "="), dict(e="Aw"),
                   dict(use="enc"), dict(alg="RS512"), dict(alg=False), dict(key_ops=["sign"]),
                   dict(key_ops=["verify", "sign"]), dict(key_ops="verify"), dict(x5u=URL),
                   dict(d="unused"), dict(p="unused"), dict(k="unused")):
        bad.append(install(first, dict(other, **change)))
    rows = []
    for invalid in bad:
        rows.extend([install(first), request(valid, retain=True), invalid, request(valid)])
    rows.extend([dict(jwks=install(first)["jwks"].ljust(65536)), request(valid)])
    raw = execute(command(exe, old), rows)
    old.check_private(raw)
    new.check_private(raw)
    replies = list(map(json.loads, raw.splitlines()))[1:]
    assert len(replies) == len(rows)
    for i in range(0, len(replies), 4):
        assert replies[i] == dict(installed=True, active=False, final=False) and "result" in replies[i+1], i
        if i+2 < len(replies):
            assert replies[i+2] == dict(installed=False, active=False, final=False), i
            assert replies[i+3] == dict(status=401, challenge=old.challenge + ', error="invalid_token"'), i
    print(len(bad), "invalid sets cleared both existing and new access, exact 64 KiB accepted", flush=True)


@contextmanager
def listener(exe, old):
    with socket.socket(socket.AF_INET) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(2)
        origin = "https://127.0.0.1:" + str(server.getsockname()[1])
        with subprocess.Popen(command(exe, old, origin), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                yield server, child
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=10)


def transport(exe, old, root):
    TLS["certificates"](root, old.openssl)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "valid.pem", root / "valid.key")
    with listener(exe, old) as (server, child):
        server.settimeout(15)
        child.stdin.write(encode([install(public(old, "old")), dict(reload=True)]))
        child.stdin.flush()
        conn, _ = server.accept()
        with conn:
            conn.settimeout(12)
            try:
                with context.wrap_socket(conn, server_side=True) as tls:
                    assert not tls.recv(1), "HTTP sent to an untrusted origin"
            except (ssl.SSLError, ConnectionResetError, ConnectionAbortedError):
                pass
        out, err = child.communicate(timeout=15)
        assert child.returncode == 0 and not err
        assert list(map(json.loads, out.splitlines()))[1:] == [
            dict(installed=True, active=False, final=False), dict(installed=False, active=False, final=False)]
    print("Untrusted HTTPS refused before sending HTTP, no key fallback", flush=True)
    # Exercise the production timer and cancellation while the issuer has
    # accepted the connection but has not completed the TLS handshake.
    with listener(exe, old) as (server, child):
        server.settimeout(80)
        start = time.monotonic()
        child.stdin.write(encode([dict(watch=True)]))
        child.stdin.flush()
        conn, _ = server.accept()
        with conn:
            conn.settimeout(8)
            assert conn.recv(1) == b"\x16" and time.monotonic() - start >= 59
            out, err = child.communicate(timeout=4)
            assert child.returncode == 0 and not err
            assert json.loads(out.splitlines()[-1]) == dict(watching=True)
    print("Scheduled HTTPS refresh observed after one minute, shutdown interrupted an unfinished TLS handshake", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and provide OpenSSL")
    exe = args.exe.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-jwks-") as tmp:
        root = Path(tmp)
        port = O["FIXTURE"]["free_port"]()
        (root / "new").mkdir()
        old, new = (O["Issuer"](where, args.openssl, port) for where in (root, root / "new"))
        options(exe, old)
        rotation(exe, old, new)
        malformed(exe, old, new)
        transport(exe, old, root)
    assert not root.exists() and hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("JWKS fixtures and temporary keys removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
