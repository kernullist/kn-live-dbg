"""Sign in to one KnLiveDbg HTTPS observation resource, then serve MCP on stdio."""

import argparse
import base64
from contextlib import contextmanager
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import socket
import threading
import time
from urllib.parse import parse_qsl, urlencode, urlsplit

# Load the packaged transport beside this launcher even under python -I.
wire = runpy.run_path(str(Path(__file__).resolve().with_name("mcp-observe-tls.py")))
SCOPES = {"evidence": "mcp:evidence", "operations": "mcp:operations", "both": "mcp:evidence mcp:operations"}
RESOURCE_PATHS = ("/.well-known/oauth-protected-resource/mcp/", "/.well-known/oauth-protected-resource")
CALLBACK = "/oauth/callback"
MAX_DOCUMENT = 65536
MAX_HEADERS = 16384
AUTH_TIMEOUT = 180
PARAMETER = re.compile(r'([A-Za-z][A-Za-z0-9_-]*)=(?:"([ !#-\[\]-~]*)"|([A-Za-z0-9._~-]+))')


def https_url(value):
    # Exact authorities avoid introducing a second interpretation of the
    # browser destination, such as a noncanonical numeric host.
    if not isinstance(value, str) or len(value) > 1024:
        raise ValueError
    match = re.fullmatch(r"https://([A-Za-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9._~/-]*)?", value)
    if not match or int(match[2] or "443") > 65535:
        raise ValueError
    labels = match[1].split(".")
    if any(not part or len(part) > 63 or part.startswith("-") or part.endswith("-") for part in labels):
        raise ValueError
    if re.fullmatch(r"[0-9]+|0[xX][0-9a-fA-F]*", labels[-1]):
        if str(ipaddress.IPv4Address(match[1])) != match[1]:
            raise ValueError
    path = match[3] or ""
    if "//" in path or any(part in (".", "..") for part in path.split("/")):
        raise ValueError
    return urlsplit(value)


def tokens(value):
    if not isinstance(value, list) or not all(isinstance(s, str) and s for s in value):
        raise ValueError
    return set(value)


def metadata_url(challenge, requested):
    if not challenge:
        return None
    if len(challenge) != 1:
        raise ValueError
    scheme, _, raw = challenge[0].partition(" ")
    if scheme.lower() != "bearer":
        raise ValueError
    fields = {}
    rest = raw.strip()
    while rest:
        pair = PARAMETER.match(rest)
        if not pair or pair[1].lower() in fields:
            raise ValueError
        fields[pair[1].lower()] = pair[2] if pair[2] is not None else pair[3]
        rest = rest[pair.end():].lstrip()
        if rest:
            if not rest.startswith(",") or not rest[1:].strip():
                raise ValueError
            rest = rest[1:].lstrip()
    if "scope" in fields and not set(fields["scope"].split(" ")).issubset(requested):
        raise ValueError
    return fields.get("resource_metadata")


def exchange(url, context, *, probe=False, form=None):
    """One bounded HTTPS exchange. No proxy, redirects, cookies or ambient credentials."""
    target = https_url(url)
    conn = http.client.HTTPSConnection(target.hostname, target.port or 443, context=context, timeout=15)
    try:
        headers = {"Accept": "application/json"}
        body = None
        if probe:
            # Never use a pending MCP operation to solicit a challenge.
            headers["Content-Type"] = "application/json"
            body = b""
        elif form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(form).encode("ascii")
        conn.request("GET" if body is None else "POST", target.path, body, headers)
        response = conn.getresponse()
        if probe:
            if response.status != 401:
                raise ValueError
            return response.headers.get_all("WWW-Authenticate", [])
        if response.status == 404 and form is None:
            return None
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise ValueError
        lengths = response.headers.get_all("Content-Length", [])
        if lengths and (len(lengths) != 1 or response.chunked or response.length is None or response.length > MAX_DOCUMENT):
            raise ValueError
        expected = response.length
        data = response.read(MAX_DOCUMENT + 1)
        if len(data) > MAX_DOCUMENT or expected is not None and expected != len(data):
            raise ValueError
        document = wire["decode_json"](data)
        if not isinstance(document, dict):
            raise ValueError
        return document
    finally:
        conn.close()


def first_metadata(urls, context):
    for url in urls:
        document = exchange(url, context)
        if document is not None:
            return document
    raise ValueError


def discover_resource(resource, issuer, requested, context):
    challenge = exchange(resource, context, probe=True)
    selected = metadata_url(challenge, requested)
    origin = "https://" + urlsplit(resource).netloc
    locations = [origin + path for path in RESOURCE_PATHS]
    if selected is not None:
        if selected not in locations:
            raise ValueError
        locations = [selected]
    meta = first_metadata(locations, context)
    if (meta.get("resource") != resource or meta.get("authorization_servers") != [issuer]
            or "header" not in tokens(meta.get("bearer_methods_supported", ["header"]))
            or not requested.issubset(tokens(meta.get("scopes_supported", [])))):
        raise ValueError


def discover_issuer(issuer, context):
    url = https_url(issuer)
    origin, suffix = "https://" + url.netloc, url.path.rstrip("/")
    locations = [origin + "/.well-known/" + name + suffix for name in ("oauth-authorization-server", "openid-configuration")]
    if suffix:
        locations.append(origin + suffix + "/.well-known/openid-configuration")
    meta = first_metadata(locations, context)
    if (meta.get("issuer") != issuer or "code" not in tokens(meta.get("response_types_supported"))
            or "authorization_code" not in tokens(meta.get("grant_types_supported", ["authorization_code"]))
            or "none" not in tokens(meta.get("token_endpoint_auth_methods_supported"))
            or "S256" not in tokens(meta.get("code_challenge_methods_supported"))
            or type(meta.get("authorization_response_iss_parameter_supported", False)) is not bool):
        raise ValueError
    for key in ("authorization_endpoint", "token_endpoint"):
        endpoint = https_url(meta.get(key))
        if endpoint.netloc != url.netloc or not endpoint.path:
            raise ValueError
    if meta["authorization_endpoint"] == meta["token_endpoint"]:
        raise ValueError
    return meta


def callback_code(data, host, state, issuer, require_issuer):
    lines = data.decode("ascii").split("\r\n")
    method, target, version = lines[0].split(" ")
    if method != "GET" or version != "HTTP/1.1" or "#" in target or not target.startswith(CALLBACK + "?"):
        raise ValueError
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep or not re.fullmatch(r"[A-Za-z0-9_-]+", name) or name.lower() in headers:
            raise ValueError
        headers[name.lower()] = value.strip()
    if headers.get("host") != host or "transfer-encoding" in headers or headers.get("content-length", "0") != "0":
        raise ValueError
    query = target.partition("?")[2]
    if re.search(r"%(?![0-9A-Fa-f]{2})", query):
        raise ValueError
    fields = {}
    for key, value in parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=16):
        if key in fields:
            raise ValueError
        fields[key] = value
    if (not hmac.compare_digest(fields.get("state", "").encode(), state.encode())
            or (require_issuer or "iss" in fields) and fields.get("iss") != issuer
            or "error" in fields or not re.fullmatch(r"[!-~]{1,4096}", fields.get("code", ""))):
        raise ValueError
    return fields["code"]


def receive_code(listener, state, issuer, require_issuer, timeout=AUTH_TIMEOUT):
    deadline = time.monotonic() + timeout
    host = f"127.0.0.1:{listener.getsockname()[1]}"
    while time.monotonic() < deadline:
        listener.settimeout(max(0.001, deadline - time.monotonic()))
        conn, _ = listener.accept()
        with conn:
            # Browsers may open an idle connection before the navigation.
            limit = min(deadline, time.monotonic() + 3)
            request = bytearray()
            while b"\r\n\r\n" not in request and len(request) < MAX_HEADERS:
                if time.monotonic() >= limit:
                    break
                conn.settimeout(max(0.001, limit - time.monotonic()))
                try:
                    data = conn.recv(2048)
                except socket.timeout:
                    break
                if not data:
                    break
                request.extend(data)
            if not request:
                continue
            status = b"400 Bad Request"
            try:
                if len(request) > MAX_HEADERS or not request.endswith(b"\r\n\r\n") or time.monotonic() >= deadline:
                    raise ValueError
                code = callback_code(request[:-4], host, state, issuer, require_issuer)
                status = b"200 OK"
            finally:
                conn.sendall(b"HTTP/1.1 " + status + b"\r\nConnection: close\r\nContent-Type: text/plain\r\n"
                             b"Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\r\n"
                             b"Return to the MCP client. You may close this tab.")
            return code
    raise TimeoutError


def authorize(meta, client_id, resource, scope):
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    issuer = meta["issuer"]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        redirect = f"http://127.0.0.1:{listener.getsockname()[1]}{CALLBACK}"
        public = dict(client_id=client_id, resource=resource, redirect_uri=redirect)
        query = urlencode(dict(public, response_type="code", scope=scope, state=state,
                               code_challenge=challenge, code_challenge_method="S256"))
        os.startfile(meta["authorization_endpoint"] + "?" + query)
        code = receive_code(listener, state, issuer, meta.get("authorization_response_iss_parameter_supported", False))
    # Close the callback listener before exchanging the code exactly once.
    return dict(public, grant_type="authorization_code", code=code, code_verifier=verifier)


class OAuthClient(wire["ObserveSession"]):
    def __init__(self, resource, ca_file, issuer, issuer_ca_file, client_id, access):
        super().__init__(resource, ca_file)
        if (resource != f"https://{self.host}:{self.port}/mcp/" or not re.fullmatch(r"[!-~]{1,512}", client_id)
                or len(issuer) > 512 or not hasattr(os, "startfile")):
            raise ValueError
        https_url(issuer)
        self.scope = SCOPES[access]
        identity_context = wire["tls_context"](issuer_ca_file)
        discover_resource(resource, issuer, set(self.scope.split()), self.context)
        metadata = discover_issuer(issuer, identity_context)
        form = authorize(metadata, client_id, resource, self.scope)
        start = time.monotonic()
        result = exchange(metadata["token_endpoint"], identity_context, form=form)
        kind = result.get("token_type")
        token = result.get("access_token")
        granted = result.get("scope", self.scope)
        if ("error" in result or not isinstance(kind, str) or kind.lower() != "bearer"
                or not isinstance(token, str) or len(token) > 8192
                or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token)
                or not isinstance(granted, str) or set(granted.split(" ")) != set(self.scope.split())):
            raise ValueError
        expires = None
        if "expires_in" in result:
            seconds = result["expires_in"]
            if type(seconds) is not int or not 0 < seconds <= 2147483647:
                raise ValueError
            expires = start + seconds
        # Only the configured resource verifies JWT signatures and assigns
        # grants. Do not decode claims, store refresh tokens or retry calls.
        self._install_access(token, expires)

    def _install_access(self, token, expires):
        self.token, self.expires = token, expires
        self._lock = threading.RLock()
        self._sockets = set()
        self._ended = threading.Event()

    def current_token(self):
        with self._lock:
            if not self.token or self.expires is not None and time.monotonic() >= self.expires:
                self.check_status(401)
            return self.token

    @contextmanager
    def track_socket(self, sock):
        with self._lock:
            self.current_token()
            self._sockets.add(sock)
        try:
            yield
        finally:
            with self._lock:
                self._sockets.discard(sock)

    def revoke(self):
        with self._lock:
            super().revoke()
            self._ended.set()
            # Wake readers blocked on headers, a partial body or SSE heartbeats.
            # Only the connection owner closes the TLS object.
            for sock in self._sockets:
                try:
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
                except OSError:
                    pass

    def _watch_expiry(self):
        while True:
            left = self.expires - time.monotonic()
            if left <= 0:
                self.revoke()
                return
            # A valid expires_in can exceed the Windows wait range.
            if self._ended.wait(min(left, threading.TIMEOUT_MAX / 2)):
                return

    def serve(self, protocol, parser):
        watcher = None
        if self.expires is not None:
            watcher = threading.Thread(target=self._watch_expiry)
            watcher.start()
        try:
            wire["serve_stdio"](self, protocol, parser)
        finally:
            self.revoke()
            if watcher:
                watcher.join()

    def _post(self, message, per_request=False):
        reply = super()._post(message, per_request)
        # End OAuth access even for an echoed bearer in a rejected upstream error.
        self.check_reply(reply)
        return reply

    def check_status(self, status):
        if status == 401:
            self.revoke()
            raise wire["AccessFailure"]("OAuth access ended. Restart this client to sign in again.")
        if status == 403:
            raise wire["AccessFailure"]("OAuth access denied. Check the selected scopes and operator grant.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True, help="exact https://IPv4:port/mcp/ resource")
    parser.add_argument("--issuer", required=True, help="registered HTTPS issuer")
    parser.add_argument("--client-id", required=True, help="pre-registered public native client ID")
    parser.add_argument("--access", choices=tuple(SCOPES), default="evidence")
    parser.add_argument("--ca-file", default=os.environ.get("KNLIVEDBG_TLS_CA"), help="optional resource CA file")
    parser.add_argument("--issuer-ca-file", help="optional separate CA file for issuer discovery and token exchange")
    parser.add_argument("--stdio-protocol", choices=(wire["PROTOCOL"], wire["STDIO_PROTOCOL"]), default=wire["PROTOCOL"])
    args = parser.parse_args()
    try:
        client = OAuthClient(args.endpoint, args.ca_file, args.issuer, args.issuer_ca_file, args.client_id, args.access)
    except (ValueError, OSError, http.client.HTTPException, RecursionError):
        parser.exit(2, "OAuth sign-in failed. Check HTTPS trust, registration, consent and requested scopes.\n")
    client.serve(args.stdio_protocol, parser)


if __name__ == "__main__":
    main()
