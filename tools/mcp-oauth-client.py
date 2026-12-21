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
import sys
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
REVOCATION_TIMEOUT = 5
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


def post_revocation(conn, path, body, headers):
    # An inactivity timeout alone allows a peer to drip headers forever.
    # Include connection setup in the deadline and interrupt the established
    # socket. Name resolution itself is subject to the OS resolver timeout.
    deadline = time.monotonic() + REVOCATION_TIMEOUT
    conn.connect()
    sock = conn.sock

    def interrupt():
        try:
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass

    left = deadline - time.monotonic()
    if left <= 0:
        return False
    timer = threading.Timer(left, interrupt)
    timer.start()
    try:
        conn.request("POST", path, body, headers)
        with conn.getresponse() as response:
            # RFC 7009 section 2.2. Invalid tokens can also receive 200.
            # Never decode, forward or log the revocation response body.
            return response.status == 200 and time.monotonic() < deadline
    finally:
        timer.cancel()
        timer.join()


def exchange(url, context, *, probe=False, form=None, revocation=False):
    """One bounded HTTPS exchange. No proxy, redirects, cookies or ambient credentials."""
    target = https_url(url)
    conn = http.client.HTTPSConnection(target.hostname, target.port or 443, context=context,
                                       timeout=REVOCATION_TIMEOUT if revocation else 15)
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
            if revocation:
                return post_revocation(conn, target.path, body, headers)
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


def discover_issuer(issuer, context, resource, *, revoke_on_exit=False):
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
    keys = ["authorization_endpoint", "token_endpoint"]
    if revoke_on_exit:
        # Without an explicit method, RFC 8414 defaults to client_secret_basic.
        if "none" not in tokens(meta.get("revocation_endpoint_auth_methods_supported")):
            raise ValueError
        keys.append("revocation_endpoint")
    paths = {urlsplit(location).path.lower() for location in locations}
    for key in keys:
        endpoint = https_url(meta.get(key))
        if endpoint.netloc != url.netloc or not endpoint.path:
            raise ValueError
        path = endpoint.path.lower().rstrip("/")
        if key == "revocation_endpoint" and (not path or path in paths or path.startswith("/.well-known/")):
            raise ValueError
        paths.add(path)
        # An issuer sharing this origin must use a separate path. Never
        # submit an issuer form to the protected listener.
        if ((endpoint.hostname, endpoint.port or 443) == (resource.hostname, resource.port)
                and (endpoint.path.lower() + "/").startswith("/mcp/")):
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


def access_grant(result, scope, start):
    # Only the configured resource verifies JWT signatures and assigns grants.
    kind = result.get("token_type")
    token = result.get("access_token")
    granted = result.get("scope", scope)
    if ("error" in result or not isinstance(kind, str) or kind.lower() != "bearer"
            or not isinstance(token, str) or len(token) > 8192
            or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token)
            or not isinstance(granted, str) or set(granted.split(" ")) != set(scope.split())):
        raise ValueError
    expires = None
    if "expires_in" in result:
        seconds = result["expires_in"]
        if type(seconds) is not int or not 0 < seconds <= 2147483647:
            raise ValueError
        expires = start + seconds
    return token, expires


def refresh_grant(result, token):
    value = result.get("refresh_token")
    if (not isinstance(value, str) or value == token or len(value) > 8192
            or not re.fullmatch(r"[A-Za-z0-9._~+/-]{16,}=*", value)):
        raise ValueError
    return value


class ExitRevocation:
    """Keep the latest accepted pair solely for a single sign-out by the stdio reader."""

    def __init__(self, endpoint, context, client_id, access, refresh):
        self.endpoint, self.context, self.client_id = endpoint, context, client_id
        self.access, self.refresh = access, refresh
        self.uncertain = False

    def submit(self):
        accepted = not self.uncertain
        for hint, value in (("refresh_token", self.refresh), ("access_token", self.access)):
            if value is None:
                continue
            form = dict(client_id=self.client_id, token_type_hint=hint, token=value)
            try:
                if not exchange(self.endpoint, self.context, form=form, revocation=True):
                    accepted = False
            except (ValueError, OSError, http.client.HTTPException, RuntimeError):
                accepted = False
        return accepted


class Rotation:
    """A public client's single-use refresh grant, confined to this process."""

    def __init__(self, endpoint, context, client_id, resource, scope):
        self.endpoint, self.context = endpoint, context
        self.client_id, self.resource, self.scope = client_id, resource, scope
        self.seen = set()
        self.markers = set()
        self.secret = None

    def accept(self, result, token, expires):
        replacement = refresh_grant(result, token)
        if expires is None or expires <= time.monotonic():
            raise ValueError
        # Reject reuse, including a previous refresh token offered as a bearer.
        pair = {hashlib.sha256(value.encode("ascii")).digest() for value in (token, replacement)}
        if len(pair) != 2 or self.seen.intersection(pair):
            raise ValueError
        self.seen.update(pair)
        self.markers.update((value[:4], len(value)) for value in (token, replacement))
        self.secret = replacement

    def reflected(self, frame):
        # Look for embedded values even after rotation. Keep only a short
        # search prefix, length and fingerprint for each retired credential.
        budget = 8 * wire["LIMIT"]
        for prefix, size in self.markers:
            pos = frame.find(prefix)
            while 0 <= pos <= len(frame) - size:
                budget -= size
                if budget < 0 or hashlib.sha256(frame[pos:pos+size].encode("ascii")).digest() in self.seen:
                    return True
                pos = frame.find(prefix, pos + 1)
        return False

    def renew(self):
        form = dict(grant_type="refresh_token", refresh_token=self.secret, client_id=self.client_id,
                    resource=self.resource, scope=self.scope)
        start = time.monotonic()
        result = exchange(self.endpoint, self.context, form=form)
        token, expires = access_grant(result, self.scope, start)
        self.accept(result, token, expires)
        return token, expires


class OAuthClient(wire["ObserveSession"]):
    def __init__(self, resource, ca_file, issuer, issuer_ca_file, client_id, access, *,
                 refresh=False, revoke_on_exit=False):
        super().__init__(resource, ca_file)
        if (resource != f"https://{self.host}:{self.port}/mcp/" or not re.fullmatch(r"[!-~]{1,512}", client_id)
                or len(issuer) > 512 or not hasattr(os, "startfile")):
            raise ValueError
        https_url(issuer)
        self.scope = SCOPES[access]
        identity_context = wire["tls_context"](issuer_ca_file)
        discover_resource(resource, issuer, set(self.scope.split()), self.context)
        metadata = discover_issuer(issuer, identity_context, urlsplit(resource), revoke_on_exit=revoke_on_exit)
        form = authorize(metadata, client_id, resource, self.scope)
        start = time.monotonic()
        result = exchange(metadata["token_endpoint"], identity_context, form=form)
        token, expires = access_grant(result, self.scope, start)
        self._install_access(token, expires)
        if (refresh and "refresh_token" in metadata.get("grant_types_supported", [])
                and "refresh_token" in result and expires is not None):
            self._rotation = Rotation(metadata["token_endpoint"], identity_context, client_id, resource, self.scope)
            self._rotation.accept(result, token, expires)
        if revoke_on_exit:
            grant = refresh_grant(result, token) if "refresh_token" in result else None
            self._exit = ExitRevocation(metadata["revocation_endpoint"], identity_context, client_id, token, grant)

    def _install_access(self, token, expires):
        self.token, self.expires = token, expires
        self._lock = threading.Condition()
        self._sockets = set()
        self._rotation = None
        self._exit = None
        self._generation = object()
        self._worker = threading.local()
        self._renewing = False

    def _expire_locked(self):
        if self.token and self.expires is not None and time.monotonic() >= self.expires:
            self._end_access_locked()

    def prepare_access(self):
        # Only a fresh, validated request can consume a grant. No renewal from
        # a timer, a reply, a failed POST or a background stream.
        with self._lock:
            self._expire_locked()
            if self.token or self._rotation is None:
                return
            if self._renewing:
                raise wire["AccessFailure"]("OAuth renewal in progress.")
            self._renewing = True
            rotation = self._rotation
            if self._exit:
                # Losing a token response can leave an unknown grant at the issuer.
                self._exit.uncertain = True
        try:
            token, expires = rotation.renew()
        except (ValueError, OSError, http.client.HTTPException, RecursionError):
            self.revoke()
            raise wire["AccessFailure"]("OAuth renewal failed. Restart this client to sign in again.") from None
        with self._lock:
            if self._exit:
                # Even if an earlier request was denied during the exchange,
                # sign out the new pair without restoring local access.
                self._exit.access, self._exit.refresh = token, rotation.secret
                self._exit.uncertain = False
            # A concurrent 401 must win even if the issuer accepted the form.
            if self._rotation is not rotation or time.monotonic() >= expires:
                self.check_status(401)
            self.token, self.expires = token, expires
            self._generation = object()
            self._renewing = False
            self._lock.notify_all()

    def stream_guard(self):
        # Capture on the reader thread, before the worker can be scheduled.
        return self._bind(self._generation)

    @contextmanager
    def _bind(self, generation):
        self._worker.generation = generation
        try:
            yield
        finally:
            del self._worker.generation

    def current_token(self):
        with self._lock:
            self._expire_locked()
            if not self.token or getattr(self._worker, "generation", self._generation) is not self._generation:
                if self._rotation is not None:
                    raise wire["AccessFailure"]("OAuth access expired during this request.")
                raise wire["AccessFailure"]("OAuth access ended. Restart this client to sign in again.")
            return self.token

    def reflected(self, frame, token):
        with self._lock:
            self.current_token()
            if self._exit and self._exit.refresh and self._exit.refresh in frame:
                return True
            return self._rotation.reflected(frame) if self._rotation else super().reflected(frame, token)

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
            self._rotation = None
            self._end_access_locked()

    def _end_access_locked(self):
        if self._rotation is None:
            super().revoke()
        else:
            # Preserve the session ID for the same grant. Re-initialization
            # would replace a target handle and discard unused reservations.
            self.token = None
        self._lock.notify_all()
        # Wake readers blocked on headers, a partial body or SSE heartbeats.
        # Only the connection owner closes the TLS object.
        for sock in self._sockets:
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
            except OSError:
                pass

    def _watch_expiry(self):
        with self._lock:
            while self.token or self._rotation:
                if not self.token:
                    self._lock.wait()
                else:
                    # A valid expires_in can exceed the Windows wait range.
                    self._lock.wait(min(self.expires - time.monotonic(), threading.TIMEOUT_MAX / 2))
                    self._expire_locked()

    def serve(self, protocol, parser):
        watcher = None
        finished = False
        try:
            if self.expires is not None:
                watcher = threading.Thread(target=self._watch_expiry)
                watcher.start()
            wire["serve_stdio"](self, protocol, parser)
            finished = True
        finally:
            self.revoke()
            if watcher and watcher.ident is not None:
                watcher.join()
            pending, self._exit = self._exit, None
            if pending and not pending.submit():
                notice = "OAuth revocation unconfirmed. Check grants at the issuer.\n"
                if finished:
                    parser.exit(3, notice)
                sys.stderr.write(notice)

    def _post(self, message, per_request=False):
        try:
            reply = super()._post(message, per_request)
            # End OAuth access even for an echoed bearer in a rejected upstream error.
            self.check_reply(reply)
            return reply
        except wire["AccessFailure"]:
            if message["method"] in ("initialize", "notifications/initialized"):
                # A failed handshake must not become reusable after renewal.
                self.session = None
            raise

    def check_status(self, status):
        if status == 401:
            self.revoke()
            raise wire["AccessFailure"]("OAuth access ended. Restart this client to sign in again.")
        if status == 403:
            raise wire["AccessFailure"]("OAuth access denied. Check the selected scopes and operator grant.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--endpoint", required=True, help="exact https://IPv4:port/mcp/ resource")
    parser.add_argument("--issuer", required=True, help="registered HTTPS issuer")
    parser.add_argument("--client-id", required=True, help="pre-registered public native client ID")
    parser.add_argument("--access", choices=tuple(SCOPES), default="evidence")
    parser.add_argument("--refresh", action="store_true",
                        help="allow in-memory token rotation on the next protected request after local expiry")
    parser.add_argument("--revoke-on-exit", action="store_true",
                        help="request issuer revocation of the latest refresh and access tokens on shutdown")
    parser.add_argument("--ca-file", default=os.environ.get("KNLIVEDBG_TLS_CA"), help="optional resource CA file")
    parser.add_argument("--issuer-ca-file", help="optional separate CA file for issuer discovery and token exchange")
    parser.add_argument("--stdio-protocol", choices=(wire["PROTOCOL"], wire["STDIO_PROTOCOL"]), default=wire["PROTOCOL"])
    args = parser.parse_args()
    try:
        client = OAuthClient(args.endpoint, args.ca_file, args.issuer, args.issuer_ca_file, args.client_id,
                             args.access, refresh=args.refresh, revoke_on_exit=args.revoke_on_exit)
    except (ValueError, OSError, http.client.HTTPException, RecursionError):
        parser.exit(2, "OAuth sign-in failed. Check HTTPS trust, registration, consent and requested scopes.\n")
    client.serve(args.stdio_protocol, parser)


if __name__ == "__main__":
    main()
