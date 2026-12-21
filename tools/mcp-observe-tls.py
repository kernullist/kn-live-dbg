"""MCP stdio client for a single HTTPS retained-evidence listener."""

import argparse
from contextlib import contextmanager, nullcontext
from datetime import date, datetime
from functools import partial
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import sys
import threading


LIMIT = 1024 * 1024
PROTOCOL = "2025-06-18"
STDIO_PROTOCOL = "2026-07-28"
BRIDGE_INFO = {"name": "knlivedbg-observe-stdio", "version": "1.0"}
TOOLS = ("timeline.query", "operations.get")
RESOURCES = ("kn://capabilities", "kn://operations/next")
PAGINATE = "knlivedbg/paginate"
CATALOGS = {"tools/list": ("tools", "name"), "resources/list": ("resources", "uri")}
PER_REQUEST = ("io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientCapabilities",
               "io.modelcontextprotocol/clientInfo")
TASKS = "io.modelcontextprotocol/tasks"
TASK_METHODS = ("tasks/get", "tasks/update", "tasks/cancel")
SERVER_INFO = "io.modelcontextprotocol/serverInfo"
LISTEN = "subscriptions/listen"
SUBSCRIPTION = "io.modelcontextprotocol/subscriptionId"
ACKNOWLEDGED = "notifications/subscriptions/acknowledged"
ACCEPT = "application/json, text/event-stream"
PROGRESS = "notifications/progress"
CANCEL = "notifications/cancelled"
STAGES = {1: "Query admitted", 2: "Dispatch authorized"}


def endpoint(value):
    match = re.fullmatch(r"https://([0-9.]+):([1-9][0-9]{0,4})/mcp/?", value)
    if match:
        host, port = match.groups()
        address = ipaddress.IPv4Address(host)
        first = address.packed[0]
        if str(address) == host and 0 < first < 224 and (first != 127 or host == "127.0.0.1") and int(port) <= 65535:
            return host, int(port)
    raise ValueError("expected one HTTPS unicast IPv4 address, port and /mcp path")


def permitted(method, params):
    if method == "tools/call":
        return params.get("name") in TOOLS
    if method == "resources/read":
        return params.get("uri") in RESOURCES
    return method in ("initialize", "notifications/initialized", "ping", "tools/list", "resources/list",
                      "resources/templates/list", "prompts/list")


def rpc_error(identity, code, message):
    return {"jsonrpc": "2.0", "id": identity, "error": {"code": code, "message": message}}


def decode_json(data):
    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def finite_number(raw):
        value = float(raw)
        if not math.isfinite(value):
            raise ValueError("non-finite JSON number")
        return value

    def invalid_constant(_):
        raise ValueError("invalid JSON number")

    return json.loads(data.decode("utf-8"), parse_constant=invalid_constant, parse_float=finite_number,
                      object_pairs_hook=unique_fields)


def valid_offer(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return False
    try:
        return date.fromisoformat(value).year >= 1601
    except ValueError:
        return False


def tls_context(ca_file):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    else:
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    context.set_alpn_protocols(["http/1.1"])
    return context


class AccessFailure(Exception):
    """A local authorization decision that must survive stdio translation."""


class ObserveSession:
    def __init__(self, url, ca_file):
        self.host, self.port = endpoint(url)
        self.session = None
        self.token = None
        self.context = tls_context(ca_file)

    def current_token(self):
        token = self.token
        if not token:
            raise AccessFailure("Access ended. Restart the observation client.")
        return token

    @property
    def authorization(self):
        return "Bearer " + self.current_token()

    def revoke(self):
        self.session = self.token = None

    def prepare_access(self):
        """Called only by the stdio reader, before a new protected request."""

    def stream_guard(self):
        return nullcontext()

    def track_socket(self, sock):
        return nullcontext()

    @contextmanager
    def connection(self, timeout):
        # Check before connecting and again when constructing the POST headers.
        self.current_token()
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=timeout)
        try:
            conn.connect()
            # Keep the original socket even if HTTPResponse takes ownership.
            with self.track_socket(conn.sock):
                yield conn
        finally:
            conn.close()

    def check_status(self, status):
        pass

    def reflected(self, frame, token):
        return token in frame

    def check_frame(self, frame):
        # Another in-flight response can revoke this credential. Never skip
        # screening a late response just because the token has been cleared.
        token = self.current_token()
        if self.reflected(frame, token):
            self.revoke()
            raise AccessFailure("Sensitive response withheld. Restart this client to sign in again.")
        if self.current_token() != token:
            raise AccessFailure("Access ended. Restart the observation client.")

    def check_reply(self, reply):
        self.check_frame(json.dumps(reply, separators=(",", ":")))

    def request(self, message, *, progress=None):
        if not isinstance(message, dict):
            return rpc_error(None, -32600, "expected a JSON-RPC request")
        method, params, identity = message.get("method"), message.get("params", {}), message.get("id")
        notification = "id" not in message
        if (message.get("jsonrpc") != "2.0" or not isinstance(method, str) or not isinstance(params, dict)
                or (not notification and type(identity) not in (int, str))):
            return rpc_error(None, -32600, "invalid JSON-RPC request")
        if not permitted(method, params) or (notification != (method == "notifications/initialized")):
            return None if notification else rpc_error(identity, -32601, "method outside retained-evidence access")
        if method == "initialize":
            self.session = None
            if not params:
                # Preserve the local empty handshake but make an explicit HTTPS offer.
                params = {"protocolVersion": PROTOCOL}
                message = dict(message, params=params)
            if not valid_offer(params.get("protocolVersion")):
                return rpc_error(identity, -32602, "invalid MCP protocolVersion")
        elif not self.session:
            return None if notification else rpc_error(identity, -32000, "initialize the HTTPS session first")
        meta = params.get("_meta", {})
        if (not isinstance(meta, dict) or any(k in meta for k in PER_REQUEST)
                or "inputResponses" in params or "requestState" in params
                or (method != "initialize" and "protocolVersion" in params)):
            return None if notification else rpc_error(identity, -32602, "expected session-based MCP parameters")

        if (progress is not None and method == "tools/call" and params["name"] == "timeline.query"
                and "progressToken" in meta):
            token = meta["progressToken"]
            if (set(message) - {"jsonrpc", "id", "method", "params"}
                    or set(params) - {"name", "arguments", "_meta"}
                    or not isinstance(params.get("arguments", {}), dict)
                    or not valid_progress_token(identity) or not valid_progress_token(token)):
                return rpc_error(identity, -32602, "expected a bounded session query ID, progress token and arguments")
            args = {key: value for key, value in params.items() if key != "_meta"}
            return progress(identity, token, args)

        self.prepare_access()
        response = self._post(message)
        return None if notification else response

    def _post(self, message, per_request=False):
        method, identity = message["method"], message.get("id")
        notification = "id" not in message
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if per_request:
            headers["Accept"] = ACCEPT
            headers["MCP-Protocol-Version"] = STDIO_PROTOCOL
            headers["Mcp-Method"] = method
            key = "taskId" if method in TASK_METHODS else {"tools/call": "name", "resources/read": "uri"}.get(method)
            if key:
                headers["Mcp-Name"] = message["params"][key]
        elif self.session:
            headers["Mcp-Session-Id"] = self.session
            headers["MCP-Protocol-Version"] = PROTOCOL
        try:
            # One POST to the selected authority. Never follow a Location or replay a failed request.
            body = json.dumps(message, separators=(",", ":"), allow_nan=False).encode("utf-8")
            if len(body) > LIMIT:
                raise ValueError("request exceeds limit")
            with self.connection(45) as conn:
                headers["Authorization"] = self.authorization
                conn.request("POST", "/mcp/", body, headers)
                with conn.getresponse() as response:
                    return self.read_response(response, method, identity, notification, per_request)
        except (ValueError, OSError, http.client.HTTPException, RecursionError):
            return rpc_error(identity, -32000, "HTTPS request failed; check trust, endpoint and session")

    def read_response(self, response, method, identity, notification, per_request):
        self.check_status(response.status)
        if notification and response.status == 202:
            return None
        if per_request and response.getheader("Mcp-Session-Id") is not None:
            raise ValueError("unexpected session")
        if notification or (response.status != 200 and not (per_request and response.status in (400, 404, 500))):
            return rpc_error(identity, -32000, f"HTTPS endpoint returned HTTP {response.status}")
        payload = response.read(LIMIT + 1)
        if len(payload) > LIMIT:
            raise ValueError("response exceeds limit")
        reply = decode_json(payload)
        if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0" or type(reply.get("id")) is not type(identity)
                or reply["id"] != identity or (("result" in reply) == ("error" in reply))
                or (response.status != 200 and "result" in reply)):
            raise ValueError("invalid JSON-RPC response")
        if method == "initialize" and "result" in reply:
            result = reply["result"]
            if not isinstance(result, dict) or result.get("protocolVersion") != PROTOCOL:
                return rpc_error(identity, -32000, f"expected MCP protocol {PROTOCOL} from the HTTPS endpoint")
            session = response.getheader("Mcp-Session-Id", "")
            if not re.fullmatch(r"[0-9a-f]{32}", session):
                raise ValueError("invalid session header")
            self.session = session
        return reply

    def open_for_bridge(self):
        """Establish only the upstream session. Never replay a data request."""
        if self.session:
            return True
        reply = self.request({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": BRIDGE_INFO}})
        if "result" not in reply or not self.session:
            return False
        if self._post({"jsonrpc": "2.0", "method": "notifications/initialized"}) is not None:
            self.session = None
            return False
        return True


class ObserveClient(ObserveSession):
    def __init__(self, url, token, ca_file=None):
        if not re.fullmatch(r"[0-9a-f]{64}", token):
            raise ValueError("set KNLIVEDBG_TOKEN to the assigned client bearer")
        super().__init__(url, ca_file)
        self.token = token


def completed(identity, result, kind="complete"):
    # Completion describes this RPC. Preserve the controller's own outcome,
    # including an unknown outcome after a dispatch timeout.
    meta = dict(result.get("_meta", {}))
    meta[SERVER_INFO] = BRIDGE_INFO
    return {"jsonrpc": "2.0", "id": identity, "result": dict(result, resultType=kind, _meta=meta)}


def supports_form(capabilities):
    modes = capabilities.get("elicitation")
    return modes == {} or (isinstance(modes, dict) and isinstance(modes.get("form"), dict))


def offer_limit_form(method, params, result):
    """Extend only the known timeline schema, including its copy in the manifest."""
    if method == "tools/list":
        tools = result["tools"]
    elif method == "resources/read" and params["uri"] == "kn://capabilities":
        item = result["contents"][0]
        manifest = decode_json(item["text"].encode("utf-8"))
        tools = manifest["tools"]["tools"]
    else:
        return
    for tool in tools:
        if tool["name"] != "timeline.query":
            continue
        fields = tool["inputSchema"].get("properties")
        if isinstance(fields, dict) and fields.get("limit") == {
                "type": "string", "pattern": "^([1-9]|[1-5][0-9]|6[0-4])$", "default": "50"}:
            fields["limit"].update(pattern="^(ask|[1-9]|[1-5][0-9]|6[0-4])$",
                                   description="Use ask to choose the event limit in a form before admission.")
            if method == "resources/read":
                item["text"] = json.dumps(manifest, separators=(",", ":"))


def resolve_limit(identity, params, form):
    """Handle MRTR locally. Only the explicit numeric limit can cross to the session."""
    invalid = rpc_error(identity, -32602, "invalid timeline limit response or missing form capability")
    arguments = params.get("arguments", {})
    if params["name"] != "timeline.query" or arguments.get("limit") != "ask":
        return invalid if "inputResponses" in params else None
    responses = params.pop("inputResponses", {})
    if not form or not isinstance(responses, dict):
        return invalid
    if "window" not in responses:
        schema = {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 64}},
                  "required": ["limit"]}
        question = {"method": "elicitation/create", "params": {
            "mode": "form", "message": "How many timeline events should this query request?", "requestedSchema": schema}}
        return {"jsonrpc": "2.0", "id": identity, "result": {
            "resultType": "input_required", "inputRequests": {"window": question},
            "_meta": {"io.modelcontextprotocol/serverInfo": BRIDGE_INFO}}}
    answer = responses["window"]
    if not isinstance(answer, dict):
        return invalid
    action = answer.get("action")
    if action in ("cancel", "decline") and "content" not in answer:
        status = "input_cancelled" if action == "cancel" else "input_declined"
        result = {"status": status, "automatic_retry": False}
        return completed(identity, {"isError": True, "structuredContent": result, "content": [
            {"type": "text", "text": json.dumps(result, separators=(",", ":"))}]})
    content = answer.get("content")
    if action != "accept" or not isinstance(content, dict) or content.keys() != {"limit"}:
        return invalid
    limit = content["limit"]
    if type(limit) is not int or not 1 <= limit <= 64:
        return invalid
    params["arguments"] = dict(arguments, limit=str(limit))
    return None


def valid_catalog(entries, key, allowed):
    if not isinstance(entries, list):
        return False
    seen = set()
    for item in entries:
        if not isinstance(item, dict) or item.get(key) not in allowed or item[key] in seen:
            return False
        seen.add(item[key])
        if not isinstance(item.get("name"), str) or not item["name"]:
            return False
        if key == "name":
            # Older listeners omit outputSchema. Both retained tools return
            # objects, including their structured denial and recovery results.
            for field in ("inputSchema", "outputSchema"):
                if field == "outputSchema" and field not in item:
                    continue
                schema = item.get(field)
                if not isinstance(schema, dict) or schema.get("type") != "object":
                    return False
    return True


def valid_operation_id(record):
    value = record.get("operation_id")
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def retained_resource(uri, items):
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        return False
    item = items[0]
    if (item.get("uri") != uri or item.get("mimeType") != "application/json"
            or "blob" in item or not isinstance(item.get("text"), str)):
        return False
    try:
        value = decode_json(item["text"].encode("utf-8"))
    except (ValueError, RecursionError):
        return False
    if not isinstance(value, dict):
        return False
    if uri == "kn://operations/next":
        return (value.get("schema") == "kn.mcp_query_reservation.v1" and value.get("tool") == "timeline.query"
                and valid_operation_id(value) and value.get("admitted") is False and value.get("automatic_retry") is False)
    catalog = value.get("tools")
    return (value.get("server") == "knlivedbg" and value.get("scope") in ("observe_target", "observe_source")
            and value.get("writeEnabled") is False and isinstance(catalog, dict)
            and valid_catalog(catalog.get("tools"), "name", TOOLS))


def valid_receipt(value, arguments):
    return (isinstance(value, dict) and value.get("schema") == "kn.mcp_operation.v1"
            and valid_operation_id(value) and isinstance(value.get("state"), str) and bool(value["state"])
            and value.get("automatic_retry") is False
            and ("operation_id" not in arguments or value["operation_id"] == arguments["operation_id"]))


def retained_result(method, params, result):
    """Only translate complete responses from the retained observation surface."""
    if not isinstance(result, dict) or result.get("resultType", "complete") != "complete":
        return False
    fields = result.keys() - {"resultType"}
    if method == "tools/list":
        return fields == {"tools"} and valid_catalog(result["tools"], "name", TOOLS)
    if method == "resources/list":
        return fields == {"resources"} and valid_catalog(result["resources"], "uri", RESOURCES)
    if method == "resources/read":
        return fields == {"contents"} and retained_resource(params["uri"], result["contents"])
    if method != "tools/call" or fields - {"content", "structuredContent", "isError", "_meta"}:
        return False
    arguments = params.get("arguments", {})
    if params.get("name") == "operations.get" and result.get("isError") is False:
        if "operation_id" not in arguments or not valid_receipt(result.get("structuredContent"), arguments):
            return False
    if "_meta" in result:
        meta = result["_meta"]
        if not isinstance(meta, dict) or meta.keys() != {"knlivedbg/operation"}:
            return False
        if not valid_receipt(meta["knlivedbg/operation"], arguments):
            return False
    content = result.get("content")
    return (isinstance(content, list) and bool(content) and type(result.get("isError")) is bool
            and isinstance(result.get("structuredContent", {}), dict)
            and all(isinstance(item, dict) and item.get("type") == "text"
                    and isinstance(item.get("text"), str) for item in content))


def native_body(result):
    """Remove only the native envelope. Keep any operation receipt for validation."""
    if not isinstance(result, dict) or not isinstance(result.get("_meta"), dict):
        return None
    meta = dict(result["_meta"])
    if meta.pop(SERVER_INFO, None) != {"name": "knlivedbg", "version": "0.1.0"}:
        return None
    body = {k: v for k, v in result.items() if k not in ("_meta", "resultType")}
    if meta:
        body["_meta"] = meta
    return body


def valid_task(body, expected_id, initial):
    identity = body.get("taskId")
    if (not isinstance(identity, str) or not re.fullmatch("[0-9a-f]{32}", identity)
            or expected_id is not None and expected_id != identity
            or type(body.get("ttlMs")) is not int or not 0 < body["ttlMs"] <= 300000):
        return False
    for key in ("createdAt", "lastUpdatedAt"):
        stamp = body.get(key)
        if not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{4}(-[0-9]{2}){2}T[0-9]{2}(:[0-9]{2}){2}\.[0-9]{3}Z", stamp):
            return False
        try:
            datetime.fromisoformat(stamp[:-1])
        except ValueError:
            return False
    extra = body.keys() - {"taskId", "createdAt", "lastUpdatedAt", "ttlMs", "status"}
    if body.get("status") == "working":
        return extra == {"pollIntervalMs"} and type(body["pollIntervalMs"]) is int and body["pollIntervalMs"] == 1000
    if initial:
        return False
    if body.get("status") == "cancelled":
        return not extra
    if body.get("status") != "completed" or extra != {"result"}:
        return False
    nested = native_body(body["result"])
    query = {"name": "timeline.query", "arguments": {"operation_id": identity}}
    return (nested is not None and body["result"].get("resultType") == "complete" and "_meta" in nested
            and retained_result("tools/call", query, nested))


def native_result(method, args, result):
    body = native_body(result)
    if body is None:
        return None
    if result.get("resultType") == "task":
        if (method == "tools/call" and args["name"] == "timeline.query"
                and valid_task(body, args.get("arguments", {}).get("operation_id"), True)):
            return body
        return None
    if result.get("resultType") != "complete":
        return None
    if method == "server/discover":
        basic = {"tools": {}, "resources": {}}
        if (body.keys() != {"supportedVersions", "capabilities"}
                or body["supportedVersions"] != [STDIO_PROTOCOL, PROTOCOL]
                or body["capabilities"] not in (basic, dict(basic, extensions={TASKS: {}}))):
            return None
        return dict(body, supportedVersions=[STDIO_PROTOCOL])
    if method == "tasks/get":
        return body if valid_task(body, args["taskId"], False) else None
    if method in ("tasks/update", "tasks/cancel"):
        return body if not body else None
    return body if retained_result(method, args, body) else None


def missing_tasks(identity):
    reply = rpc_error(identity, -32021, "missing tasks capability")
    reply["error"]["data"] = {"requiredCapabilities": {"extensions": {TASKS: {}}}}
    return reply


def task_declaration():
    return {PER_REQUEST[0]: STDIO_PROTOCOL, PER_REQUEST[1]: {"extensions": {TASKS: {}}}, PER_REQUEST[2]: BRIDGE_INFO}


def stream_events(response):
    """Read the listener's one-JSON-line SSE frames. Never accept an unfinished event."""
    data = None
    while True:
        line = response.readline(LIMIT + 1)
        if not line or len(line) > LIMIT or not line.endswith(b"\n"):
            raise ValueError("event stream interrupted")
        line = line[:-1].removesuffix(b"\r")
        if not line:
            if data is not None:
                yield decode_json(data)
                data = None
        elif line.startswith(b":"):
            continue
        elif data is None and line.startswith(b"data:"):
            data = line[5:]
        else:
            raise ValueError("unexpected event format")


class ResponseStream(threading.Thread):
    """One upstream POST and one stdio request ID. No automatic reconnect."""

    error_statuses = (400, 406, 429, 500)

    def __init__(self, adapter, identity, sequence):
        super().__init__()
        self.adapter, self.identity, self.sequence = adapter, identity, sequence
        self.upstream = adapter.upstream
        self.guard = self.upstream.stream_guard()
        self.finished = False
        self.stopped = False
        self.socket = None

    def cancel(self):
        # Serialize cancellation with output. Wake a blocked TLS read, including
        # the case where HTTPConnection has given the socket to HTTPResponse.
        with self.adapter.output_lock:
            self.stopped = True
            if self.socket is not None:
                try:
                    socket.socket.shutdown(self.socket, socket.SHUT_RDWR)
                except OSError:
                    pass
        self.join()

    def emit(self, message, *, local=False):
        with self.adapter.output_lock:
            if not self.stopped:
                if local:
                    self.adapter.output(message)
                else:
                    self.adapter.forward(message)
                self.finished = "id" in message or message.get("method") == "notifications/cancelled"
                if message.get("method") == ACKNOWLEDGED:
                    self.acknowledged = True

    def headers(self, params):
        headers = {"Authorization": self.upstream.authorization, "Accept": ACCEPT, "Content-Type": "application/json",
                   "MCP-Protocol-Version": STDIO_PROTOCOL, "Mcp-Method": self.method}
        if self.method == "tools/call":
            headers["Mcp-Name"] = params["name"]
        return headers

    def begin_events(self):
        return True

    def listen(self, connection, params, body):
        with self.adapter.output_lock:
            if self.stopped:
                return
            self.socket = connection.sock
        connection.request("POST", "/mcp/", body, self.headers(params))
        with connection.getresponse() as response:
            self.upstream.check_status(response.status)
            if response.getheader("Mcp-Session-Id") is not None:
                raise ValueError
            if len(response.headers.get_all("Content-Type", [])) != 1:
                raise ValueError
            media = response.headers.get_content_type()
            if media == "application/json":
                data = response.read(LIMIT + 1)
                if len(data) > LIMIT:
                    raise ValueError
                reply = decode_json(data)
                self.check(reply)
                if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0"
                        or type(reply.get("id")) is not type(self.sequence) or reply["id"] != self.sequence):
                    raise ValueError
                if response.status == 200 and self.method == "tools/call" and "result" in reply:
                    self.emit(self.translate(reply))
                    return
                if (response.status not in self.error_statuses or "result" in reply
                        or not isinstance(reply.get("error"), dict)):
                    raise ValueError
                code = reply["error"].get("code")
                if type(code) is not int or code not in (-32602, -32000, -32603, -32021):
                    raise ValueError
                self.emit(missing_tasks(self.identity) if code == -32021 and self.method == LISTEN else
                          rpc_error(self.identity, code, "observation stream unavailable"))
                return
            if response.status != 200 or media != "text/event-stream":
                raise ValueError
            if not self.begin_events():
                return
            for event in stream_events(response):
                if self.stopped:
                    return
                self.check(event)
                local = self.translate(event)
                self.emit(local)
                if "result" in local:
                    return

    def check(self, event):
        self.upstream.check_reply(event)

    def run(self):
        try:
            params = self.params()
            message = {"jsonrpc": "2.0", "id": self.sequence, "method": self.method, "params": params}
            body = json.dumps(message, separators=(",", ":"), allow_nan=False).encode()
            if len(body) > LIMIT:
                raise ValueError
            if self.stopped:
                return
            with self.guard, self.upstream.connection(self.timeout) as connection:
                self.listen(connection, params, body)
        except (ValueError, OSError, http.client.HTTPException, RecursionError, AccessFailure):
            self.failure()
        finally:
            with self.adapter.output_lock:
                self.socket = None


class TaskSubscription(ResponseStream):
    method = LISTEN
    timeout = 8

    def __init__(self, adapter, identity, sequence, tasks):
        super().__init__(adapter, identity, sequence)
        self.tasks = tasks
        self.acknowledged = False
        self.observed = {}

    def params(self):
        return {"_meta": task_declaration(), "notifications": {"taskIds": self.tasks}}

    def failure(self):
        if self.acknowledged:
            self.emit({"jsonrpc": "2.0", "method": "notifications/cancelled",
                       "params": {"requestId": self.identity, "_meta": {SUBSCRIPTION: self.identity}}}, local=True)
        else:
            self.emit(rpc_error(self.identity, -32603, "task stream unavailable"), local=True)

    def translate(self, event):
        if not isinstance(event, dict) or event.get("jsonrpc") != "2.0":
            raise ValueError
        upstream_meta = {SUBSCRIPTION: self.sequence}
        local_meta = {SUBSCRIPTION: self.identity}
        if "result" in event:
            body = event["result"]
            if (not self.acknowledged or set(event) != {"jsonrpc", "id", "result"}
                    or type(event["id"]) is not int or event["id"] != self.sequence
                    or body != {"resultType": "complete", "_meta": upstream_meta}
                    or type(body["_meta"][SUBSCRIPTION]) is not int):
                raise ValueError
            return completed(self.identity, {"_meta": local_meta})
        params = event.get("params")
        if (set(event) != {"jsonrpc", "method", "params"} or not isinstance(params, dict)
                or params.get("_meta") != upstream_meta or type(params["_meta"][SUBSCRIPTION]) is not int):
            raise ValueError
        if not self.acknowledged:
            if (event["method"] != ACKNOWLEDGED
                    or params != {"_meta": upstream_meta, "notifications": {"taskIds": self.tasks}}):
                raise ValueError
        else:
            task = params.get("taskId")
            state = {k: v for k, v in params.items() if k != "_meta"}
            if (event["method"] != "notifications/tasks" or task not in self.tasks
                    or not valid_task(state, task, False)):
                raise ValueError
            previous = self.observed.get(task)
            if previous and (previous["status"] != "working" or previous["createdAt"] != state["createdAt"]
                             or previous["ttlMs"] != state["ttlMs"]):
                raise ValueError
            self.observed[task] = state
        return dict(event, params=dict(params, _meta=local_meta))

class ProgressQuery(ResponseStream):
    method = "tools/call"
    timeout = 45

    def __init__(self, adapter, identity, sequence, token, args):
        super().__init__(adapter, identity, sequence)
        self.token, self.args = token, args
        # Never send the caller's token or other arbitrary metadata upstream.
        self.remote_token = secrets.token_hex(16)
        self.stage = 0

    def params(self):
        meta = {PER_REQUEST[0]: STDIO_PROTOCOL, PER_REQUEST[1]: {}, PER_REQUEST[2]: BRIDGE_INFO,
                "progressToken": self.remote_token}
        return dict(self.args, _meta=meta)

    def failure(self):
        self.emit(rpc_error(self.identity, -32603,
                            "query response unavailable. Check any saved operation ID before retrying."), local=True)

    def result(self, raw):
        body = native_result(self.method, self.args, raw)
        if (body is None or raw["resultType"] != "complete" or
                ("operation_id" in self.args.get("arguments", {}) and not body["isError"] and "_meta" not in body)):
            raise ValueError
        return completed(self.identity, body)

    def translate(self, event):
        if not isinstance(event, dict) or event.get("jsonrpc") != "2.0":
            raise ValueError
        if "result" in event:
            if (set(event) != {"jsonrpc", "id", "result"} or type(event["id"]) is not type(self.sequence)
                    or event["id"] != self.sequence):
                raise ValueError
            return self.result(event["result"])
        params = event.get("params")
        if (set(event) != {"jsonrpc", "method", "params"} or event["method"] != PROGRESS
                or not isinstance(params, dict) or set(params) != {"progressToken", "progress", "message"}
                or params["progressToken"] != self.remote_token):
            raise ValueError
        value = params["progress"]
        if (type(value) is not int or value <= self.stage or value not in STAGES
                or params["message"] != STAGES[value]):
            raise ValueError
        self.stage = value
        return dict(event, params=dict(params, progressToken=self.token))


class SessionProgress(ProgressQuery):
    """Keep the session and OAuth generation that admitted this query."""

    # Session parameter errors can also arrive in a successful HTTP response.
    error_statuses = (200, *ResponseStream.error_statuses)

    def __init__(self, adapter, identity, sequence, token, args):
        super().__init__(adapter, identity, sequence, token, args)
        self.session = self.upstream.session
        self.cancel_guard = self.upstream.stream_guard()
        self.streaming = self.cancel_requested = False

    def params(self):
        return dict(self.args, _meta={"progressToken": self.remote_token})

    def headers(self, params=None):
        return {"Authorization": self.upstream.authorization, "Accept": ACCEPT, "Content-Type": "application/json",
                "MCP-Protocol-Version": PROTOCOL, "Mcp-Session-Id": self.session}

    def result(self, raw):
        if (not retained_result(self.method, self.args, raw) or "resultType" in raw or
                ("operation_id" in self.args.get("arguments", {}) and not raw["isError"] and "_meta" not in raw)):
            raise ValueError
        return {"jsonrpc": "2.0", "id": self.identity, "result": raw}

    def post_cancel(self):
        # Best effort. An empty 202 says nothing about the operation's outcome.
        # Never renew, retry, or send a caller's reason on this path.
        message = {"jsonrpc": "2.0", "method": CANCEL, "params": {"requestId": self.sequence}}
        try:
            with self.upstream.connection(5) as connection:
                connection.request("POST", "/mcp/", json.dumps(message).encode(), self.headers())
                with connection.getresponse() as response:
                    self.upstream.check_status(response.status)
        except (OSError, ValueError, http.client.HTTPException, AccessFailure):
            pass

    def begin_events(self):
        # A second connection could overtake the query. Its SSE headers are
        # evidence that the listener has installed the cancellable request.
        with self.adapter.output_lock:
            if not self.cancel_requested:
                self.streaming = True
                return True
        self.post_cancel()
        return False

    def stop_scan(self):
        with self.adapter.output_lock:
            if self.finished or self.stopped:
                return
            self.stopped = self.cancel_requested = True
            if not self.streaming:
                return
        with self.cancel_guard:
            self.post_cancel()
        self.cancel()


def valid_progress_token(token):
    if type(token) is int:
        return len(str(abs(token))) <= 256
    return isinstance(token, str) and len(token.encode("utf-16-le")) <= 512


class StdioAdapter:
    """Translate stdio calls to the authenticated retained observation listener."""

    def __init__(self, upstream, output=None, *, protected_output=None):
        self.upstream = upstream
        self.sequence = 0
        self.streams = {}
        # Only the two retained tools and two resource URIs can be forwarded.
        # Remember one boundary per route and catalog shape, never the body.
        self.cursors = {}
        self.output = output
        self.protected_output = protected_output
        self.output_lock = threading.Lock()

    def forward(self, reply):
        # The stdio writer checks after encoding. Preserve the one-argument
        # event callback and synchronous returns for embedded clients.
        if self.protected_output is not None:
            self.protected_output(reply)
        else:
            self.upstream.current_token()
            self.output(reply)

    def close(self):
        for stream in self.streams.values():
            if isinstance(stream, ProgressQuery):
                # A one-shot caller can close stdin immediately after its POST.
                stream.join(timeout=45)
            stream.cancel()
        self.streams.clear()

    def launch(self, identity, kind, *arguments):
        running = [stream for stream in self.streams.values() if isinstance(stream, kind)]
        if issubclass(kind, ProgressQuery) and any(stream.token == arguments[0] for stream in running):
            return rpc_error(identity, -32602, "progress token in use")
        if self.output is None or len(running) >= 2:
            return rpc_error(identity, -32000, "stream unavailable")
        self.upstream.prepare_access()
        self.sequence += 1
        sequence = secrets.token_hex(16) if kind is SessionProgress else self.sequence
        stream = kind(self, identity, sequence, *arguments)
        try:
            stream.start()
        except RuntimeError:
            return rpc_error(identity, -32000, "stream unavailable")
        self.streams[identity] = stream
        return None

    def reap(self):
        with self.output_lock:
            self.streams = {key: stream for key, stream in self.streams.items()
                            if not stream.finished and stream.is_alive()}

    def request(self, message):
        if not isinstance(message, dict):
            return rpc_error(None, -32600, "expected one JSON-RPC request")
        identity, method = message.get("id"), message.get("method")
        if (message.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method
                or ("id" in message and type(identity) not in (int, str))
                or set(message) - {"jsonrpc", "method", "params", "id"}):
            return rpc_error(None, -32600, "invalid JSON-RPC request")
        self.reap()
        params = message.get("params")
        if "id" not in message:
            if method == CANCEL and isinstance(params, dict):
                key = params.get("requestId")
                if type(key) in (int, str) and key in self.streams and isinstance(params.get("reason", ""), str):
                    self.streams.pop(key).cancel()
            return None
        if identity in self.streams:
            return rpc_error(None, -32600, "request ID in use")
        meta = params.get("_meta") if isinstance(params, dict) else None
        version_key, capabilities_key, info_key = PER_REQUEST
        if (not isinstance(meta, dict) or not isinstance(meta.get(version_key), str)
                or not isinstance(meta.get(capabilities_key), dict)):
            return rpc_error(identity, -32602, "every request requires a protocol version and client capabilities")
        version = meta[version_key]
        if version != STDIO_PROTOCOL:
            reply = rpc_error(identity, -32022, "unsupported protocol version")
            reply["error"]["data"] = {"supported": [STDIO_PROTOCOL], "requested": version}
            return reply
        if "progressToken" in meta and not valid_progress_token(meta["progressToken"]):
            return rpc_error(identity, -32602, "progressToken requires a bounded string or integer")
        info = meta.get(info_key)
        if info_key in meta and (not isinstance(info, dict) or not isinstance(info.get("name"), str)
                                 or not isinstance(info.get("version"), str)):
            return rpc_error(identity, -32602, "invalid clientInfo")
        # Build the selected upstream metadata afresh below.
        args = {key: value for key, value in params.items() if key != "_meta"}
        form = supports_form(meta[capabilities_key])
        extensions = meta[capabilities_key].get("extensions", {})
        if not isinstance(extensions, dict) or not isinstance(extensions.get(TASKS, {}), dict):
            return rpc_error(identity, -32602, "invalid extensions")
        tasks = TASKS in extensions
        paging = False
        if method in CATALOGS:
            flag = meta.get(PAGINATE, False)
            route = method, tasks, form if method == "tools/list" else False
            previous = self.cursors.get(route)
            if (type(flag) is not bool or set(args) - {"cursor"} or
                    ("cursor" in args and (meta.get(PAGINATE) is False or not previous or args["cursor"] != previous[0]))):
                return rpc_error(identity, -32602, "invalid catalog cursor or pagination parameters")
            paging = flag or "cursor" in args
        elif method in ("server/discover", "ping", "resources/templates/list"):
            if args:
                return rpc_error(identity, -32602, "unexpected parameters")
            if method == "server/discover" and not tasks:
                return completed(identity, {"supportedVersions": [STDIO_PROTOCOL],
                                            "capabilities": {"tools": {}, "resources": {}}})
            if method == "ping":
                return completed(identity, {})
            if method == "resources/templates/list":
                if type(meta.get(PAGINATE, False)) is not bool:
                    return rpc_error(identity, -32602, "invalid pagination option")
                return completed(identity, {"resourceTemplates": []})
        elif method == "tools/call":
            if (not permitted(method, args) or set(args) - {"name", "arguments", "inputResponses"}
                    or not isinstance(args.get("arguments", {}), dict)):
                return rpc_error(identity, -32602, "invalid retained tool call")
            local = resolve_limit(identity, args, form)
            if local is not None:
                return local
            if not tasks and args["name"] == "timeline.query" and "progressToken" in meta:
                return self.launch(identity, ProgressQuery, meta["progressToken"], args)
        elif method == "resources/read":
            if set(args) != {"uri"} or not permitted(method, args):
                return rpc_error(identity, -32602, "unknown retained resource")
        elif method == LISTEN:
            if not tasks:
                return missing_tasks(identity)
            filters = args.get("notifications")
            ids = filters.get("taskIds") if isinstance(filters, dict) else None
            if (set(args) != {"notifications"} or not isinstance(ids, list) or not 1 <= len(ids) <= 8
                    or not all(isinstance(x, str) and re.fullmatch("[0-9a-f]{32}", x) for x in ids)
                    or len(set(ids)) != len(ids)):
                return rpc_error(identity, -32602, "expected one to eight distinct task IDs")
            if len(json.dumps(identity)) > 256:
                return rpc_error(None, -32600, "subscription ID too long")
            return self.launch(identity, TaskSubscription, ids)
        elif method in TASK_METHODS:
            if not tasks:
                return missing_tasks(identity)
            keys = {"taskId", "inputResponses"} if method == "tasks/update" else {"taskId"}
            if (set(args) != keys or not isinstance(args["taskId"], str)
                    or not re.fullmatch("[0-9a-f]{32}", args["taskId"])
                    or not isinstance(args.get("inputResponses", {}), dict)):
                return rpc_error(identity, -32602, "invalid task parameters")
        else:
            return rpc_error(identity, -32601, "method outside retained-evidence access")

        if not tasks and not self.upstream.open_for_bridge():
            return rpc_error(identity, -32603, "could not initialize the HTTPS observation session")
        self.sequence += 1
        message = {"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": args}
        # Rebuild the metadata from the selected route. Only forward the
        # recognized boolean on the initial page, never arbitrary client keys.
        if tasks or (paging and "cursor" not in args):
            upstream_meta = task_declaration() if tasks else {}
            if paging and "cursor" not in args:
                upstream_meta[PAGINATE] = True
            message["params"] = dict(args, _meta=upstream_meta)
        if tasks:
            self.upstream.prepare_access()
            reply = self.upstream._post(message, per_request=True)
        else:
            reply = self.upstream.request(message)
        error = reply.get("error")
        if isinstance(error, dict) and error.get("code") in (-32602, -32002):
            return rpc_error(identity, -32602, "observation endpoint rejected the parameters")
        if tasks and isinstance(error, dict) and error.get("code") == -32021:
            return missing_tasks(identity)
        raw = reply.get("result")
        if paging and isinstance(raw, dict) and "nextCursor" in raw:
            cursor = raw["nextCursor"]
            # Cursors are opaque. Even an empty string identifies another page.
            if "cursor" in args or not isinstance(cursor, str):
                return rpc_error(identity, -32603, "invalid catalog continuation")
            raw = {key: value for key, value in raw.items() if key != "nextCursor"}
        else:
            cursor = None
        body = native_result(method, args, raw) if tasks else raw if retained_result(method, args, raw) else None
        if body is None:
            return rpc_error(identity, -32603, "observation reply unavailable. Check any saved operation ID before retrying.")
        if form:
            offer_limit_form(method, args, body)
        # Check what can actually be forwarded. Re-encoding embedded JSON can
        # turn escapes into literal credentials. Rejected upstream errors stay local.
        self.upstream.check_reply(reply)
        if paging:
            field, key = CATALOGS[method]
            entries = body[field]
            if cursor is not None:
                if len(entries) != 1:
                    return rpc_error(identity, -32603, "invalid catalog boundary")
                self.cursors[route] = cursor, entries[0][key]
                body["nextCursor"] = cursor
            elif "cursor" in args:
                if len(entries) != 1 or entries[0][key] == previous[1]:
                    return rpc_error(identity, -32603, "invalid catalog continuation")
            else:
                self.cursors.pop(route, None)
        response = completed(identity, body, raw["resultType"] if tasks else "complete")
        if self.protected_output is None:
            return response
        with self.output_lock:
            self.forward(response)


class SessionAdapter(StdioAdapter):
    """Multiplex only explicitly requested progress on the 2025 stdio session."""

    def progress(self, identity, token, args):
        return self.launch(identity, SessionProgress, token, args)

    def request(self, message):
        self.reap()
        if isinstance(message, dict):
            method, identity = message.get("method"), message.get("id")
            if method == CANCEL and "id" not in message:
                params = message.get("params")
                if (message.get("jsonrpc") == "2.0" and set(message) == {"jsonrpc", "method", "params"}
                        and isinstance(params, dict) and not set(params) - {"requestId", "reason", "_meta"}
                        and isinstance(params.get("reason", ""), str) and isinstance(params.get("_meta", {}), dict)
                        and not any(k in params.get("_meta", {}) for k in PER_REQUEST)
                        and type(params.get("requestId")) in (int, str)):
                    stream = self.streams.get(params["requestId"])
                    if stream is not None:
                        stream.stop_scan()
                return None
            if type(identity) in (int, str):
                if identity in self.streams:
                    return rpc_error(None, -32600, "request ID in use")
                if method == "initialize" and self.streams:
                    return rpc_error(identity, -32000, "finish active queries before initializing a new session")
        return self.upstream.request(message, progress=self.progress)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--stdio-protocol", choices=(PROTOCOL, STDIO_PROTOCOL), default=PROTOCOL,
                        help="local stdio revision. Tasks use per-request HTTPS. Other calls use " + PROTOCOL)
    parser.add_argument("--ca-file", default=os.environ.get("KNLIVEDBG_TLS_CA"))
    args = parser.parse_args()
    try:
        client = ObserveClient(args.endpoint, os.environ.get("KNLIVEDBG_TOKEN", ""), args.ca_file)
    except (ValueError, OSError):
        parser.exit(2, "Invalid scoped HTTPS endpoint, bearer or CA configuration.\n")
    serve_stdio(client, args.stdio_protocol, parser)


def write_stdio(reply, upstream=None):
    text = json.dumps(reply, separators=(",", ":"), allow_nan=False)
    frame = text.encode("utf-8") + b"\n"
    if upstream is not None:
        # Recheck after translation, waiting for the output lock and encoding.
        upstream.check_frame(text)
    sys.stdout.buffer.write(frame)
    sys.stdout.buffer.flush()


def serve_stdio(client, protocol, parser):
    adapter = StdioAdapter if protocol == STDIO_PROTOCOL else SessionAdapter
    client = adapter(client, write_stdio, protected_output=partial(write_stdio, upstream=client))
    try:
        read_stdio(client, protocol, parser, client.output_lock)
    finally:
        client.close()


def read_stdio(client, protocol, parser, output_lock):
    while line := sys.stdin.buffer.readline(LIMIT + 1):
        if len(line) > LIMIT:
            parser.exit(2, "MCP stdio frame exceeds 1 MiB.\n")
        try:
            message = decode_json(line)
            reply = client.request(message)
            if protocol == PROTOCOL and reply is not None:
                with output_lock:
                    client.forward(reply)
                continue
        except AccessFailure as exc:
            reply = rpc_error(message["id"], -32000, str(exc)) if "id" in message else None
        except (ValueError, RecursionError):
            reply = rpc_error(None, -32700, "invalid JSON")
        if reply is not None:
            with output_lock:
                write_stdio(reply)


if __name__ == "__main__":
    main()
