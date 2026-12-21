"""MCP stdio client for a single HTTPS retained-evidence listener."""

import argparse
from datetime import date
import http.client
import ipaddress
import json
import math
import os
import re
import ssl
import sys


LIMIT = 1024 * 1024
PROTOCOL = "2025-06-18"
STDIO_PROTOCOL = "2026-07-28"
BRIDGE_INFO = {"name": "knlivedbg-observe-stdio", "version": "1.0"}
TOOLS = ("timeline.query", "operations.get")
RESOURCES = ("kn://capabilities", "kn://operations/next")
PER_REQUEST = ("io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientCapabilities",
               "io.modelcontextprotocol/clientInfo")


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

    def check_status(self, status):
        pass

    def check_reply(self, reply):
        # Inspect decoded values, including escaped diagnostics, for both client types.
        if self.token and self.token in json.dumps(reply, separators=(",", ":")):
            self.session = None
            self.token = None
            raise AccessFailure("Sensitive response withheld. Restart this client to sign in again.")

    def request(self, message):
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

        response = self._post(message)
        return None if notification else response

    def _post(self, message):
        method, identity = message["method"], message.get("id")
        notification = "id" not in message
        headers = {"Authorization": self.authorization, "Content-Type": "application/json", "Accept": "application/json"}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
            headers["MCP-Protocol-Version"] = PROTOCOL
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=45)
        try:
            # One POST to the selected authority. Never follow a Location or replay a failed request.
            body = json.dumps(message, separators=(",", ":"), allow_nan=False).encode("utf-8")
            if len(body) > LIMIT:
                raise ValueError("request exceeds limit")
            conn.request("POST", "/mcp/", body, headers)
            response = conn.getresponse()
            self.check_status(response.status)
            if notification and response.status == 202:
                return None
            if notification or response.status != 200:
                return rpc_error(identity, -32000, f"HTTPS endpoint returned HTTP {response.status}")
            payload = response.read(LIMIT + 1)
            if len(payload) > LIMIT:
                raise ValueError("response exceeds limit")
            reply = decode_json(payload)
            if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0" or type(reply.get("id")) is not type(identity)
                    or reply["id"] != identity or (("result" in reply) == ("error" in reply))):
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
        except (ValueError, OSError, http.client.HTTPException, RecursionError):
            return rpc_error(identity, -32000, "HTTPS request failed; check trust, endpoint and session")
        finally:
            conn.close()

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

    @property
    def authorization(self):
        if not self.token:
            raise AccessFailure("Access ended. Restart the observation client.")
        return "Bearer " + self.token


def completed(identity, result):
    # Completion describes this RPC. Preserve the controller's own outcome,
    # including an unknown outcome after a dispatch timeout.
    meta = dict(result.get("_meta", {}))
    meta["io.modelcontextprotocol/serverInfo"] = BRIDGE_INFO
    return {"jsonrpc": "2.0", "id": identity, "result": dict(result, resultType="complete", _meta=meta)}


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
            schema = item.get("inputSchema")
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


class StdioAdapter:
    """2026 stdio on one side, an authenticated 2025 observe client on the other."""

    def __init__(self, upstream):
        self.upstream = upstream
        self.sequence = 0

    def request(self, message):
        if not isinstance(message, dict):
            return rpc_error(None, -32600, "expected one JSON-RPC request")
        identity, method = message.get("id"), message.get("method")
        if (message.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method
                or ("id" in message and type(identity) not in (int, str))
                or set(message) - {"jsonrpc", "method", "params", "id"}):
            return rpc_error(None, -32600, "invalid JSON-RPC request")
        if "id" not in message:
            # No subscriptions or client notifications are forwarded.
            return None
        params = message.get("params")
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
        info = meta.get(info_key)
        if info_key in meta and (not isinstance(info, dict) or not isinstance(info.get("name"), str)
                                 or not isinstance(info.get("version"), str)):
            return rpc_error(identity, -32602, "invalid clientInfo")
        # Nothing in a client's metadata selects a bearer, target or backend
        # protocol. Drop it before crossing the local stdio boundary.
        args = {key: value for key, value in params.items() if key != "_meta"}
        form = supports_form(meta[capabilities_key])
        if method in ("server/discover", "ping", "resources/templates/list", "tools/list", "resources/list"):
            if args:
                return rpc_error(identity, -32602, "unexpected parameters")
            if method == "server/discover":
                return completed(identity, {"supportedVersions": [STDIO_PROTOCOL],
                                            "capabilities": {"tools": {}, "resources": {}}})
            if method == "ping":
                return completed(identity, {})
            if method == "resources/templates/list":
                return completed(identity, {"resourceTemplates": []})
        elif method == "tools/call":
            if (not permitted(method, args) or set(args) - {"name", "arguments", "inputResponses"}
                    or not isinstance(args.get("arguments", {}), dict)):
                return rpc_error(identity, -32602, "invalid retained tool call")
            local = resolve_limit(identity, args, form)
            if local is not None:
                return local
        elif method == "resources/read":
            if set(args) != {"uri"} or not permitted(method, args):
                return rpc_error(identity, -32602, "unknown retained resource")
        else:
            return rpc_error(identity, -32601, "method outside retained-evidence access")

        if not self.upstream.open_for_bridge():
            return rpc_error(identity, -32603, "could not initialize the HTTPS observation session")
        self.sequence += 1
        reply = self.upstream.request({"jsonrpc": "2.0", "id": self.sequence, "method": method, "params": args})
        error = reply.get("error")
        if isinstance(error, dict) and error.get("code") in (-32602, -32002):
            return rpc_error(identity, -32602, "observation endpoint rejected the parameters")
        if not retained_result(method, args, reply.get("result")):
            return rpc_error(identity, -32603, "observation reply unavailable. Check any saved operation ID before retrying.")
        if form:
            offer_limit_form(method, args, reply["result"])
        # Check what can actually be forwarded. Re-encoding embedded JSON can
        # turn escapes into literal credentials. Rejected upstream errors stay local.
        self.upstream.check_reply(reply)
        return completed(identity, reply["result"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--stdio-protocol", choices=(PROTOCOL, STDIO_PROTOCOL), default=PROTOCOL,
                        help="local stdio revision. The scoped HTTPS endpoint uses " + PROTOCOL)
    parser.add_argument("--ca-file", default=os.environ.get("KNLIVEDBG_TLS_CA"))
    args = parser.parse_args()
    try:
        client = ObserveClient(args.endpoint, os.environ.get("KNLIVEDBG_TOKEN", ""), args.ca_file)
    except (ValueError, OSError):
        parser.exit(2, "Invalid scoped HTTPS endpoint, bearer or CA configuration.\n")
    serve_stdio(client, args.stdio_protocol, parser)


def serve_stdio(client, protocol, parser):
    if protocol == STDIO_PROTOCOL:
        client = StdioAdapter(client)
    while line := sys.stdin.buffer.readline(LIMIT + 1):
        if len(line) > LIMIT:
            parser.exit(2, "MCP stdio frame exceeds 1 MiB.\n")
        try:
            message = decode_json(line)
            reply = client.request(message)
            if protocol == PROTOCOL and reply is not None:
                client.check_reply(reply)
        except AccessFailure as exc:
            reply = rpc_error(message["id"], -32000, str(exc)) if "id" in message else None
        except (ValueError, RecursionError):
            reply = rpc_error(None, -32700, "invalid JSON")
        if reply is not None:
            sys.stdout.buffer.write(json.dumps(reply, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n")
            sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
