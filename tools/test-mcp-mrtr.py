"""Check MRTR form negotiation, independent admission and session translation on loopback."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import runpy
import shutil
import tempfile


HERE = Path(__file__).resolve().parent
H = runpy.run_path(str(HERE / "test-mcp-request-http.py"))
S = runpy.run_path(str(HERE / "test-mcp-stdio-adapter.py"))
T, TLS = H["T"], S["TLS"]
QUERY, LOOKUP, MANIFEST, RECEIPT = (H[k] for k in ("QUERY", "LOOKUP", "MANIFEST", "RECEIPT"))
FORM = {**H["META"], H["CAPS"]: {"elicitation": {"form": {}}}}
COMPAT = {**FORM, H["CAPS"]: {"elicitation": {}}}
ASK = {"inputRequests": {"window": {"method": "elicitation/create", "params": {
    "mode": "form", "message": "How many timeline events should this query request?",
    "requestedSchema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 64}},
                        "required": ["limit"]}}}}}


def answer(limit):
    return {"window": {"action": "accept", "content": {"limit": limit}}}


def invalid_cases(query):
    for unsupported in (None, False, [], {"url": {}}, {"form": True}, {"form": []}):
        meta = {**FORM, H["CAPS"]: {"elicitation": unsupported}}
        yield query, meta
        yield dict(query, inputResponses=answer(1)), meta
    yield query, H["META"]
    yield dict(query, requestState="unexpected"), FORM
    yield dict(query, inputResponses=answer(1), requestState=None), FORM
    yield dict(query, name=LOOKUP, inputResponses=answer(1)), FORM
    yield dict(query, arguments=dict(query["arguments"], limit="1"), inputResponses=answer(2)), FORM
    yield dict(name=QUERY, inputResponses=answer(1)), FORM
    for bad in (None, [], {"window": None}, {"window": {"action": "accept"}},
                {"window": {"action": "decline", "content": {}}}, {"window": {"action": "yes"}},
                {"window": {"action": "accept", "content": {"limit": 1, "operation_id": "b" * 32}}}):
        yield dict(query, inputResponses=bad), FORM
    for bad in (False, True, "", "1", 0, -1, 1.0, 65, 2**64, None, {}, []):
        yield dict(query, inputResponses=answer(bad)), FORM


def check_stop(result, action):
    status = "input_cancelled" if action == "cancel" else "input_declined"
    data = dict(status=status, automatic_retry=False)
    assert result == dict(isError=True, structuredContent=data,
                          content=[dict(type="text", text=json.dumps(data, separators=(",", ":")))])


def check_catalog(tools, ordinary):
    def fields(entries):
        tool, = [item for item in entries["tools"] if item["name"] == QUERY]
        return tool["inputSchema"]["properties"]

    rule = fields(tools)["limit"]
    assert rule["default"] == "50" and "ask" in rule["description"] and rule["type"] == "string"
    assert not re.fullmatch(fields(ordinary)["limit"]["pattern"], "ask")
    for value in ["ask", "0", "01", "ASK", "", *map(str, range(1, 67))]:
        assert bool(re.fullmatch(rule["pattern"], value)) == (value == "ask" or value in map(str, range(1, 65)))
    expected = json.loads(json.dumps(ordinary))
    fields(expected)["limit"] = rule
    assert expected == tools


def run_admitted(server, future, operation, count):
    assert server.cmd("queued") == "queued " + operation
    assert server.cmd("dispatch") == "dispatched " + operation
    assert server.cmd("return") == "returned"
    result = future.result(timeout=15)
    assert not result["isError"]
    receipt = result["_meta"][RECEIPT]
    assert receipt["operation_id"] == operation and receipt["observe_charge"]["requested_events"] == count
    assert receipt["state"] == "succeeded" and not receipt["automatic_retry"]
    return receipt


def http(exe, root):
    owner, peer, audit, unlock = [T["secret"]() for _ in range(4)]
    grants = [(*T["grant"](owner, "ti"), "b" * 32, "73", "100"), T["grant"](peer, "ti"), T["grant"](audit, "ti")]
    access = [(grants[-1][0], "operations")]
    image = root / "operations.knmcpjournal"
    with (T["listener"](exe, root, unlock, grants=grants, access=access) as server,
          ThreadPoolExecutor(max_workers=1) as pool):
        client, other, auditor = [H["Client"](server, key) for key in (owner, peer, audit)]
        legacy = T["Target"](server, owner)
        initial = legacy.caps()
        tools = client.post("tools/list", meta=FORM)
        check_catalog(tools, initial["tools"])
        assert client.read(MANIFEST, meta=COMPAT) == dict(initial, tools=tools)
        assert client.caps() == initial
        assert auditor.post("tools/list", meta=FORM) == auditor.caps()["tools"]
        H["denied"](auditor.call(QUERY, {"limit": "ask"}, meta=FORM), "blocked_by_policy")
        operation = client.reserve()
        saved = image.read_bytes()
        args = dict(operation_id=operation, target_session=legacy.handle, domain="ask", limit="ask")
        query = dict(name=QUERY, arguments=args)
        for identity, extra, meta in [(1, {}, FORM), ("retry", {"inputResponses": {}}, COMPAT),
                                      (3, {"inputResponses": {"unrelated": {}}}, FORM)]:
            assert client.post("tools/call", dict(query, **extra), identity=identity, meta=meta,
                               result_type="input_required") == ASK
        cases = list(invalid_cases(query))
        for index, (params, meta) in enumerate(cases, 10):
            client.post("tools/call", params, identity=index, meta=meta, status=400, error=-32602)
        for action in ("decline", "cancel"):
            stop = dict(query, inputResponses={"window": {"action": action}})
            check_stop(client.post("tools/call", stop, meta=FORM, identity=action), action)
            session = legacy.call("tools/call", dict(stop, arguments=dict(args, limit="1")))
            assert session["error"]["code"] == -32602
        assert legacy.call("tools/call", dict(query, arguments=dict(args, limit="1"),
                                              requestState="unused"))["error"]["code"] == -32602
        H["denied"](legacy.tool(QUERY, args), "invalid_arguments")
        assert legacy.lookup(operation)["state"] == "not_retained"
        retry = dict(query, inputResponses=answer(64))
        H["denied"](client.post("tools/call", dict(retry, arguments=dict(args, target_session="f" * 32)),
                                meta=FORM), "target_session_unavailable")
        H["denied"](client.post("tools/call", dict(retry, arguments=dict(args, source="other")),
                                meta=FORM), "blocked_by_policy")
        H["denied"](other.post("tools/call", dict(retry, arguments=dict(operation_id=operation, limit="ask")),
                               meta=FORM), "reservation_unavailable")
        assert image.read_bytes() == saved and client.caps() == initial
        print(f"HTTP form, {len(cases)} invalid calls, two stops, session mixing and scope changes left the journal and budget intact", flush=True)

        # Two identical "ask" values and an escaped key. Only the top-level limit may change.
        body = json.dumps(dict(jsonrpc="2.0", method="tools/call", id=80, params=dict(retry, _meta=FORM)))
        raw = body.replace('"limit": "ask"', r'"lim\u0069t": "\u0061sk"').encode()
        assert raw != body.encode()
        pending = pool.submit(client.post, "tools/call", retry, identity=80, meta=FORM, raw=raw)
        receipt = run_admitted(server, pending, operation, 64)
        assert legacy.lookup(operation) == receipt
        H["denied"](client.post("tools/call", retry, meta=FORM, identity=81), "reservation_unavailable")
        budget = client.caps()["observe_budget"]
        assert budget["admitted_calls"]["used"] == 1 and budget["requested_events"]["used"] == 64

        # The form conveys no authority. A new session invalidates both the handle and the unused ID.
        unused = client.reserve()
        stale = dict(query, arguments=dict(args, operation_id=unused))
        assert client.post("tools/call", stale, meta=FORM, identity=82, result_type="input_required") == ASK
        legacy.renew()
        stale["inputResponses"] = answer(1)
        H["denied"](client.post("tools/call", stale, meta=FORM, identity=83), "target_session_unavailable")
        stale["arguments"]["target_session"] = legacy.handle
        H["denied"](client.post("tools/call", stale, meta=FORM, identity=84), "reservation_unavailable")
        assert client.caps()["observe_budget"] == budget
    rows = T["read_journal"](root, unlock, scoped=True)[2]
    assert [row["operation_id"] for row in rows] == [operation]
    assert rows[0]["observe_charge"]["requested_events"] == 64
    with T["listener"](exe, root, unlock, grants=grants, access=access) as server:
        client = H["Client"](server, owner)
        handle = client.caps()["target_session"]
        recovered = client.call(LOOKUP, dict(target_session=handle, operation_id=operation))["structuredContent"]
        assert recovered["state"] == "succeeded" and recovered["observe_charge"] == receipt["observe_charge"]
        retry["arguments"]["target_session"] = handle
        H["denied"](client.post("tools/call", retry, meta=FORM, identity=85), "reservation_unavailable")
        assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 0
    print("HTTP upper bound, single admission, duplicate refusal, lease replacement and restart recovery", flush=True)


def static_echo(directory):
    token = T["secret"]()

    def respond(message, observed):
        assert observed[2]
        if message["method"] == "initialize":
            return 200, dict(jsonrpc="2.0", id=message["id"], result=dict(protocolVersion=S["LEGACY"]))
        if message["method"] == "notifications/initialized":
            return 202, None
        assert message["method"] == "resources/read"
        limit = dict(type="string", pattern="^([1-9]|[1-5][0-9]|6[0-4])$", default="50")
        schema = dict(type="object", properties=dict(limit=limit))
        catalog = dict(tools=[dict(name=QUERY, inputSchema=schema)])
        text = json.dumps(dict(server="knlivedbg", scope="observe_source", writeEnabled=False,
                               tools=catalog, diagnostic=token))
        # A single escaped digit such as \u0034 still ends with that digit.
        text = text.replace(token, "".join("\\u%04x" % ord(ch) for ch in token))
        assert token not in text and json.loads(text)["diagnostic"] == token
        result = dict(contents=[dict(uri=MANIFEST, mimeType="application/json", text=text)])
        return 200, dict(jsonrpc="2.0", id=message["id"], result=result)

    with TLS["endpoint_fixture"](directory, token, "valid", responder=respond) as server:
        command = S["command_lines"](server, directory)[0]
        calls = [S["request"]("resources/read", {"uri": MANIFEST}, index, FORM) for index in (1, 2)]
        first, second = S["run"](command, S["encode"](calls), directory, token)
        assert first["error"]["code"] == second["error"]["code"] == -32000
        assert "withheld" in first["error"]["message"] and len(server.seen) == 3
    print("Nested static bearer echo withheld and subsequent POST refused", flush=True)


def stdio(exe, directory):
    owner, unlock = T["secret"](), T["secret"]()
    query = dict(name=QUERY, arguments={"limit": "ask"})
    cases = list(invalid_cases(query))
    local = [S["request"]("tools/call", query, 1, FORM)]
    local += [S["request"]("tools/call", params, i, meta) for i, (params, meta) in enumerate(cases, 10)]
    for action in ("cancel", "decline"):
        local.append(S["request"]("tools/call", dict(query, inputResponses={"window": {"action": action}}),
                                  action, COMPAT))
    with TLS["endpoint_fixture"](directory, owner, "valid") as server:
        for command in S["command_lines"](server, directory):
            replies = S["run"](command, S["encode"](local), directory, owner)
            assert not server.seen and [r["id"] for r in replies] == [r["id"] for r in local]
            assert replies[0]["result"] == dict(ASK, resultType="input_required", _meta={
                S["SERVER"]: {"name": "knlivedbg-observe-stdio", "version": "1.0"}})
            assert all(reply["error"]["code"] == -32602 for reply in replies[1:-2])
            for reply, action in zip(replies[-2:], ("cancel", "decline")):
                check_stop(S["complete"](reply, action), action)
    print("Three stdio entry points handled prompts, invalid responses and stops without an HTTPS POST", flush=True)

    root = directory / "bridge"
    grant = T["grant"](owner)
    with (T["listener"](exe, root, unlock, grants=[grant]) as product,
          S["live_adapter"](directory, product, owner) as (adapter, upstream),
          ThreadPoolExecutor(max_workers=1) as pool):
        def call(method, params, identity):
            return S["complete"](adapter.request(S["request"](method, params, identity, FORM)), identity)

        tools = call("tools/list", {}, 1)
        check_catalog(tools, upstream.pop())
        manifest = call("resources/read", {"uri": MANIFEST}, 2)
        assert json.loads(manifest["contents"][0]["text"])["tools"] == tools
        check_catalog(tools, json.loads(upstream.pop()["contents"][0]["text"])["tools"])
        reservation = call("resources/read", {"uri": H["NEXT"]}, 3)
        assert upstream.pop() == reservation
        operation = json.loads(reservation["contents"][0]["text"])["operation_id"]
        query["arguments"]["operation_id"] = operation
        before = (root / "operations.knmcpjournal").read_bytes()
        question = adapter.request(S["request"]("tools/call", query, 4, COMPAT))
        assert question["result"]["inputRequests"] == ASK["inputRequests"]
        assert not upstream and (root / "operations.knmcpjournal").read_bytes() == before
        retry = dict(query, inputResponses=answer(1))
        pending = pool.submit(call, "tools/call", retry, 5)
        receipt = run_admitted(product, pending, operation, 1)
        assert upstream.pop()["_meta"][RECEIPT] == receipt and query["arguments"]["limit"] == "ask"
        H["denied"](call("tools/call", retry, 6), "reservation_unavailable")
        assert upstream.pop()["isError"]
        assert call("tools/call", dict(name=LOOKUP, arguments=dict(operation_id=operation)), 7)["structuredContent"] == receipt
        assert upstream.pop()["structuredContent"] == receipt
    rows = T["read_journal"](root, unlock, scoped=True)[2]
    assert [row["operation_id"] for row in rows] == [operation]
    print("HTTPS session translation accepted the lower bound once and preserved the original receipt", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl")
    exe = args.exe.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-mrtr-") as temp:
        directory = Path(temp)
        http(exe, directory / "direct")
        TLS["certificates"](directory, args.openssl)
        static_echo(directory)
        stdio(exe, directory)
    assert not directory.exists() and digest == hashlib.sha256(exe.read_bytes()).hexdigest()
    print("MRTR fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
