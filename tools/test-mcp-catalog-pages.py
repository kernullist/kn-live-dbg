"""Check MCP catalog pagination through HTTP.sys, signed authorization and both HTTPS stdio revisions."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
from pathlib import Path
import runpy
import shutil
import tempfile


HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE / "test-mcp-session-bridge.py"))
O = runpy.run_path(str(HERE / "test-mcp-oauth.py"))
F, S, T, W = (B[k] for k in ("F", "S", "T", "W"))
H, N = B["P"]["H"], B["P"]["N"]
TLS, Client = S["TLS"], H["Client"]
TOOLS, RESOURCES = "tools/list", "resources/list"
PROMPTS, TEMPLATES = "prompts/list", "resources/templates/list"
FIELDS = {TOOLS: "tools", RESOURCES: "resources", PROMPTS: "prompts", TEMPLATES: "resourceTemplates"}
PAGE = "knlivedbg/paginate"
START = {"_meta": {PAGE: True}}


def pages(call, method, more):
    """The ordinary listing is the oracle for order, fields and completeness."""
    field = FIELDS[method]
    whole = call(method, {})
    assert set(whole) == {field} and call(method, {"_meta": {PAGE: False}}) == whole
    combined, cursors = [], []
    args = START
    while True:
        page = call(method, args)
        assert call(method, args) == page
        assert isinstance(page[field], list) and (page[field] or not whole[field])
        combined.extend(page[field])
        if "nextCursor" not in page:
            assert set(page) == {field}
            break
        assert set(page) == {field, "nextCursor"} and len(combined) < len(whole[field])
        cursor = page["nextCursor"]
        assert isinstance(cursor, str) and cursor not in cursors
        cursors.append(cursor)
        args = {"cursor": cursor}
    assert bool(cursors) == more and combined == whole[field]
    return whole, cursors


def refused(client, method, params):
    reply = client.call(method, params)
    assert "result" not in reply and reply["error"]["code"] == -32602
    assert "nextCursor" not in json.dumps(reply)


def shared(exe, prior, root):
    secret = T["secret"]()
    if prior:
        with F["listener"](prior, root / "prior", secret) as listener:
            previous = {m: listener.rpc(m) for m in (TOOLS, RESOURCES, PROMPTS)}
            assert listener.rpc(TOOLS, {"cursor": "stale"}) == previous[TOOLS]
    with F["listener"](exe, root / "current", secret) as listener:
        client = F["SourceClient"](listener, secret)
        call = lambda m, p: client.call(m, p)["result"]
        before = client.caps()
        for method in FIELDS:
            full, cursors = pages(call, method, method in (TOOLS, RESOURCES))
            if prior and method != TEMPLATES:
                assert full == previous[method]
            if method == TOOLS:
                assert before["tools"] == full and len(full["tools"]) == 5
                first = cursors[0]
        for bad in ("stale", None, False, [], 1, {}, "", "x" * 513, first + " "):
            refused(client, TOOLS, {"cursor": bad})
        for method in (RESOURCES, PROMPTS, TEMPLATES):
            refused(client, method, {"cursor": first})
        refused(client, TOOLS, {"cursor": first, "_meta": {PAGE: False}})
        refused(client, TOOLS, {"cursor": first, "offset": 0})
        refused(client, TOOLS, {"_meta": {PAGE: 1}})
        assert client.caps() == before and listener.cmd("dispatch") == "refused"
        client.call("initialize")
        refused(client, TOOLS, {"cursor": first})
        assert call(TOOLS, START)["nextCursor"] != first
    print("Session pages reconstructed both lists, empty prompts and templates. Stale and mixed cursors refused", flush=True)


def modern(client, form=False):
    def call(method, params):
        meta = dict(H["META"])
        if form:
            meta[H["CAPS"]] = {"elicitation": {}}
        meta.update(params.get("_meta", {}))
        return client.post(method, {k: v for k, v in params.items() if k != "_meta"}, meta=meta)
    return call


def scoped(exe, root):
    owner, peer, read, audit, unlock = [T["secret"]() for _ in range(5)]
    grants = [(*T["grant"](owner, "ti"), "b" * 32, "73", "100"), T["grant"](peer),
              T["grant"](read), T["grant"](audit)]
    policy = dict(grants=grants, access=[(grants[2][0], "evidence"), (grants[3][0], "operations")])
    with F["listener"](exe, root, unlock, **policy) as server, ThreadPoolExecutor(1) as pool:
        old = F["SourceClient"](server, owner)
        old_list = old.call(TOOLS, START)["result"]
        alice, bob, reader, auditor = [Client(server, token) for token in (owner, peer, read, audit)]
        manifest = alice.caps()
        journal = root / "operations.knmcpjournal"
        before = journal.read_bytes()
        reserved = alice.reserve()
        full, tools = pages(modern(alice), TOOLS, True)
        assert full == manifest["tools"] and tools[0] != old_list["nextCursor"]
        _, resources = pages(modern(alice), RESOURCES, True)
        with_form, form_cursors = pages(modern(alice, True), TOOLS, True)
        assert with_form != full and form_cursors != tools
        for client in (bob, reader, auditor):
            for method in (TOOLS, RESOURCES):
                pages(modern(client), method, client is bob)
            client.post(TOOLS, {"cursor": tools[0]}, status=400, error=-32602)
        for method, cursor in ((TOOLS, old_list["nextCursor"]), (RESOURCES, tools[0]), (TOOLS, resources[0]),
                               (TEMPLATES, tools[0]), (TOOLS, form_cursors[0])):
            alice.post(method, {"cursor": cursor}, status=400, error=-32602)
        for flag in ("true", 1, False, None):
            alice.post(TOOLS, {"cursor": tools[0]}, meta={**H["META"], PAGE: flag}, status=400, error=-32602)
        refused(old, TOOLS, {"cursor": tools[0]})
        assert alice.caps() == manifest and journal.read_bytes() == before
        args = dict(target_session=manifest["target_session"], operation_id=reserved, limit="1")
        job = pool.submit(alice.call, H["QUERY"], args)
        assert server.cmd("queued") == "queued " + reserved
        assert server.cmd("dispatch") == "dispatched " + reserved and server.cmd("return") == "returned"
        assert job.result(timeout=15)["_meta"][H["RECEIPT"]]["operation_id"] == reserved
        assert alice.caps()["observe_budget"]["admitted_calls"]["used"] == 1
        old.call("initialize")
        assert modern(alice)(TOOLS, START)["nextCursor"] == tools[0]
        refused(old, TOOLS, {"cursor": old_list["nextCursor"]})
    with F["listener"](exe, root, unlock, **policy) as server:
        client = Client(server, owner)
        client.post(TOOLS, {"cursor": tools[0]}, status=400, error=-32602)
        assert client.post(TOOLS, meta={**H["META"], PAGE: True})["nextCursor"] != tools[0]
    for path in root.glob("*.jsonl"):
        data = path.read_text("utf-8")
        assert all(k not in data for k in [owner, *tools, *resources, *form_cursors])
    print("Four grants, forms, protocol and restart isolation. Reservation survived and was charged once", flush=True)


def signed(exe, root, openssl):
    root.mkdir()
    issuer = O["Issuer"](root, openssl, F["free_port"]())
    owner = issuer.issue()
    narrower = [issuer.issue(scope=scope) for scope in O["SCOPE"].split()]
    command = [exe, "--self-test", "mcp-oauth-fixture", str(issuer.port), "--tls", "--oauth", *issuer.oauth,
               "--principal", *issuer.grants[0]]
    with W["stdio_process"](command, root, T["secret"](), issuer.tokens) as (send, read):
        assert read() == issuer.metadata

        def listing(token, **params):
            send(dict(method=TOOLS, authorization="Bearer " + token, params=params, catalogPage=True))
            return read()

        first = listing(owner)["result"]
        cursor = first["nextCursor"]
        for token, name in zip(narrower, (H["QUERY"], H["LOOKUP"]), strict=True):
            only = listing(token)["result"]
            assert [tool["name"] for tool in only["tools"]] == [name] and "nextCursor" not in only
            refused = listing(token, cursor=cursor)
            assert "result" not in refused and refused["error"]["code"] == -32602
        last = listing(owner, cursor=cursor)["result"]
        assert "nextCursor" not in last
        assert {tool["name"] for tool in first["tools"] + last["tools"]} == {H["QUERY"], H["LOOKUP"]}
    print("A signed principal could not use its full catalog cursor with either narrower grant", flush=True)


def stdio(exe, directory, openssl):
    directory.mkdir()
    TLS["certificates"](directory, openssl)
    token = T["secret"]()

    def relay(message, observed):
        path, method, auth, session, versions, params = observed
        assert path == "/mcp/" and auth
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
        if versions == [H["REVISION"]]:
            assert not session and server.routes[-1] == ([method], [])
            headers.update({"Mcp-Method": method, "MCP-Protocol-Version": H["REVISION"],
                            "Accept": "application/json, text/event-stream"})
        elif method != "initialize":
            assert versions == [H["SESSION"]] and session == server.session
            headers.update({"Mcp-Session-Id": session, "MCP-Protocol-Version": H["SESSION"]})
        conn = http.client.HTTPConnection("127.0.0.1", product.port, timeout=30)
        try:
            conn.request("POST", path, json.dumps(message).encode(), headers)
            resp = conn.getresponse()
            if method == "initialize":
                server.session = resp.getheader("Mcp-Session-Id")
                assert server.session
            data = resp.read()
            return resp.status, json.loads(data, object_pairs_hook=H["unique"]) if data else None
        finally:
            conn.close()

    with (F["listener"](exe, directory / "journal", T["secret"](), grants=[T["grant"](token)]) as product,
          TLS["endpoint_fixture"](directory, token, "valid", relay) as server):
        for revision in (H["SESSION"], H["REVISION"]):
            for index, cmd in enumerate(S["command_lines"](server, directory)):
                command = [revision if arg == H["REVISION"] else arg for arg in cmd]
                with W["stdio_process"](command, directory, token) as (send, read):
                    if revision == H["SESSION"]:
                        B["handshake"](send, read)

                    def catalog(method, params):
                        if revision == H["SESSION"]:
                            send(B["request"](index, method, **params))
                            return B["result"](read, index)
                        meta = {**base, **params.get("_meta", {}), "private": "local-only"}
                        send(S["request"](method, {k: v for k, v in params.items() if k != "_meta"}, index, meta))
                        return S["complete"](read(), index)

                    for base in ([{}] if revision == H["SESSION"] else [H["META"], N["FORM"]]):
                        for method in (TOOLS, RESOURCES):
                            full, cursors = pages(catalog, method, True)
                            assert len(cursors) == 1 and len(full[FIELDS[method]]) == 2
                            if revision == H["REVISION"]:
                                before = len(server.seen)
                                other = RESOURCES if method == TOOLS else TOOLS
                                other_route = H["META"] if base is N["FORM"] else N["FORM"]
                                for bad_method, meta in ((other, base), (method, other_route)):
                                    send(S["request"](bad_method, dict(cursor=cursors[0]), index, meta))
                                    assert read()["error"]["code"] == -32602
                                assert len(server.seen) == before
        assert not any("local-only" in json.dumps(row[5]) for row in server.seen)
        assert product.cmd("dispatch") == "refused"
    print("Both stdio revisions, three launchers, session and Tasks routing over real loopback TLS", flush=True)


def faults(root):
    """A translated catalog must not accept invented, looping or unsolicited cursors."""
    token = T["secret"]()
    first = {"name": H["QUERY"], "inputSchema": {"type": "object"}}
    last = dict(first, name=H["LOOKUP"])
    cursor = "opaque-목록:+/"
    queued = []

    def respond(message, observed):
        if message["method"] == "initialize":
            body = {"protocolVersion": H["SESSION"]}
        elif message["method"] == "notifications/initialized":
            return 202, None
        else:
            assert message["method"] == TOOLS and "private" not in observed[5].get("_meta", {})
            body = queued.pop(0)
        return 200, dict(jsonrpc="2.0", id=message["id"], result=body)

    with TLS["endpoint_fixture"](root, token, "valid", responder=respond) as server:
        command = S["command_lines"](server, root)[0]
        with W["stdio_process"](command, root, token) as (send, read):
            def invoke(params, data=None, error=-32603):
                if data is not None:
                    queued.append(data)
                before = len(server.seen)
                meta = {**H["META"], **params.get("_meta", {}), "private": 1}
                send(S["request"](TOOLS, {k: v for k, v in params.items() if k != "_meta"}, "page", meta))
                reply = read()
                assert not queued
                assert len(server.seen) - before == (0 if data is None else 3 if before == 0 else 1)
                if error:
                    assert "result" not in reply and reply["error"]["code"] == error
                else:
                    assert S["complete"](reply, "page") == data

            for args in (dict(cursor=cursor), dict(cursor=None), {"_meta": {PAGE: 1}}):
                invoke(args, error=-32602)
            valid = dict(tools=[first], nextCursor=cursor)
            invoke({}, valid)
            for value in (None, 1, False, {}, [cursor]):
                invoke(START, dict(valid, nextCursor=value))
            invoke(START, dict(valid, tools=[]))
            invoke(START, dict(valid, tools=[first, last]))
            invoke(START, valid, error=None)
            assert server.seen[-1][5] == START
            for bad in (valid, dict(tools=[first]), dict(tools=[]), dict(tools=[last], nextCursor="another")):
                invoke(dict(cursor=cursor), bad)
            for value in (cursor, "", "x" * 257):
                if value != cursor:
                    invoke(START, dict(valid, nextCursor=value), error=None)
                invoke(dict(cursor=value), dict(tools=[last]), error=None)
                assert server.seen[-1][5] == {"cursor": value}
    print("Unissued cursors stopped locally, twelve malformed pages refused and three opaque cursors preserved", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--previous-exe", type=Path)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl")
    exe = args.exe.resolve(strict=True)
    prior = args.previous_exe.resolve(strict=True) if args.previous_exe else None
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-mcp-catalog-pages-") as tmp:
        root = Path(tmp)
        shared(exe, prior, root)
        scoped(exe, root / "scoped")
        signed(exe, root / "signed", args.openssl)
        stdio(exe, root / "tls", args.openssl)
        faults(root / "tls")
    assert not root.exists() and hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("Catalog fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
