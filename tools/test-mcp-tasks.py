"""Check MCP Tasks against real queue transitions, private receipts and authenticated stdio."""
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
H = runpy.run_path(str(HERE / "test-mcp-request-http.py"))
S = runpy.run_path(str(HERE / "test-mcp-stdio-adapter.py"))
TLS, T, Client = S["TLS"], H["T"], H["Client"]
QUERY, LOOKUP, RECEIPT = H["QUERY"], H["LOOKUP"], H["RECEIPT"]
TASKS = "io.modelcontextprotocol/tasks"
CAPS = {"extensions": {TASKS: {}}}
META = {**H["META"], H["CAPS"]: CAPS}
FORM = {**META, H["CAPS"]: dict(CAPS, elicitation={})}
GET, UPDATE, CANCEL = "tasks/get", "tasks/update", "tasks/cancel"
NATIVE = {H["SERVER"]: {"name": "knlivedbg", "version": "0.1.0"}}
BRIDGE = {H["SERVER"]: {"name": "knlivedbg-observe-stdio", "version": "1.0"}}


def control(client, method, identity, **options):
    params = {"taskId": identity}
    if method == UPDATE:
        params["inputResponses"] = {"unexpected": {"action": "cancel"}}
    return client.post(method, params, meta=META, **options)


def lookup(client, identity, **arguments):
    return client.call(LOOKUP, dict(arguments, operation_id=identity), meta=META)["structuredContent"]


def start(client, **arguments):
    initial = client.call(QUERY, dict(limit="1", **arguments), result_type="task", meta=META)
    key = initial["taskId"]
    assert len(key) == 32 and bytes.fromhex(key).hex() == key
    assert key == arguments.get("operation_id", key)
    assert initial == dict(taskId=key, createdAt=initial["createdAt"], lastUpdatedAt=initial["createdAt"],
                           ttlMs=initial["ttlMs"], status="working", pollIntervalMs=1000)
    assert control(client, GET, key) == initial
    return initial


def routes(client, identity):
    for method in (GET, UPDATE, CANCEL):
        params = dict(taskId=identity)
        if method == UPDATE:
            params["inputResponses"] = {}
        missing = client.post(method, params, status=400, error=-32021)
        assert missing["data"] == {"requiredCapabilities": CAPS}
        headers = [H["HEADER"], ("Mcp-Method", method)]
        for suffix in ([], [("Mcp-Name", "0" * 32)], [("Mcp-Name", identity)] * 2):
            client.post(method, params, meta=META, headers=headers + suffix, status=400, error=-32020)
        for change in (dict(taskId="A" * 32), dict(taskId="b" * 31), dict(requestState="invalid")):
            client.post(method, dict(params, **change), meta=META, status=400, error=-32602)
        control(client, method, identity, status=400, error=-32602)
    for bad in ({}, dict(inputResponses=[])):
        client.post(UPDATE, dict(taskId=identity, **bad), meta=META, status=400, error=-32602)
    for exts in ([], {TASKS: None}, {TASKS: False}):
        client.post("ping", meta={**META, H["CAPS"]: dict(extensions=exts)}, status=400, error=-32602)


def lifecycle(exe, root):
    unlock, owner, peer, reader, auditor = [T["secret"]() for _ in range(5)]
    grants = [T["grant"](key) for key in (owner, peer, reader, auditor)]
    access = [(grants[2][0], "evidence"), (grants[3][0], "operations")]
    image = root / "operations.knmcpjournal"
    with T["listener"](exe, root, unlock, grants=grants, access=access) as server:
        client = Client(server, owner)
        others = [Client(server, key) for key in (peer, reader, auditor)]
        assert client.post("server/discover", meta=META)["capabilities"] == dict(CAPS, tools={}, resources={})
        for viewer in others[1:]:
            assert viewer.post("server/discover", meta=META)["capabilities"] == dict(tools={}, resources={})
        saved = image.read_bytes()
        first = client.reserve()
        routes(client, first)
        asked = client.call(QUERY, dict(operation_id=first, limit="ask"), meta=FORM, result_type="input_required")
        assert set(asked["inputRequests"]) == {"window"}
        H["denied"](client.call(QUERY, dict(operation_id="0" * 32), meta=META), "reservation_unavailable")
        assert image.read_bytes() == saved and client.caps()["observe_budget"]["admitted_calls"]["used"] == 0
        task = start(client, operation_id=first)
        assert task["ttlMs"] == 300000 and server.cmd("queued") == "queued " + first
        admitted = image.read_bytes()
        assert saved != admitted
        for viewer in others:
            for method in (GET, UPDATE, CANCEL):
                hidden = control(viewer, method, first, status=400, error=-32602)
                assert hidden == control(viewer, method, "0" * 32, status=400, error=-32602)
        assert control(client, UPDATE, first) == {} and control(client, GET, first) == task
        assert admitted == image.read_bytes()
        assert control(client, CANCEL, first) == {} and server.cmd("dispatch") == "refused"
        cancelled = control(client, GET, first)
        assert cancelled == dict(taskId=first, createdAt=task["createdAt"], lastUpdatedAt=cancelled["lastUpdatedAt"],
                                 status="cancelled", ttlMs=300000)
        assert control(client, CANCEL, first) == {} and control(client, GET, first) == cancelled
        assert lookup(client, first)["state"] == "cancelled_before_execution"

        second = start(client)["taskId"]
        assert server.cmd("queued") == "queued " + second and server.cmd("dispatch") == "dispatched " + second
        assert server.cmd("hold-result") == "finished 1"
        assert control(client, CANCEL, second) == {} and control(client, GET, second)["status"] == "working"
        assert server.cmd("resume") == "returned 1"
        complete = control(client, GET, second)
        assert complete["status"] == "completed" and "pollIntervalMs" not in complete
        result, receipt = complete["result"], lookup(client, second)
        assert result["resultType"] == "complete" and result["isError"] is False
        assert result["_meta"] == {**NATIVE, RECEIPT: receipt} and receipt["operation_id"] == second
        assert receipt["state"] == "succeeded" and not receipt["automatic_retry"]
        assert "fixture-private" not in json.dumps(complete)
        settled, usage = image.read_bytes(), client.caps()["observe_budget"]
        assert usage["admitted_calls"]["used"] == 2
        H["denied"](client.call(QUERY, dict(operation_id=first), meta=META), "reservation_unavailable")
        for method in (CANCEL, UPDATE):
            assert control(client, method, second) == {}
            assert control(client, GET, second) == complete
        assert client.caps()["observe_budget"] == usage and image.read_bytes() == settled

        third = start(client)["taskId"]
        assert server.cmd("dispatch") == "dispatched " + third
        server.kill()
    rows = T["read_journal"](root, unlock, scoped=True)[2]
    assert [r["operation_id"] for r in rows] == [first, second, third]
    assert [r["state"] for r in rows] == ["cancelled_before_execution", "succeeded", "unknown_outcome"]
    assert all(not r["result_payload_retained"] and not r["automatic_retry"] for r in rows)
    assert "fixture-" not in json.dumps(rows) and receipt["journal"]["recovered"] is False
    assert rows[1] == dict(receipt, journal=dict(receipt["journal"], recovered=True))
    with T["listener"](exe, root, unlock, grants=grants, access=access) as server:
        client = Client(server, owner)
        saved = image.read_bytes()
        for row in rows:
            identity = row["operation_id"]
            control(client, GET, identity, status=400, error=-32602)
            assert lookup(client, identity) == row
        assert server.cmd("dispatch") == "refused" and saved == image.read_bytes()
    print("Three durable admissions, owner isolation, both cancellation orders and restart without replay", flush=True)


def backlog(exe, root):
    unlock, owner = T["secret"](), T["secret"]()
    grants = [T["grant"](owner)]
    with T["listener"](exe, root, unlock, grants=grants) as server:
        client = Client(server, owner)
        keys = [start(client)["taskId"] for _ in range(8)]
        assert len(set(keys)) == 8
        reserved = client.reserve()
        denied = client.call(QUERY, dict(operation_id=reserved, limit="1"), meta=META)
        assert denied["isError"] and "_meta" not in denied
        control(client, GET, reserved, status=400, error=-32602)
        assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 8
        assert control(client, CANCEL, keys[3]) == {}
        assert start(client, operation_id=reserved)["taskId"] == reserved
        assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 9
        for key in keys[:3] + keys[4:]:
            assert server.cmd("dispatch") == "dispatched " + key and server.cmd("return") == "returned"
            assert control(client, GET, key)["result"]["_meta"][RECEIPT] == lookup(client, key)
        assert control(client, GET, keys[3])["status"] == "cancelled"
        assert control(client, GET, reserved)["status"] == "working"
        # Stop with one queued task. Check the controller exit and the persisted order independently.
        server.send("stop")
        assert server.proc.wait(timeout=15) == 0
    rows = T["read_journal"](root, unlock, scoped=True)[2]
    assert [r["operation_id"] for r in rows] == keys + [reserved]
    for index, row in enumerate(rows):
        assert row["state"] == ("cancelled_before_execution" if index in (3, 8) else "succeeded")
    print("Full queue refused a ninth call without charge, preserved its reservation and drained in order", flush=True)


def leases(exe, root):
    unlock, key = T["secret"](), T["secret"]()
    grant = (*T["grant"](key, "ti"), "b" * 32, "73", "100")
    with T["listener"](exe, root, unlock, grants=[grant], target_ttl=3) as server:
        client = Client(server, key)
        handle = client.caps()["target_session"]
        done = start(client, target_session=handle)["taskId"]
        assert server.cmd("dispatch") == "dispatched " + done and server.cmd("return") == "returned"
        assert control(client, GET, done)["result"]["structuredContent"]["schema"] == "kn.mcp_target_timeline.v1"
        renewed = T["Target"](server, key)
        assert renewed.handle != handle and renewed.lookup(done)["state"] == "succeeded"
        control(client, GET, done, status=400, error=-32602)
        queued = start(client, target_session=renewed.handle)
        assert 0 < queued["ttlMs"] <= 3000
        task = queued["taskId"]
        assert server.cmd("queued") == "queued " + task and server.cmd("await-expiry") == "expired"
        control(client, GET, task, status=400, error=-32602)
        assert server.cmd("dispatch") == "refused"
        fresh = client.caps()["target_session"]
        assert fresh and fresh != renewed.handle
        assert lookup(client, task, target_session=fresh)["state"] == "cancelled_before_execution"
    print("Renewal withheld a completed payload and the observed deadline cancelled queued work", flush=True)


def fallback(exe, root):
    root.mkdir()
    unlock, key = T["secret"](), T["secret"]()
    grants = [T["grant"](key)]
    with (T["listener"](exe, root / "memory", unlock, grants=grants, durable=False) as server,
          ThreadPoolExecutor(max_workers=1) as pool):
        client = Client(server, key)
        assert "extensions" not in client.post("server/discover", meta=META)["capabilities"]
        pending = pool.submit(client.call, QUERY, {"limit": "1"}, meta=META)
        phase, identity = server.cmd("queued").split()
        assert phase == "queued" and server.cmd("dispatch") == "dispatched " + identity
        assert server.cmd("return") == "returned" and not pending.result(timeout=15)["isError"]
        control(client, GET, identity, status=400, error=-32602)
    with T["listener"](exe, root / "disk", unlock, grants=grants) as server:
        client = Client(server, key)
        identity = client.reserve()
        path = root / "disk" / "operations.knmcpjournal"
        before = path.read_bytes()
        with path.open("rb"):
            H["denied"](client.call(QUERY, dict(operation_id=identity), meta=META), "journal_unavailable")
        control(client, GET, identity, status=400, error=-32602)
        assert before == path.read_bytes() and server.cmd("dispatch") == "refused"
    print("Synchronous memory-only fallback and no published task after a failed journal write", flush=True)
    with T["listener"](exe, root / "cancel", unlock, grants=grants) as server:
        client = Client(server, key)
        task = start(client)["taskId"]
        path = root / "cancel" / "operations.knmcpjournal"
        before = path.read_bytes()
        with path.open("rb"):
            control(client, CANCEL, task, status=500, error=-32603)
        control(client, GET, task, status=500, error=-32603)
        assert server.cmd("dispatch") == "refused" and before == path.read_bytes()
    row, = T["read_journal"](root / "cancel", unlock, scoped=True)[2]
    assert row["operation_id"] == task and row["journal"]["last_recorded_phase"] == "admitted"
    print("Failed cancellation write withheld the acknowledgment and blocked execution", flush=True)


def stdio(exe, directory):
    owner, unlock = T["secret"](), T["secret"]()
    identity = "a" * 32
    params = dict(taskId=identity)
    missing = [S["request"](method, params, method) for method in (GET, UPDATE, CANCEL)]
    invalid = [S["request"](GET, dict(taskId="a" * 31 + "\n"), 1, META), S["request"](UPDATE, params, 2, META),
               S["request"](CANCEL, dict(params, target_session="unused"), 3, META),
               S["request"]("ping", {}, 4, {**META, H["CAPS"]: {"extensions": {TASKS: []}}})]
    query = dict(name=QUERY, arguments=dict(limit="ask"))
    local = missing + invalid + [S["request"]("tools/call", query, 5, FORM)]
    with TLS["endpoint_fixture"](directory, owner, "valid") as server:
        for command in S["command_lines"](server, directory):
            replies = S["run"](command, S["encode"](local), directory, owner)
            assert not server.seen and [r["id"] for r in replies] == [r["id"] for r in local]
            for reply in replies[:3]:
                assert reply["error"]["code"] == -32021 and reply["error"]["data"] == {"requiredCapabilities": CAPS}
            assert all(reply["error"]["code"] == -32602 for reply in replies[3:-1])
            assert replies[-1]["result"]["resultType"] == "input_required"
    print("Three stdio entry points rejected missing or malformed controls and prompted locally with zero POSTs", flush=True)

    # The temporary TLS fixture only relays the exact observed routing headers.
    # A real HTTP.sys listener owns authorization, the queue and results.
    received = []

    def relay(message, observed):
        path, method, auth, session, versions, args = observed
        assert path == "/mcp/" and auth and not session and versions == [H["REVISION"]]
        assert args["_meta"] == {H["VERSION"]: H["REVISION"], H["CAPS"]: CAPS, H["INFO"]: BRIDGE[H["SERVER"]]}
        methods, names = server.routes[-1]
        assert methods == [method]
        expected = args.get("taskId", args.get("name", args.get("uri")))
        assert names == ([expected] if expected else [])
        headers = {"Content-Type": "application/json", "Accept": "application/json", "Authorization": "Bearer " + owner,
                   "MCP-Protocol-Version": versions[0], "Mcp-Method": methods[0]}
        if names:
            headers["Mcp-Name"] = names[0]
        conn = http.client.HTTPConnection("127.0.0.1", product.port, timeout=45)
        try:
            conn.request("POST", path, json.dumps(message).encode(), headers)
            resp = conn.getresponse()
            assert resp.getheader("Mcp-Session-Id") is None
            reply = json.loads(resp.read(), object_pairs_hook=H["unique"])
            received.append(reply)
            return resp.status, reply
        finally:
            conn.close()

    root = directory / "relay"
    with (T["listener"](exe, root, unlock, grants=[T["grant"](owner)]) as product,
          TLS["endpoint_fixture"](directory, owner, "valid", relay) as server):
        commands = S["command_lines"](server, directory)

        def call(index, method, args, meta=META):
            before = len(server.seen)
            request = S["request"](method, args, "local", meta)
            reply, = S["run"](commands[index], S["encode"]([request]), directory, owner)
            assert len(received) == len(server.seen) == before + 1 and reply["id"] == "local"
            return reply

        discover = S["complete"](call(0, "server/discover", {}), "local")
        assert discover == dict(supportedVersions=[H["REVISION"]], capabilities=dict(CAPS, tools={}, resources={}))
        resource = S["complete"](call(0, "resources/read", dict(uri=H["NEXT"])), "local")
        operation = json.loads(resource["contents"][0]["text"])["operation_id"]
        args = dict(name=QUERY, arguments=dict(limit="ask", operation_id=operation),
                    inputResponses=dict(window=dict(action="accept", content=dict(limit=1))))
        created = call(1, "tools/call", args, FORM)["result"]
        assert server.seen[-1][-1]["arguments"]["limit"] == "1" and "inputResponses" not in server.seen[-1][-1]
        assert created["resultType"] == "task" and created["_meta"] == BRIDGE and created["taskId"] == operation
        assert product.cmd("queued") == "queued " + operation
        params = dict(taskId=operation)
        working = S["complete"](call(2, GET, params), "local")
        assert dict(working, _meta=BRIDGE, resultType="task") == created
        assert S["complete"](call(0, UPDATE, dict(params, inputResponses={})), "local") == {}
        assert product.cmd("dispatch") == "dispatched " + operation
        assert product.cmd("hold-result") == "finished 1"
        assert S["complete"](call(0, CANCEL, params), "local") == {}
        assert product.cmd("resume") == "returned 1"
        complete = S["complete"](call(0, GET, params), "local")
        assert complete["status"] == "completed" and complete["result"] == received[-1]["result"]["result"]
        receipt = complete["result"]["_meta"][RECEIPT]
        assert receipt["operation_id"] == operation and receipt["state"] == "succeeded"
        assert call(0, GET, dict(taskId=identity))["error"]["code"] == -32602
        assert S["complete"](call(0, "tools/call", dict(name=LOOKUP, arguments=dict(operation_id=operation))),
                             "local")["structuredContent"] == receipt
        second = call(0, "tools/call", dict(name=QUERY, arguments=dict(limit="1")))["result"]["taskId"]
        assert S["complete"](call(2, CANCEL, dict(taskId=second)), "local") == {}
        assert S["complete"](call(1, GET, dict(taskId=second)), "local")["status"] == "cancelled"
        assert product.cmd("dispatch") == "refused"
        third = call(0, "tools/call", dict(name=QUERY, arguments=dict(limit="2")))["result"]["taskId"]
        assert product.cmd("dispatch") == "dispatched " + third
        assert product.cmd("hold-scan") == "examined 1"
        assert S["complete"](call(1, CANCEL, dict(taskId=third)), "local") == {}
        assert S["complete"](call(0, GET, dict(taskId=third)), "local")["status"] == "working"
        assert product.cmd("resume") == "interrupted 1"
        cancelled = S["complete"](call(2, GET, dict(taskId=third)), "local")
        assert cancelled["status"] == "cancelled" and "result" not in cancelled
        stopped = S["complete"](call(0, "tools/call", dict(name=LOOKUP, arguments=dict(operation_id=third))),
                                "local")["structuredContent"]
        assert stopped["state"] == "cancelled_after_dispatch" and stopped["observe_charge"]["examined_events"] == 1
    assert [r["operation_id"] for r in T["read_journal"](root, unlock, scoped=True)[2]] == [operation, second, third]
    print("Real HTTPS relay, matching routes and receipts across stdio launches, three admissions including a stopped scan", flush=True)

    nested = complete["result"]
    wrong = dict(nested, _meta={**NATIVE, RECEIPT: dict(receipt, operation_id=identity)})
    original = dict(complete, _meta=NATIVE, resultType="complete")
    failures = [(200, dict(original, result=wrong)), (200, dict(original, taskId=identity)),
                (200, dict(original, status="cancelled")), (200, dict(original, ttlMs=True)),
                (200, dict(original, status="working")), (200, dict(original, resultType="task")),
                (200, dict(original, result=dict(nested, _meta=NATIVE))), (404, original), (307, original)]

    def corrupted(message, _):
        status, result = failures[len(server.seen) - 1]
        return status, dict(jsonrpc="2.0", id=message["id"], result=result)

    with TLS["endpoint_fixture"](directory, owner, "valid", corrupted) as server:
        server.location = server.url + "/other"
        requests = [S["request"](GET, params, i, META) for i in range(len(failures))]
        replies = S["run"](S["command_lines"](server, directory)[0], S["encode"](requests), directory, owner)
        assert len(replies) == len(server.seen) == len(failures)
        assert all(r["error"]["code"] == -32603 and "result" not in r for r in replies)
    print("Rejected mismatched nested results, wrong state, bad lifetime, redirects and HTTP failures without replay", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl")
    exe = args.exe.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-tasks-") as temp:
        directory = Path(temp)
        lifecycle(exe, directory / "lifecycle")
        backlog(exe, directory / "backlog")
        leases(exe, directory / "target")
        fallback(exe, directory / "fallback")
        TLS["certificates"](directory, args.openssl)
        stdio(exe, directory)
    assert not directory.exists() and digest == hashlib.sha256(exe.read_bytes()).hexdigest()
    print("Task fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
