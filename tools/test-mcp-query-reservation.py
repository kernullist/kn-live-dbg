"""Exercise preassigned timeline.query IDs with the product's loopback observe fixture."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import re
import runpy
import secrets
import tempfile
import time


T = runpy.run_path(str(Path(__file__).with_name("test-mcp-operation-recovery.py")))
listener, Client, Target, read_journal = (T[k] for k in ("listener", "SourceClient", "TargetClient", "read_owned_journal"))
NEXT = "kn://operations/next"
QUERY = "timeline.query"
UNAVAILABLE = "reservation_unavailable"


def secret():
    return secrets.token_hex(32)


def grant(token, source="alpha"):
    return hashlib.sha256(token.encode()).hexdigest(), source


def resource(client):
    return client.call("resources/read", {"uri": NEXT})


def discover(client, enabled):
    caps = client.caps()
    tools = client.call("tools/list")["result"]
    assert caps["tools"] == tools
    resources = client.call("resources/list")["result"]["resources"]
    assert [r["uri"] for r in resources].count(NEXT) == int(enabled)
    if enabled:
        assert caps["timeline_query_reservation"] == NEXT
    else:
        assert "timeline_query_reservation" not in caps and "error" in resource(client)
    for tool in tools["tools"]:
        schema = tool["inputSchema"]
        if tool["name"] == QUERY and enabled:
            assert schema["properties"]["operation_id"] == dict(type="string", pattern="^[0-9a-f]{32}$")
            assert "operation_id" not in schema.get("required", [])
        elif tool["name"] != "operations.get":
            assert "operation_id" not in schema["properties"]


def reserve(client):
    response = resource(client)["result"]
    assert set(response) == {"contents"}
    item, = response["contents"]
    assert item["uri"] == NEXT and item["mimeType"] == "application/json"
    row = json.loads(item["text"])
    identity = row["operation_id"]
    assert re.fullmatch("[0-9a-f]{32}", identity) and identity != client.session
    assert row == dict(schema="kn.mcp_query_reservation.v1", tool=QUERY, operation_id=identity,
                       admitted=False, automatic_retry=False)
    return identity


def denied(client, args, status=UNAVAILABLE, tool=QUERY):
    reply = client.tool(tool, args)
    assert reply["isError"] and "_meta" not in reply
    data = reply["structuredContent"]
    assert data["status"] == status and "operation_id" not in data
    if status == UNAVAILABLE:
        assert data == dict(status=status, automatic_retry=False)


def send_query(client, args, stack, escape_key=False):
    body = json.dumps(dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name=QUERY, arguments=args)),
                      separators=(",", ":"))
    if escape_key:
        body = body.replace('"operation_id"', r'"operation_\u0069d"')
    conn = http.client.HTTPConnection("127.0.0.1", client.server.port, timeout=45)
    stack.callback(conn.close)
    conn.request("POST", "/mcp/", body, {"Authorization": "Bearer " + client.bearer,
                 "Content-Type": "application/json", "Mcp-Session-Id": client.session})
    return conn


def result(conn):
    response = conn.getresponse()
    assert response.status == 200
    return json.loads(response.read())["result"]


def disconnect(exe, root, stage, pool):
    """The client closes its socket after admission without reading any reply."""
    unlock, owner, peer = secret(), secret(), secret()
    grants = [grant(owner), grant(peer)]
    image = root / "operations.knmcpjournal"
    with listener(exe, root, unlock, grants=grants) as server:
        client = Client(server, owner)
        before, budget = image.read_bytes(), client.caps()["observe_budget"]
        discover(client, True)
        identity = reserve(client)
        assert client.lookup(identity)["state"] == "not_retained"
        assert client.caps()["observe_budget"] == budget and image.read_bytes() == before
        args = {"operation_id": identity, "limit": "2"}
        with ExitStack() as sockets:
            send_query(client, args, sockets)
            assert server.cmd("queued") == "queued " + identity
        if stage != "admitted":
            assert server.cmd("dispatch") == "dispatched " + identity
        if stage == "engine_returned":
            assert server.cmd("return") == "returned"
        server.kill()

    _, key, rows = read_journal(root, unlock, scoped=True)
    row, = rows
    journal = row["journal"]
    assert row["operation_id"] == identity and journal["last_recorded_phase"] == stage
    assert row["state"] == {"admitted": "cancelled_before_execution", "dispatch_authorized": "unknown_outcome",
                            "engine_returned": "succeeded"}[stage]
    assert row["operation_finished"] == (stage != "dispatch_authorized")
    assert row["engine_finished"] == (stage == "engine_returned")
    assert not row["automatic_retry"] and not row["effects_verified"] and not row["result_payload_retained"]
    assert row["observe_charge"]["requested_events"] == 2
    assert row["observe_charge"]["examined_events"] == {"admitted": 0, "dispatch_authorized": None, "engine_returned": 2}[stage]
    frame = journal["principal_id"] + "\ntool\ntimeline.query\n" + json.dumps(args, separators=(",", ":"))
    assert journal["request_hmac_sha256"] == hmac.new(key, frame.encode(), hashlib.sha256).hexdigest()
    before = image.read_bytes()
    with listener(exe, root, unlock, grants=grants) as server:
        client, other = Client(server, owner), Client(server, peer)
        assert client.lookup(identity) == row and other.lookup(identity)["state"] == "not_retained"
        denied(client, args)
        denied(other, args)
        assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 0
        assert image.read_bytes() == before
        _, newer = client.query(pool, {"limit": "1"})
        assert newer["operation_id"] != identity and client.lookup(identity) == row
    _, _, records = read_journal(root, unlock, scoped=True)
    assert len(records) == 2 and records[0] == row
    print("Recovered", stage, "after disconnect and controller exit", flush=True)


def principals(exe, root, pool):
    unlock, a, b, c, d = [secret() for _ in range(5)]
    grants = [grant(token) for token in (a, b, c, d)]
    access = [(grants[2][0], "evidence"), (grants[3][0], "operations")]
    with listener(exe, root, unlock, grants=grants, access=access) as server:
        owner, peer, reader, auditor = (Client(server, token) for token in (a, b, c, d))
        for client in (owner, peer):
            discover(client, True)
        for client in (reader, auditor):
            discover(client, False)
        old = reserve(owner)
        first, second = reserve(owner), reserve(peer)
        assert len({old, first, second}) == 3
        before = owner.caps()["observe_budget"]
        denied(owner, {"operation_id": old})
        denied(owner, {"operation_id": second})
        denied(reader, {"operation_id": first}, "invalid_arguments")
        denied(auditor, {"operation_id": first}, "blocked_by_policy")
        for bad in (None, "", 1, {}, [first], first + "0", "A" * 32, first[:-1] + "\0"):
            denied(owner, {"operation_id": bad}, "invalid_arguments")
        denied(owner, {"source": "beta", "operation_id": first}, "blocked_by_policy")
        assert owner.caps()["observe_budget"] == before
        args = dict(operation_id=first, limit="1")
        page, receipt = owner.query(pool, args)
        assert page["returned"] == 1 and receipt["operation_id"] == first
        spent = owner.caps()["observe_budget"]
        assert spent["admitted_calls"]["used"] == spent["requested_events"]["used"] == 1
        denied(owner, args)
        denied(owner, dict(args, limit="2"))
        assert owner.caps()["observe_budget"] == spent and owner.lookup(first) == receipt
        assert peer.lookup(first)["state"] == "not_retained"
        stale = reserve(owner)
        prior = owner.session
        owner.call("initialize")
        assert "error" in T["wire"](server.port, "Bearer " + a, prior, "resources/read", {"uri": NEXT})[2]
        denied(owner, dict(operation_id=stale))
        _, other = peer.query(pool, dict(operation_id=second, limit="1"))
        assert other["operation_id"] == second
        pending = reserve(owner)
        assert owner.caps()["observe_budget"] == spent
    with listener(exe, root, unlock, grants=grants, access=access) as server:
        owner = Client(server, a)
        denied(owner, dict(operation_id=pending))
        assert owner.lookup(pending)["state"] == "not_retained"
        assert owner.lookup(first)["journal"]["recovered"]
    _, _, rows = read_journal(root, unlock, scoped=True)
    assert [r["operation_id"] for r in rows] == [first, second]
    audit = (root / "fixture-audit.jsonl").read_text(encoding="utf-8")
    assert first in audit and second in audit
    assert not any(token in audit for token in (a, b, c, d, unlock, old, stale, pending, prior, "kn.mcp_query_reservation.v1"))
    print("Two owners, separated access, malformed requests, rotation and unused IDs checked", flush=True)


def targets(exe, root, pool):
    unlock, token = secret(), secret()
    grants = [(*grant(token, "ti"), "b" * 32, "73", "100")]
    with listener(exe, root, unlock, grants=grants, target_ttl=5) as server:
        client = Target(server, token)
        discover(client, True)
        identity = reserve(client)
        args = dict(operation_id=identity, target_session=client.handle, pid="73", limit="1")
        denied(client, dict(args, target_session="0" * 32), "target_session_unavailable")
        _, receipt = client.query(pool, args)
        assert receipt["operation_id"] == identity
        pending = reserve(client)
        deadline = time.monotonic() + 15
        while client.caps()["target_session"] is not None:
            assert time.monotonic() < deadline
            time.sleep(0.1)
        assert "error" in resource(client)
        denied(client, dict(args, operation_id=pending), "target_session_unavailable")
        client.renew()
        denied(client, dict(args, operation_id=pending, target_session=client.handle))
        assert client.lookup(identity) == receipt
    print("Target expiry and renewed handle verified", flush=True)


def shared(exe, folder):
    unlock = secret()
    with listener(exe, folder / "memory", unlock, durable=False) as server:
        client = Client(server, unlock)
        discover(client, False)
        denied(client, dict(operation_id="0" * 32), "invalid_arguments")
    root = folder / "shared"
    with listener(exe, root, unlock) as server:
        client = Client(server, unlock)
        discover(client, True)
        identity = reserve(client)
        for name in ("graph.query", "timeline.status"):
            denied(client, dict(operation_id=identity), "invalid_arguments", name)
        # Queue the first request and send a second before releasing the first.
        args = dict(operation_id=identity, limit="1")
        with ExitStack() as sockets:
            first = send_query(client, args, sockets, escape_key=True)
            assert server.cmd("queued") == "queued " + identity
            second = send_query(client, args, sockets)
            assert server.cmd("dispatch") == "dispatched " + identity
            assert server.cmd("return") == "returned"
            results = [result(first), result(second)]
        assert [r["isError"] for r in results] == [False, True]
        assert results[0]["_meta"]["knlivedbg/operation"]["operation_id"] == identity
        assert results[1]["structuredContent"] == dict(status=UNAVAILABLE, automatic_retry=False)
        assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 1
        blocked = reserve(client)
        image = root / "operations.knmcpjournal"
        before = image.read_bytes()
        with image.open("rb"):
            denied(client, dict(operation_id=blocked), "journal_unavailable")
        assert "error" in resource(client) and image.read_bytes() == before
    with listener(exe, root, unlock) as server:
        client = Client(server, unlock)
        assert client.lookup(identity)["state"] == "succeeded"
        assert client.lookup(blocked)["state"] == "not_retained"
        denied(client, dict(operation_id=blocked))
    print("Shared and memory-only sessions, repeated admission and failed publication checked", flush=True)


def timeout(exe, root, pool):
    # The fixture inserts exactly one beta event when principals are present.
    unlock, token = secret(), secret()
    with listener(exe, root, unlock, grants=[grant(token, "beta")]) as server:
        client = Client(server, token)
        identity = reserve(client)
        args = dict(operation_id=identity, limit="1")
        pending = pool.submit(client.tool, QUERY, args)
        assert server.cmd("queued") == "queued " + identity
        assert server.cmd("dispatch") == "dispatched " + identity
        reply = pending.result(timeout=45)
        receipt = reply["_meta"]["knlivedbg/operation"]
        assert reply["isError"] and receipt["state"] == "unknown_outcome"
        assert receipt["operation_id"] == identity and client.lookup(identity) == receipt
        assert receipt["observe_charge"]["examined_events"] is None
        denied(client, args)
        assert server.cmd("return") == "returned"
        final = client.lookup(identity)
        assert final["state"] == "succeeded" and final["operation_id"] == identity
        assert final["observe_charge"]["examined_events"] == 1 and not final["automatic_retry"]
        budget = client.caps()["observe_budget"]
        assert all(budget[key]["used"] == 1 for key in ("admitted_calls", "requested_events", "examined_events"))
    _, _, rows = read_journal(root, unlock, scoped=True)
    row, = rows
    assert row["operation_id"] == identity and row["state"] == "succeeded"
    assert row["observe_charge"] == final["observe_charge"]
    print("One charge and late completion under the same ID after timeout", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled")
    exe = args.exe.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-reserve-") as temp, ThreadPoolExecutor(max_workers=2) as pool:
        folder = Path(temp)
        for stage in ("admitted", "dispatch_authorized", "engine_returned"):
            disconnect(exe, folder / stage, stage, pool)
        principals(exe, folder / "principals", pool)
        targets(exe, folder / "target", pool)
        shared(exe, folder)
        timeout(exe, folder / "timeout", pool)
    assert not folder.exists() and hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("Reservation fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
