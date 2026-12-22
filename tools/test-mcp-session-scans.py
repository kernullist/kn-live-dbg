"""Exercise queued observe reads and cancellation over the real loopback HTTP listener."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
import json
from pathlib import Path
import re
import runpy
import secrets
import tempfile
import time


HERE = Path(__file__).resolve().parent
F = runpy.run_path(str(HERE / "test-mcp-operation-recovery.py"))
P = runpy.run_path(str(HERE / "test-mcp-progress.py"))
event = P["W"]["event"]
VERSION = "2025-06-18"
ACCEPT = "application/json, text/event-stream"
RECEIPT = "knlivedbg/operation"
QUERY, STATUS, GRAPH = "timeline.query", "timeline.status", "graph.query"
TI = "ti.subscribe"
Client = F["SourceClient"]
NOTICE = "notifications/cancelled"


def scan(name, identity, token, **args):
    if name in (QUERY, GRAPH):
        args.setdefault("limit", "2")
    return dict(jsonrpc="2.0", id=identity, method="tools/call",
                params=dict(name=name, arguments=args, _meta=dict(progressToken=token)))


@contextmanager
def post(client, message, *, session=None, version=VERSION, accept=ACCEPT, credential=None,
         status=200, duplicate_session=False):
    conn = http.client.HTTPConnection("127.0.0.1", client.server.port, timeout=40)
    headers = {"Authorization": "Bearer " + (credential or client.bearer), "Accept": accept,
               "Content-Type": "application/json"}
    session = client.session if session is None else session
    if session:
        headers["Mcp-Session-Id"] = session
    if version:
        headers["MCP-Protocol-Version"] = version
    try:
        body = message if isinstance(message, bytes) else json.dumps(message, separators=(",", ":")).encode()
        if duplicate_session:
            conn.putrequest("POST", "/mcp/")
            for key, value in headers.items():
                conn.putheader(key, value)
            conn.putheader("mcp-session-id", "different-session")
            conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
        else:
            conn.request("POST", "/mcp/", body, headers)
        with conn.getresponse() as response:
            assert response.status == status, (response.status, status)
            assert not response.getheader("Mcp-Session-Id")
            yield response
    finally:
        conn.close()


def cancel(client, identity, *, fields=None, extra=None, status=202, **options):
    params = dict(requestId=identity, reason="private-scan-stop")
    params.update(fields or {})
    message = dict(jsonrpc="2.0", method=NOTICE, params=params)
    message.update(extra or {})
    with post(client, message, status=status, **options) as response:
        if status == 202:
            assert response.read() == b""
        elif status == 400:
            assert json.loads(response.read())["error"]["code"] == -32600


def queued(server):
    line = server.cmd("queued")
    assert line and re.fullmatch("queued [0-9a-f]{32}", line)
    return line.split()[1]


@contextmanager
def admitted(client, message):
    with post(client, message) as response:
        assert response.getheader("Content-Type") == "text/event-stream"
        assert response.getheader("Cache-Control") == "no-store"
        assert event(response) == P["progress"](message["params"]["_meta"]["progressToken"], 1)
        yield response, queued(client.server)


def dispatch(server, response, key, token):
    assert server.cmd("dispatch") == "dispatched " + key
    assert event(response) == P["progress"](token, 2)


def charge(client, key, name, state, examined):
    row = client.lookup(key)
    assert row["state"] == state and row["name"] == name and row["operation_id"] == key
    assert row["operation_finished"] and not row["automatic_retry"]
    assert row["engine_finished"] == row["engine_dispatched"] == (state != "cancelled_before_execution")
    usage = row["observe_charge"]
    assert usage["admitted_calls"] == 1 and usage["requested_events"] == (0 if name in (STATUS, TI) else 2)
    assert usage["examined_events"] == examined, (name, usage)
    assert (usage["payload_utf8_bytes"] > 0) == (state == "succeeded")
    return row


def completed(response, identity):
    reply = event(response)
    assert response.read() == b""
    assert set(reply) == {"jsonrpc", "id", "result"} and reply["jsonrpc"] == "2.0"
    assert type(reply["id"]) is type(identity) and reply["id"] == identity
    result = reply["result"]
    assert not result["isError"] and "resultType" not in result
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    return result


def normal(client, name, identity, token):
    server = client.server
    with admitted(client, scan(name, identity, token)) as (response, key):
        dispatch(server, response, key, token)
        assert server.cmd("return") == "returned"
        result = completed(response, identity)
    data = result["structuredContent"]
    if name == STATUS:
        assert data["stored"] == 5 and data["bySource"]["alpha"] == 2 and data["byDomain"]["process"] == 5
    elif name == GRAPH:
        assert data["totalEvents"] == 5 and data["matchedEvents"] == 2 and data["truncated"]
    else:
        assert len(data["events"]) == 2
    row = charge(client, key, name, "succeeded", {STATUS: 5, GRAPH: 3, QUERY: 2}[name])
    assert result["_meta"] == {RECEIPT: row} and json.loads(result["content"][-1]["text"]) == row
    cancel(client, identity)
    assert client.lookup(key) == row
    return row


def stops(client, name, index):
    server = client.server
    identity = f"queued-{index}"
    token = f"stage-{index}"
    with admitted(client, scan(name, identity, token)) as (response, key):
        cancel(client, identity)
        event(response, interrupted=True)
        assert server.cmd("dispatch") == "refused"
        before = charge(client, key, name, "cancelled_before_execution", 0)
    with admitted(client, scan(name, index, -index)) as (response, key):
        dispatch(server, response, key, -index)
        assert server.cmd("hold-scan") == "examined 1"
        cancel(client, index)
        event(response, interrupted=True)
        pending = client.lookup(key)
        assert not pending["operation_finished"] and pending["observe_charge"]["examined_events"] is None
        assert server.cmd("resume") == "interrupted 1"
        during = charge(client, key, name, "cancelled_after_dispatch", 1)
    return before, during


def shared(exe, previous, root):
    secret = secrets.token_urlsafe(24)
    rows = []
    with F["listener"](exe, root, secret) as server:
        client = Client(server, secret)
        assert server.cmd("seed-shared") == "seeded 5"
        for index, name in enumerate((STATUS, GRAPH, QUERY), 1):
            rows.append(normal(client, name, "session-" + str(index), "private-progress-" + str(index)))
            rows.extend(stops(client, name, index))
            print(name, "delivered both stages and its session receipt, queued and mid-scan stops verified", flush=True)
        usage = client.caps()["observe_budget"]
        assert usage["admitted_calls"]["used"] == len(rows)
        for dimension in ("requested_events", "examined_events", "payload_utf8_bytes"):
            assert usage[dimension]["used"] == sum(r["observe_charge"][dimension] for r in rows)
        assert server.cmd("dispatch") == "refused"
    raw, _, saved = F["read_owned_journal"](root, secret)
    audit = (root / "fixture-audit.jsonl").read_bytes()
    for marker in (secret, client.session, "private-scan-stop", "private-progress-", "fixture-private"):
        assert marker.encode() not in raw + audit
    records = [json.loads(line) for line in audit.splitlines()]
    for row in rows:
        matching = [entry for entry in records if entry.get("operation", {}).get("operation_id") == row["operation_id"]
                    and entry.get("tool") == row["name"]]
        assert len(matching) == 1
        assert matching[0]["decision"] == ("ok" if row["state"] == "succeeded" else "progress_interrupted")
        row["journal"]["recovered"] = True
    assert rows == saved
    for reader in (exe, previous):
        if reader is not None:
            with F["listener"](reader, root, secret) as server:
                assert all(server.lookup(row["operation_id"]) == row for row in rows)
                assert server.cmd("dispatch") == "refused"
    print("Nine receipts, exact charges, metadata-only audit and restart without replay", flush=True)


def plain(client, message, **options):
    with post(client, message, **options) as response:
        assert response.getheader("Content-Type").startswith("application/json")
        return json.loads(response.read())["result"]


def compatibility(exe, previous, base):
    def exercise(controller, folder, original):
        secret = secrets.token_urlsafe(24)
        results = []
        with F["listener"](controller, folder, secret) as server, ThreadPoolExecutor(max_workers=1) as pool:
            client = Client(server, secret)
            for index, name in enumerate((QUERY, STATUS, GRAPH)):
                message = scan(name, index, "progress")
                flags = {}
                if not original:
                    if name == QUERY:
                        flags["version"] = None
                    elif name == STATUS:
                        flags["accept"] = "application/json"
                    else:
                        del message["params"]["_meta"]
                future = pool.submit(plain, client, message, **flags)
                key = queued(server)
                assert server.cmd("dispatch") == "dispatched " + key and server.cmd("return") == "returned"
                result = future.result(timeout=20)
                assert result["_meta"] == {RECEIPT: charge(client, key, name, "succeeded", 0)}
                results.append(result["structuredContent"])
        return results

    current = exercise(exe, base / "compatible", False)
    if previous is not None:
        assert current == exercise(previous, base / "original", True)
        print("Parent returned plain JSON with all options, unchanged results on three compatibility paths", flush=True)


def invalid(client, message, status, code):
    with post(client, message, status=status) as response:
        reply = json.loads(response.read())
        assert reply["error"]["code"] == code and "result" not in reply


def ti_compatibility(exe, previous, base):
    def exercise(controller, root, original):
        secret = secrets.token_urlsafe(24)
        with F["listener"](controller, root, secret) as server, ThreadPoolExecutor(max_workers=1) as pool:
            client = Client(server, secret)
            bodies = []
            for index, flags in enumerate([{}] if original else [{"version": None}, {"accept": "application/json"}, {}]):
                message = scan(TI, index, "ti-progress", action="status")
                if not original and not flags:
                    del message["params"]["_meta"]
                future = pool.submit(plain, client, message, **flags)
                key = queued(server)
                assert server.cmd("dispatch") == "dispatched " + key and server.cmd("return-ti-status") == "returned"
                result = future.result(timeout=20)
                assert not result["isError"] and result["_meta"] == {RECEIPT: charge(client, key, TI, "succeeded", 0)}
                bodies.append(result["content"][0]["text"])
                assert json.loads(bodies[-1]) == result["structuredContent"]
            assert len(set(bodies)) == 1
            return bodies[0]

    body = exercise(exe, base / "ti-json", False)
    if previous is not None:
        assert body == exercise(previous, base / "ti-original", True)
        print("Prior TI JSON matches three current compatibility paths", flush=True)
    return body


def ti_status(exe, previous, root, expected):
    secret = secrets.token_urlsafe(24)
    rows = []
    with F["listener"](exe, root, secret) as server:
        client = Client(server, secret)
        before = client.caps()["observe_budget"]
        for action in ("start", "stop", "Status", "status "):
            denied = plain(client, scan(TI, 1, "private-ti-token", action=action))
            assert denied["isError"] and "_meta" not in denied
            assert denied["structuredContent"]["status"] == "blocked_by_policy"
        invalid(client, scan(TI, 1, False), 200, -32602)
        invalid(client, scan(TI, 1.25, 0), 200, -32602)
        assert client.caps()["observe_budget"] == before and server.cmd("dispatch") == "refused"
        for identity, token, args in [("read-ti", "private-ti-token", {}), (0, 0, {"action": "status"})]:
            with admitted(client, scan(TI, identity, token, **args)) as (response, key):
                cancel(client, identity, session="stale")
                assert client.lookup(key)["state"] == "queued"
                dispatch(server, response, key, token)
                assert server.cmd("sample-ti-status") == "returned 1"
                result = completed(response, identity)
                assert result["structuredContent"]["schema"] == "kn-live-dbg.ti-stats.v1"
                assert result["structuredContent"]["active"] is False and result["content"][0]["text"] == expected
                row = charge(client, key, TI, "succeeded", 0)
                assert result["_meta"] == {RECEIPT: row} and json.loads(result["content"][-1]["text"]) == row
                assert row["observe_charge"]["payload_utf8_bytes"] == len(expected.encode("utf-8"))
                rows.append(row)
        with admitted(client, scan(TI, "queued", "private-ti-token")) as (response, key):
            invalid(client, scan(STATUS, "queued", 7), 400, -32602)
            invalid(client, scan(GRAPH, 7, "private-ti-token"), 400, -32602)
            cancel(client, "queued")
            event(response, interrupted=True)
            assert server.cmd("dispatch") == "refused"
            rows.append(charge(client, key, TI, "cancelled_before_execution", 0))
        for moment, barrier, returned in (("before", None, "interrupted 0"),
                                          ("during", ("hold-ti-status", "sampling 0"), "interrupted 1"),
                                          ("late", ("finish-ti-status", "finished 0"), "returned 1")):
            with admitted(client, scan(TI, moment, "private-ti-token", action="status")) as (response, key):
                dispatch(server, response, key, "private-ti-token")
                if barrier:
                    assert server.cmd(barrier[0]) == barrier[1]
                cancel(client, moment)
                event(response, interrupted=True)
                pending = client.lookup(key)
                assert pending["engine_dispatched"] and not pending["operation_finished"]
                assert pending["observe_charge"]["payload_utf8_bytes"] is None
                assert server.cmd("resume" if barrier else "sample-ti-status") == returned
                row = charge(client, key, TI, "succeeded" if moment == "late" else "cancelled_after_dispatch", 0)
                cancel(client, moment)
                assert client.lookup(key) == row
                rows.append(row)
        usage = client.caps()["observe_budget"]
        assert usage["admitted_calls"]["used"] == len(rows) == 6
        assert usage["examined_events"]["used"] == usage["requested_events"]["used"] == 0
        assert usage["payload_utf8_bytes"]["used"] == 3 * len(expected.encode("utf-8"))
        assert server.cmd("dispatch") == "refused"
    raw, _, saved = F["read_owned_journal"](root, secret)
    audit = (root / "fixture-audit.jsonl").read_bytes()
    for marker in (secret, client.session, "private-ti-token", "private-scan-stop", "kn-live-dbg.ti-stats.v1"):
        assert marker.encode() not in raw + audit
    records = [json.loads(line) for line in audit.splitlines()]
    for index, row in enumerate(rows):
        decisions = [entry["decision"] for entry in records if entry.get("tool") == TI and
                     entry.get("operation", {}).get("operation_id") == row["operation_id"]]
        assert decisions == ["ok" if index < 2 else "progress_interrupted"]
        row["journal"]["recovered"] = True
    assert rows == saved
    for reader in (exe, previous):
        if reader is not None:
            with F["listener"](reader, root, secret) as server:
                assert all(server.lookup(row["operation_id"]) == row for row in rows)
                assert server.cmd("dispatch") == "refused"
    print("TI status only, six receipts, zero event charges, queued, before, during and late stops with restart", flush=True)


def controls(exe, root):
    secret = secrets.token_urlsafe(24)
    with F["listener"](exe, root, secret) as server:
        client = Client(server, secret)
        before = client.caps()["observe_budget"]
        for invalid_id in (None, 1.5, 10**256, "n" * 257):
            invalid(client, scan(GRAPH, invalid_id, 0), 200, -32602)
        for token in (None, [], {}, False, 1.0, "n" * 257):
            invalid(client, scan(STATUS, 1, token), 200, -32602)
        assert client.caps()["observe_budget"] == before
        with admitted(client, scan(STATUS, "0", 0)) as (stream, key):
            budget = client.caps()["observe_budget"]
            invalid(client, scan(GRAPH, "0", 9), 400, -32602)
            invalid(client, scan(QUERY, "second", 0), 400, -32602)
            cancel(client, 0)
            cancel(client, "0", session="")
            cancel(client, "0", session="stale")
            cancel(client, "0", duplicate_session=True, status=400)
            cancel(client, "0", credential="incorrect", status=401)
            cancel(client, "0", extra={"id": 1})
            cancel(client, "0", fields={"reason": {}})
            cancel(client, "0", fields={"_meta": "invalid"}, status=400)
            cancel(client, "0", fields={"unknown": True})
            assert client.lookup(key)["state"] == "queued" and client.caps()["observe_budget"] == budget
            dispatch(server, stream, key, 0)
            with admitted(client, scan(GRAPH, 0, "0")) as (other, next_key):
                budget = client.caps()["observe_budget"]
                invalid(client, scan(STATUS, "extra", 1), 429, -32000)
                assert client.caps()["observe_budget"] == budget
                cancel(client, 0)
                event(other, interrupted=True)
                charge(client, next_key, GRAPH, "cancelled_before_execution", 0)
            assert server.cmd("return") == "returned"
            assert completed(stream, "0")["_meta"][RECEIPT] == charge(client, key, STATUS, "succeeded", 0)
        # Cancellation compares decoded keys, never the serialization or the progress token.
        with admitted(client, scan(GRAPH, "abc", "def")) as (stream, key):
            cancel(client, "def")
            assert client.lookup(key)["state"] == "queued"
            escaped = br'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"\u0061bc"}}'
            with post(client, escaped, status=202) as response:
                assert response.read() == b""
            event(stream, interrupted=True)
            charge(client, key, GRAPH, "cancelled_before_execution", 0)
    print("Invalid inputs, slot exhaustion, decoded IDs and separate string and integer identities", flush=True)


def lifetime(exe, root):
    secret = secrets.token_urlsafe(24)
    with F["listener"](exe, root, secret) as server:
        client = Client(server, secret)
        assert server.cmd("seed-shared") == "seeded 5"
        with admitted(client, scan(STATUS, 8, "same")) as (old, first):
            dispatch(server, old, first, "same")
            session = client.session
            client.call("initialize")
            with admitted(client, scan(GRAPH, 8, "same")) as (new, second):
                cancel(client, 8, session=session)
                assert client.lookup(second)["state"] == "queued"
                cancel(client, 8)
                event(new, interrupted=True)
                charge(client, second, GRAPH, "cancelled_before_execution", 0)
            assert server.cmd("return") == "returned"
            event(old, interrupted=True)
            charge(client, first, STATUS, "succeeded", 5)
        with admitted(client, scan(GRAPH, "late", 9)) as (response, key):
            dispatch(server, response, key, 9)
            assert server.cmd("hold-result") == "finished 3"
            cancel(client, "late")
            event(response, interrupted=True)
            assert server.cmd("resume") == "returned 3"
            charge(client, key, GRAPH, "succeeded", 3)
        assert server.cmd("dispatch") == "refused"
    print("Session replacement withheld the old result, late stop preserved the completed graph", flush=True)


def memory_only(exe, root):
    secret = secrets.token_urlsafe(24)
    with F["listener"](exe, root, secret, durable=False) as server:
        client = Client(server, secret)
        assert server.cmd("seed-shared") == "seeded 5"
        for index, hold, count in [(1, None, 0), (2, "hold-graph", 3)]:
            with admitted(client, scan(GRAPH, index, index)) as (response, key):
                dispatch(server, response, key, index)
                if hold:
                    assert server.cmd(hold) == "examined 3"
                cancel(client, index)
                event(response, interrupted=True)
                if hold:
                    assert server.cmd("resume") == "interrupted 3"
                else:
                    assert server.cmd("return") == "returned"
                row = charge(client, key, GRAPH, "cancelled_after_dispatch", count)
                assert "journal" not in row and row["retention"] == "bounded_server_lifetime"
    with F["listener"](exe, root, secret, durable=False) as server:
        assert server.lookup(key)["state"] == "not_retained"
    print("Memory-only stops before the first visit and after graph lookahead, no durable receipt", flush=True)


def disconnect(exe, root):
    secret = secrets.token_urlsafe(24)
    with F["listener"](exe, root, secret) as server:
        client = Client(server, secret)
        assert server.cmd("seed-shared") == "seeded 5"
        with admitted(client, scan(GRAPH, "lost", 8)) as (response, key):
            dispatch(server, response, key, 8)
            assert server.cmd("hold-scan") == "examined 1"
        # Wait for a real deadline, not a delay chosen to race an SSE heartbeat.
        deadline = time.monotonic() + 45
        while client.lookup(key)["state"] != "unknown_outcome":
            assert time.monotonic() < deadline
            time.sleep(0.2)
        cancel(client, "lost")
        assert server.cmd("resume") == "returned 3"
        charge(client, key, GRAPH, "succeeded", 3)
        with admitted(client, scan(STATUS, "cancel", 9)) as (response, key):
            dispatch(server, response, key, 9)
            assert server.cmd("hold-scan") == "examined 1"
        cancel(client, "cancel")
        assert server.cmd("resume") == "interrupted 1"
        charge(client, key, STATUS, "cancelled_after_dispatch", 1)
    print("A lost response allowed a late return, a separate cancellation after disconnect stopped the scan", flush=True)


def scoped(exe, root):
    secret, a, b, e, t = [secrets.token_hex(32) for _ in range(5)]
    grants = [(hashlib.sha256(token.encode()).hexdigest(), "alpha") for token in (a, b, e)]
    target = (hashlib.sha256(t.encode()).hexdigest(), "ti", "b" * 32, "73", "100")
    with F["listener"](exe, root, secret, grants=grants + [target], access=[(grants[2][0], "evidence")]) as server:
        owner, peer, evidence = (Client(server, token) for token in (a, b, e))
        for name in (GRAPH, STATUS, TI):
            with post(owner, scan(name, 99, "blocked")) as response:
                item = json.loads(response.read())["result"]
                assert item["isError"] and item["structuredContent"]["status"] == "blocked_by_policy"
        assert owner.caps()["observe_budget"]["admitted_calls"]["used"] == 0
        reserved = P["T"]["reserve"](owner)
        with admitted(owner, scan(QUERY, 42, "both", operation_id=reserved)) as (stream, key):
            assert reserved == key
            cancel(peer, 42)
            cancel(peer, 42, session=owner.session)
            assert owner.lookup(key)["state"] == "queued" and peer.lookup(key)["state"] == "not_retained"
            dispatch(server, stream, key, "both")
            with admitted(peer, scan(QUERY, 42, "both")) as (other, sibling):
                cancel(peer, 42)
                event(other, interrupted=True)
                charge(peer, sibling, QUERY, "cancelled_before_execution", 0)
            assert server.cmd("return") == "returned"
            body = completed(stream, 42)
            assert "fixture-private" not in json.dumps(body)
            assert body["_meta"][RECEIPT] == charge(owner, key, QUERY, "succeeded", 2)
        with admitted(evidence, scan(QUERY, 42, "both")) as (stream, key):
            dispatch(server, stream, key, "both")
            assert server.cmd("return") == "returned"
            body = completed(stream, 42)
            assert "_meta" not in body and len(body["content"]) == 1
            assert key not in json.dumps(body) and "fixture-private" not in json.dumps(body)
        # Same principal, same wire ID and token, distinct protocol lifetimes.
        modern = P["Client"](server, a)
        with P["wire"](modern, P["query"](11, "shared")) as upstream:
            assert event(upstream) == P["progress"]("shared", 1)
            key = queued(server)
            dispatch(server, upstream, key, "shared")
            with admitted(owner, scan(QUERY, 11, "shared")) as (stream, other):
                cancel(owner, 11)
                event(stream, interrupted=True)
                charge(owner, other, QUERY, "cancelled_before_execution", 0)
            assert server.cmd("return") == "returned"
            P["result"](upstream, 11, key)
        bound = F["TargetClient"](server, t)
        denied = plain(bound, scan(TI, "blocked", "ti", action="status", target_session=bound.handle))
        assert denied["isError"] and denied["structuredContent"]["status"] == "blocked_by_policy"
        with admitted(bound, scan(QUERY, 3, 4, target_session=bound.handle)) as (stream, key):
            dispatch(server, stream, key, 4)
            assert server.cmd("hold-result") == "finished 2"
            bound.renew()
            assert server.cmd("resume") == "returned 2"
            event(stream, interrupted=True)
            assert bound.lookup(key)["observe_charge"]["payload_utf8_bytes"] == 0
        assert server.cmd("dispatch") == "refused"
    print("Principal and protocol isolation, evidence-only response and target renewal checked", flush=True)


def publication(exe, root, after_dispatch, name=STATUS):
    secret = secrets.token_urlsafe(24)
    image = root / "operations.knmcpjournal"
    with F["listener"](exe, root, secret) as server:
        client = Client(server, secret)
        assert server.cmd("seed-shared") == "seeded 5"
        with admitted(client, scan(name, 3, "locked")) as (stream, key):
            if after_dispatch:
                dispatch(server, stream, key, "locked")
                if name == TI:
                    assert server.cmd("hold-ti-status") == "sampling 0"
                else:
                    assert server.cmd("hold-scan") == "examined 1"
            original = image.read_bytes()
            with image.open("rb"):
                cancel(client, 3)
                event(stream, interrupted=True)
                if after_dispatch:
                    assert server.cmd("resume") == "interrupted 1"
            assert server.cmd("dispatch") == "refused"
            assert client.lookup(key)["status"] == "journal_unavailable"
    assert original == image.read_bytes()
    _, _, (record,) = F["read_owned_journal"](root, secret)
    assert record["name"] == name and record["operation_id"] == key and not record["automatic_retry"]
    assert record["state"] == ("unknown_outcome" if after_dispatch else "cancelled_before_execution")
    assert record["journal"]["last_recorded_phase"] == ("dispatch_authorized" if after_dispatch else "admitted")
    with F["listener"](exe, root, secret) as server:
        assert server.lookup(key) == record and server.cmd("dispatch") == "refused"
    print("Failed cancellation write preserved", record["journal"]["last_recorded_phase"], "for", name, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--previous-exe", type=Path, help="compare and reopen with the previous Release controller")
    parser.add_argument("--previous-status-exe", type=Path, help="controller with TI status fixture before session TI progress")
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions")
    exe = args.exe.resolve(strict=True)
    previous = args.previous_exe.resolve(strict=True) if args.previous_exe else None
    prior_status = args.previous_status_exe.resolve(strict=True) if args.previous_status_exe else None
    with tempfile.TemporaryDirectory(prefix="kn-mcp-session-scans-") as tmp:
        base = Path(tmp)
        expected = ti_compatibility(exe, prior_status, base)
        ti_status(exe, prior_status, base / "ti", expected)
        compatibility(exe, previous, base)
        shared(exe, previous, base / "shared")
        controls(exe, base / "controls")
        lifetime(exe, base / "lifetime")
        memory_only(exe, base / "memory")
        scoped(exe, base / "scoped")
        publication(exe, base / "queue", False)
        publication(exe, base / "running", True)
        publication(exe, base / "ti-queue", False, TI)
        publication(exe, base / "ti-running", True, TI)
        disconnect(exe, base / "disconnect")
    assert not base.exists()
    print("Session scan fixtures removed")


if __name__ == "__main__":
    main()
