"""Validate observe tool contracts against HTTP.sys and the HTTPS stdio adapter."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import tempfile
import time

from jsonschema import Draft202012Validator


HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE / "test-mcp-session-bridge.py"))
Q, F, P, T = (B[k] for k in ("Q", "F", "P", "T"))
H, N, S = P["H"], P["N"], P["S"]
QUERY, RECEIPT, LOOKUP = Q["QUERY"], Q["RECEIPT"], "operations.get"
STATUS, GRAPH, TI = "timeline.status", "graph.query", "ti.subscribe"
ALL = {QUERY, LOOKUP, STATUS, GRAPH, TI}


def schemas(tools, names):
    assert len(tools) == len(names) and {t["name"] for t in tools} == names
    found = {}
    for tool in tools:
        spec = tool["outputSchema"]
        assert spec["type"] == "object" and "$ref" not in json.dumps(spec)
        Draft202012Validator.check_schema(spec)
        found[tool["name"]] = Draft202012Validator(spec)
    return found


def reject(validator, body):
    assert not validator.is_valid(body), "invalid structured result accepted"


def check(contracts, name, result, *, error=False, index=0):
    data = result["structuredContent"]
    assert json.loads(result["content"][index]["text"]) == data
    assert result["isError"] is error
    assert contracts[name].is_valid(data), (name, sorted(data), data.get("state"), data.get("status"))
    if RECEIPT in result.get("_meta", {}):
        receipt = result["_meta"][RECEIPT]
        assert json.loads(result["content"][-1]["text"]) == receipt
        assert contracts[LOOKUP].is_valid(receipt), receipt["state"]
    return data


def catalog(server):
    response = server.rpc("tools/list")
    manifest = server.rpc("resources/read", {"uri": "kn://capabilities"})
    assert json.loads(manifest["contents"][0]["text"])["tools"] == response
    return response["tools"]


def shared(exe, previous, root, pool):
    password = T["secret"]()
    if previous:
        with F["listener"](previous, root / "previous", password) as server:
            prior = catalog(server)
            assert all("outputSchema" not in item for item in prior)
    with F["listener"](exe, root / "shared", password) as server:
        tools = catalog(server)
        if previous:
            assert [{k: v for k, v in t.items() if k != "outputSchema"} for t in tools] == prior
        validators = schemas(tools, ALL)
        for validator in validators.values():
            reject(validator, {})
            reject(validator, {"status": "succeeded", "automatic_retry": False})
        assert server.cmd("seed-shared") == "seeded 5"
        # The journal fixture normally has only the timeline reader. Keep its
        # engine denial separate from the explicit inactive TI status response.
        denied_key, pending = server.begin(pool, TI, {"action": "status"})
        assert server.cmd("dispatch") == "dispatched " + denied_key
        assert server.cmd("return") == "returned"
        denied = pending.result(timeout=15)
        assert check(validators, TI, denied, error=True)["status"] == "blocked_by_policy"
        assert server.lookup(denied_key)["state"] == "failed"
        keys = []
        for name, args in ((STATUS, {}), (QUERY, {"limit": "2"}), (GRAPH, {"limit": "2"}), (TI, {"action": "status"})):
            key, pending = server.begin(pool, name, args)
            keys.append(key)
            assert server.cmd("dispatch") == "dispatched " + key
            assert server.cmd("return-ti-status" if name == TI else "return") == "returned"
            result = pending.result(timeout=15)
            body = check(validators, name, result)
            row = server.lookup(key)
            assert row["state"] == "succeeded" and result["_meta"][RECEIPT] == row
            reject(validators[LOOKUP], dict(row, automatic_retry=True))
            reject(validators[LOOKUP], dict(row, operation_id="x"))
            reject(validators[LOOKUP], dict(row, effects_verified=True))
            reject(validators[name], dict(body, unexpected=True))
            broken = copy.deepcopy(body)
            if name == STATUS:
                assert body["stored"] == 5
                broken["bySource"]["alpha"] = -1
            elif name == GRAPH:
                assert body["matchedEvents"] == 2
                del broken["edges"][0]["to"]
            elif name == QUERY:
                assert body["count"] == 2
                broken["events"][0]["eventId"] = False
            else:
                assert not body["active"] and body["eventsReceived"] == 0
                broken["tiSessionLoss"]["eventsLost"] = "0"
            reject(validators[name], broken)
        missing = server.rpc("tools/call", dict(name=LOOKUP, arguments={"operation_id": "0" * 32}))
        miss = check(validators, LOOKUP, missing, error=True)
        assert miss["state"] == "not_retained"
        reject(validators[LOOKUP], dict(miss, state="succeeded"))
        for name, args in ((TI, {"action": "start"}), (QUERY, {"limit": "99"}), (LOOKUP, {})):
            denied = server.rpc("tools/call", dict(name=name, arguments=args))
            assert check(validators, name, denied, error=True)["status"] in ("invalid_arguments", "blocked_by_policy")
        assert server.cmd("dispatch") == "refused"
    with F["listener"](exe, root / "shared", password) as server:
        current = schemas(catalog(server), ALL)
        failed = server.lookup(denied_key)
        assert failed["journal"]["recovered"] and failed["state"] == "failed" and current[LOOKUP].is_valid(failed)
        for key in keys:
            row = server.lookup(key)
            assert row["journal"]["recovered"] and current[LOOKUP].is_valid(row)
    print("Five observe contracts, four successes and one TI failure verified again after recovery", flush=True)


def scoped(exe, root, pool):
    source, target, evidence, records = [T["secret"]() for _ in range(4)]
    grants = [T["grant"](source), (*T["grant"](target, "ti"), "b" * 32, "73", "100"),
              T["grant"](evidence), T["grant"](records)]
    with F["listener"](exe, root, T["secret"](), grants=grants,
                       access=[(grants[2][0], "evidence"), (grants[3][0], "operations")]) as server:
        scoped_results = []
        for token, visible in ((source, {QUERY, LOOKUP}), (target, {QUERY, LOOKUP}),
                               (evidence, {QUERY}), (records, {LOOKUP})):
            client = (F["TargetClient"] if token == target else F["SourceClient"])(server, token)
            modern = H["Client"](server, token)
            listing = client.call("tools/list")["result"]
            assert listing == client.caps()["tools"] == modern.post("tools/list") == modern.caps()["tools"]
            validators = schemas(listing["tools"], visible)
            if token == records:
                assert modern.call(QUERY, {})["isError"]
                missing = modern.call(LOOKUP, {"operation_id": scoped_results[0][2]})
                assert check(validators, LOOKUP, missing, error=True)["state"] == "not_retained"
                continue
            args = {"limit": "2"}
            if token == target:
                handle = modern.caps()["target_session"]
                args["target_session"] = handle
                wrong = modern.call(QUERY, dict(args, target_session="0" * 32))
                assert check(validators, QUERY, wrong, error=True)["status"] == "target_session_unavailable"
            pending = pool.submit(modern.call, QUERY, args)
            key = Q["queued"](server)
            assert server.cmd("dispatch") == "dispatched " + key and server.cmd("return") == "returned"
            result = pending.result(timeout=15)
            body = check(validators, QUERY, result)
            assert len(body["events"]) == body["returned"] == 2
            assert ("target_pid" in body["events"][0]) == (token != target)
            broken = copy.deepcopy(body)
            broken["events"][0]["summary"] = "unexpected"
            reject(validators[QUERY], broken)
            reject(validators[QUERY], dict(body, events=body["events"] * 33))
            if token == target:
                broken = copy.deepcopy(body)
                broken["events"][0]["target_pid"] = 123
                reject(validators[QUERY], broken)
            if token == evidence:
                assert "_meta" not in result and key not in json.dumps(result)
            else:
                scoped_results.append((validators[QUERY], body, key))
                task = N["start"](modern, target_session=handle) if token == target else N["start"](modern)
                assert Q["queued"](server) == task["taskId"]
                assert server.cmd("dispatch") == "dispatched " + task["taskId"]
                assert server.cmd("return") == "returned"
                settled = N["control"](modern, N["GET"], task["taskId"])
                assert settled["status"] == "completed"
                check(validators, QUERY, settled["result"])
                denied = modern.call(QUERY, dict(args, operation_id="1" * 32))
                assert check(validators, QUERY, denied, error=True)["status"] == "reservation_unavailable"
                form = {**H["META"], H["CAPS"]: {"elicitation": {"form": {}}}}
                for action in ("decline", "cancel"):
                    params = dict(name=QUERY, arguments=dict(args, limit="ask"), inputResponses={"window": {"action": action}})
                    stopped = modern.post("tools/call", params, meta=form)
                    assert check(validators, QUERY, stopped, error=True)["status"] == (
                        "input_cancelled" if action == "cancel" else "input_declined")
        left, right = scoped_results
        reject(left[0], right[1])
        reject(right[0], left[1])
    print("Four grants, both HTTP revisions, source and target separation, nested Tasks and denials", flush=True)


def limits(exe, root, pool):
    # Sixteen evidence readers leave exactly one 64-event window per reader.
    tokens = [T["secret"]() for _ in range(16)]
    grants = [T["grant"](token) for token in tokens]
    with F["listener"](exe, root / "memory", T["secret"](), grants=grants, durable=False) as server:
        client = F["SourceClient"](server, tokens[0])
        validators = schemas(client.caps()["tools"]["tools"], {QUERY, LOOKUP})
        body, receipt = client.query(pool, {"limit": "64"})
        assert validators[QUERY].is_valid(body) and validators[LOOKUP].is_valid(receipt)
        assert receipt["retention"] == "bounded_server_lifetime" and "journal" not in receipt
        denial = client.tool(QUERY, {"limit": "1"})
        denied = check(validators, QUERY, denial, error=True)
        assert denied["dimension"] == "requested_events" and denied["stage"] == "admission"
        reject(validators[QUERY], dict(denied, stage="succeeded"))
        assert server.cmd("dispatch") == "refused"
    journal = root / "failed"
    with F["listener"](exe, journal, T["secret"]()) as server:
        validators = schemas(catalog(server), ALL)
        key, pending = server.begin(pool, STATUS, {})
        assert server.cmd("dispatch") == "dispatched " + key
        with (journal / "operations.knmcpjournal").open("rb"):
            assert server.cmd("return") == "returned"
            failed = pending.result(timeout=15)
            assert failed["_meta"][RECEIPT]["state"] == "unknown_outcome"
            # The shortened publication-failure receipt is metadata, not
            # the structuredContent of a successful operations.get call.
            assert validators[STATUS].is_valid(failed["structuredContent"]) and failed["isError"]
            assert failed["structuredContent"] == {"status": "journal_unavailable", "automatic_retry": False}
            unavailable = server.rpc("tools/call", dict(name=LOOKUP, arguments={"operation_id": key}))
            assert check(validators, LOOKUP, unavailable, error=True) == failed["structuredContent"]
    print("Form stops, memory-only settlement, admission budget and failed journal publication", flush=True)


def deadlines(exe, root):
    password = T["secret"]()
    with F["listener"](exe, root, password) as server:
        validators = schemas(catalog(server), ALL)
        # Use asynchronous streams so the listener can service operations.get
        # while the first job is held and the second stays queued.
        client = F["SourceClient"](server, password)
        with Q["admitted"](client, Q["scan"](STATUS, 1, "a")) as (late, running):
            Q["dispatch"](server, late, running, "a")
            with Q["admitted"](client, Q["scan"](QUERY, 2, "b")) as (waiting, queued):
                for key, state in ((running, "running"), (queued, "queued")):
                    row = client.lookup(key)
                    assert row["state"] == state and validators[LOOKUP].is_valid(row)
                for name, stream, key, text, state, status in (
                        (STATUS, late, running, "outcome unknown", "unknown_outcome", "unknown_outcome"),
                        (QUERY, waiting, queued, "cancelled before execution", "cancelled_before_execution", "result_unavailable")):
                    deadline = time.monotonic() + 45
                    while stream.peek(1).startswith(b":"):
                        assert time.monotonic() < deadline
                        assert stream.readline() == b":\n" and stream.readline() == b"\n"
                    frame = Q["event"](stream)
                    assert frame["id"] == (1 if name == STATUS else 2) and stream.read() == b""
                    result = frame["result"]
                    assert text in result["content"][0]["text"]
                    assert check(validators, name, result, error=True, index=1) == dict(status=status, automatic_retry=False)
                    assert result["_meta"][RECEIPT]["state"] == state
                    assert client.lookup(key) == result["_meta"][RECEIPT]
        assert server.cmd("return") == "returned" and server.cmd("dispatch") == "refused"
        assert client.lookup(running)["state"] == "succeeded"
        assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 2
    print("Two real deadlines preserved the first text and distinct receipts, late completion without replay", flush=True)


def stdio(exe, root, tools, openssl):
    root.mkdir()
    for revision in (B["VERSION"], S["REVISION"]):
        folder = root / revision
        folder.mkdir()
        token = T["secret"]()
        with F["listener"](exe, folder / "journal", T["secret"](), grants=[T["grant"](token)]) as server:
            relay = B["Relay"](server, openssl, token)
            with B["A"]["serve"](folder, "resource", relay) as port:
                location = folder / "resource"
                cmd = B["command"](port, location, tools) + ["--stdio-protocol", revision]
                with B["W"]["stdio_process"](cmd, location, token) as (send, read):
                    if revision == B["VERSION"]:
                        B["handshake"](send, read)

                    def rpc(index, method, **params):
                        if revision == B["VERSION"]:
                            send(B["request"](index, method, **params))
                            return B["result"](read, index)
                        send(S["request"](method, params, index))
                        return S["complete"](read(), index)

                    listing = rpc(1, "tools/list")
                    manifest = rpc(2, "resources/read", uri="kn://capabilities")
                    assert json.loads(manifest["contents"][0]["text"])["tools"] == listing
                    contracts = schemas(listing["tools"], {QUERY, LOOKUP})
                    result = rpc(3, "tools/call", name=LOOKUP, arguments={"operation_id": "0" * 32})
                    assert check(contracts, LOOKUP, result, error=True)["state"] == "not_retained"
            assert not relay.failed and B["A"]["closed"](port)
    print("Both HTTPS stdio revisions preserved catalogs and the not-retained result", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--previous-exe", type=Path)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    parser.add_argument("--tools", type=Path, default=HERE)
    args = parser.parse_args()
    if not __debug__ or not args.openssl:
        parser.error("enable assertions and supply --openssl")
    exe, tools = args.exe.resolve(strict=True), args.tools.resolve(strict=True)
    previous = args.previous_exe.resolve(strict=True) if args.previous_exe else None
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-mcp-output-schema-") as tmp, ThreadPoolExecutor(2) as pool:
        root = Path(tmp)
        shared(exe, previous, root, pool)
        scoped(exe, root / "scoped", pool)
        limits(exe, root, pool)
        stdio(exe, root / "stdio", tools, args.openssl)
        deadlines(exe, root / "deadlines")
    assert not root.exists() and digest == hashlib.sha256(exe.read_bytes()).hexdigest()
    print("Output schema fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
