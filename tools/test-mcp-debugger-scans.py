"""Check locked debugger timeline reads over HTTP.sys with an inert engine fixture."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import queue
import re
import runpy
import secrets
import subprocess
import tempfile
import threading
import time


Q = runpy.run_path(str(Path(__file__).with_name("test-mcp-session-scans.py")))
F = Q["F"]
QUERY, GRAPH, STATUS = Q["QUERY"], Q["GRAPH"], Q["STATUS"]
scan, cancel, event, receipt = Q["scan"], Q["cancel"], Q["event"], Q["RECEIPT"]


class DebugReader(F["Listener"]):
    """The debugger tees operator text. Only the fixture barriers drive the test."""

    def __init__(self, exe, folder, password):
        self.port = F["free_port"]()
        self.paused = False
        self.lines = queue.Queue()
        self.proc = subprocess.Popen([exe, "--self-test", "mcp-debugger-reads", str(self.port)],
                                     cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
        self.reader = threading.Thread(target=self.read_output, daemon=True)
        self.reader.start()
        self.send(password)

    def cmd(self, command):
        self.paused = command.startswith("hold-")
        return super().cmd(command)

    def read_output(self):
        for line in self.proc.stdout:
            marker = line.rstrip()
            if re.fullmatch(r"ready|refused|plain|skipped|(?:queued|dispatched) [a-f0-9]{32}|"
                            r"(?:examined|finished|returned|interrupted) [0-9]+", marker):
                self.lines.put(marker)
        self.lines.put(None)


@contextmanager
def debugger(exe, folder, secret):
    server = DebugReader(exe, folder, secret)
    try:
        assert server.lines.get(timeout=25) == "ready"
        yield Q["Client"](server, secret)
    finally:
        if server.paused and server.proc.poll() is None:
            server.send("resume")
        server.close()


def outcome(client, key, name, state):
    record = client.lookup(key)
    assert record["name"] == name and record["operation_id"] == key and record["state"] == state
    assert record["operation_finished"] and not record["automatic_retry"]
    assert record["engine_dispatched"] == record["engine_finished"] == (state != "cancelled_before_execution")
    assert record["retention"] == "bounded_server_lifetime" and not record["result_payload_retained"]
    assert "observe_charge" not in record and "journal" not in record
    return record


def verify(client, name, key, result, error=False):
    record = outcome(client, key, name, "failed" if error else "succeeded")
    assert result["isError"] == error and result["_meta"] == {receipt: record}
    assert json.loads(result["content"][-1]["text"]) == record
    if error:
        assert result["structuredContent"] == dict(schema="kn.mcp_text.v1", status="error",
                                                    content_index=0, automatic_retry=False)
        assert json.loads(result["content"][1]["text"]) == result["structuredContent"]
    else:
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    return result["content"][:-1], result["structuredContent"]


def json_call(pool, client, message, **options):
    server = client.server
    future = pool.submit(Q["plain"], client, message, **options)
    key = Q["queued"](server)
    assert server.cmd("dispatch") == "dispatched " + key
    assert server.cmd("return") == "plain"
    return key, future.result(timeout=20)


def compatibility(client, pool):
    server = client.server
    for index, (name, args, visits, flags) in enumerate((
            (STATUS, {}, 5, {"version": None}),
            (QUERY, {"source": "alpha", "limit": "100"}, 5, {"accept": "application/json"}),
            (GRAPH, {}, 3, {}),
            (QUERY, {"limit": "0"}, 0, {"version": None}))):
        token = "private-debug-progress-" + str(index)
        message = scan(name, index, token, **args)
        if not flags:
            del message["params"]["_meta"]
        key, plain = json_call(pool, client, message, **flags)
        failed = args.get("limit") == "0"
        expected = verify(client, name, key, plain, failed)
        with Q["admitted"](client, scan(name, index, token, **args)) as (stream, key):
            Q["dispatch"](server, stream, key, token)
            assert server.cmd("return") == "returned " + str(visits)
            reply = event(stream)
            assert stream.read() == b"" and reply["id"] == index and "error" not in reply
            assert verify(client, name, key, reply["result"], failed) == expected
        body = expected[1]
        if name == STATUS:
            assert body["stored"] == 5 and body["byDomain"]["process"] == 5
        elif name == GRAPH:
            assert body["totalEvents"] == 5 and body["matchedEvents"] == 2 and body["truncated"]
        elif not failed:
            assert body["count"] == 3 and body["limit"] == 100
        else:
            assert expected[0][0]["text"]
    print("Three debugger reports and one typed error matched JSON, including a limit above observe scope", flush=True)


def interruptions(client):
    server = client.server
    for number, name in enumerate((QUERY, STATUS, GRAPH), 1):
        for when in ("queued", "authorized", "reading", "finished"):
            identity = f"{number}-{when}"
            with Q["admitted"](client, scan(name, identity, number)) as (stream, key):
                if when == "queued":
                    cancel(client, identity, session="stale")
                    cancel(client, number)
                    assert client.lookup(key)["state"] == "queued"
                    Q["invalid"](client, scan(STATUS, identity, "other"), 400, -32602)
                    Q["invalid"](client, scan(QUERY, "second", number), 400, -32602)
                    cancel(client, identity)
                    event(stream, interrupted=True)
                    assert server.cmd("dispatch") == "refused"
                    outcome(client, key, name, "cancelled_before_execution")
                    continue
                Q["dispatch"](server, stream, key, number)
                visits = {STATUS: 5, QUERY: 2, GRAPH: 3}[name]
                if when == "reading":
                    hold, count = ("hold-graph", 3) if name == GRAPH else ("hold-scan", 1)
                    assert server.cmd(hold) == f"examined {count}"
                elif when == "finished":
                    assert server.cmd("hold-result") == f"finished {visits}"
                cancel(client, identity)
                event(stream, interrupted=True)
                pending = client.lookup(key)
                assert pending["engine_dispatched"] and not pending["operation_finished"]
                if when == "authorized":
                    assert server.cmd("return") == "skipped"
                elif when == "reading":
                    assert server.cmd("resume") == f"interrupted {count}"
                else:
                    assert server.cmd("resume") == f"returned {visits}"
                record = outcome(client, key, name, "succeeded" if when == "finished" else "cancelled_after_dispatch")
                cancel(client, identity)
                assert client.lookup(key) == record
    print("Twelve cancellation schedules, including graph lookahead, no early or reversed settlement", flush=True)


def isolation(client, pool):
    server = client.server
    for name in (STATUS, GRAPH, QUERY):
        Q["invalid"](client, scan(name, "bad-id", False), 200, -32602)
    assert server.cmd("dispatch") == "refused"
    # These names never select a timeline handler, even with a progress request.
    for name in ("ti.subscribe", "byovd.status"):
        key, result = json_call(pool, client, scan(name, "other", "other-token"))
        verify(client, name, key, result, True)
        assert result["content"][0]["text"] == "fixture only reads retained events"
    with Q["admitted"](client, scan(QUERY, "12", "34")) as (first, running):
        Q["dispatch"](server, first, running, "34")
        with Q["admitted"](client, scan(STATUS, 12, 34)) as (next_stream, queued):
            Q["invalid"](client, scan(GRAPH, 13, 35), 429, -32000)
            cancel(client, 12)
            event(next_stream, interrupted=True)
            outcome(client, queued, STATUS, "cancelled_before_execution")
        assert server.cmd("return") == "returned 2"
        verify(client, QUERY, running, Q["completed"](first, "12"))
    assert server.cmd("dispatch") == "refused"
    print("Two active streams separated numeric and string IDs and refused an extra request", flush=True)
    old = client.session
    with Q["admitted"](client, scan(QUERY, 55, "lifetime")) as (stream, key):
        Q["dispatch"](server, stream, key, "lifetime")
        assert server.cmd("hold-scan") == "examined 1"
        client.call("initialize")
        cancel(client, 55, session=old)
        cancel(client, 55)
        assert server.cmd("resume") == "returned 2"
        event(stream, interrupted=True)
        outcome(client, key, QUERY, "succeeded")
    assert server.cmd("dispatch") == "refused"
    print("Malformed inputs refused, other tools stayed on JSON and session rotation isolated the old reader", flush=True)
    return key, old


def disconnect(client):
    server = client.server
    for identity in ("closed", "cancel"):
        token = "lost-" + identity
        with Q["admitted"](client, scan(GRAPH, identity, token)) as (stream, key):
            Q["dispatch"](server, stream, key, token)
            assert server.cmd("hold-scan") == "examined 1"
        if identity == "cancel":
            cancel(client, identity)
            assert server.cmd("resume") == "interrupted 1"
            outcome(client, key, GRAPH, "cancelled_after_dispatch")
        else:
            assert server.cmd("resume") == "returned 3"
            outcome(client, key, GRAPH, "succeeded")
    print("Closed response allowed completion and a separate stop after close reached the engine", flush=True)


def deadline(client):
    server = client.server
    with Q["admitted"](client, scan(STATUS, "wait", "deadline")) as (stream, key):
        Q["dispatch"](server, stream, key, "deadline")
        assert server.cmd("hold-scan") == "examined 1"
        # The ordinary event reader waits 15 s. The engine deadline is 30 s.
        limit = time.monotonic() + 45
        while time.monotonic() < limit and stream.peek(1).startswith(b":"):
            assert stream.readline() == b":\n" and stream.readline() == b"\n"
        result = event(stream)["result"]
        assert stream.read() == b"" and result["isError"]
        assert result["structuredContent"]["schema"] == "kn.mcp_text.v1"
        assert result["structuredContent"]["status"] == "unknown_outcome"
        row = result["_meta"][receipt]
        assert row == client.lookup(key) and row["state"] == "unknown_outcome" and not row["operation_finished"]
        cancel(client, "wait")
        assert server.cmd("resume") == "returned 5"
        outcome(client, key, STATUS, "succeeded")
    print("Real deadline returned a debugger text descriptor, late completion settled the original ID", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions")
    exe = args.exe.resolve(strict=True)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    secret = secrets.token_urlsafe(24)
    with tempfile.TemporaryDirectory(prefix="kn-debugger-reads-") as tmp:
        folder = Path(tmp)
        with debugger(exe, folder, secret) as client, ThreadPoolExecutor(max_workers=1) as pool:
            compatibility(client, pool)
            interruptions(client)
            key, old = isolation(client, pool)
            disconnect(client)
            deadline(client)
        raw = (folder / "fixture-audit.jsonl").read_bytes()
        for marker in (secret, "private-debug-progress-", "private-scan-stop", "synthetic-retained-event"):
            assert marker.encode() not in raw
        entries = [json.loads(line) for line in raw.splitlines()]
        matching = [e for e in entries if e.get("tool") == QUERY and
                    e.get("operation", {}).get("operation_id") == key]
        assert len(matching) == 1 and matching[0]["session"] == old
        assert matching[0]["decision"] == "progress_interrupted" and not matching[0]["writeArmed"]
        assert json.loads(matching[0]["args"]) == {"limit": "2"}
        with debugger(exe, folder, secret) as client:
            assert client.lookup(key)["state"] == "not_retained"
            assert client.server.cmd("dispatch") == "refused"
        print("Audit kept original session and arguments, in-memory receipts expired at restart", flush=True)
    assert not folder.exists() and hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("Debugger read fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
