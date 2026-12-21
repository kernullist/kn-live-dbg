"""Exercise cooperative stops and outcome publication on the real scoped listener."""

import argparse
from pathlib import Path
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE / "test-mcp-progress.py"))
W, T, Client, lookup = (P[k] for k in ("W", "T", "Client", "lookup"))
GET, CANCEL, QUERY, META, control = (W[k] for k in ("GET", "CANCEL", "QUERY", "META", "control"))
STOPPED = "cancelled_after_dispatch"


def two(client):
    job = client.call(QUERY, dict(limit="2"), result_type="task", meta=META)
    assert job["status"] == "working"
    return job["taskId"]


def hold(server, key):
    assert server.cmd("queued") == "queued " + key
    assert server.cmd("dispatch") == "dispatched " + key
    assert server.cmd("hold-scan") == "examined 1"


def stopped(client, key, requested, examined):
    receipt = lookup(client, key)
    assert receipt["operation_id"] == key and receipt["state"] == STOPPED
    assert receipt["engine_dispatched"] and receipt["engine_finished"] and receipt["operation_finished"]
    assert not receipt["automatic_retry"] and not receipt["result_payload_retained"]
    assert receipt["journal"]["last_recorded_phase"] == "engine_returned"
    assert not receipt["journal"]["recovered"]
    cost = receipt["observe_charge"]
    assert cost["admitted_calls"] == 1 and cost["requested_events"] == requested
    assert cost["examined_events"] == examined and cost["payload_utf8_bytes"] == 0
    return dict(receipt, journal=dict(receipt["journal"], recovered=True))


def tasks(exe, previous, root):
    unlock, owner, other = T["secret"](), T["secret"](), T["secret"]()
    grants = [T["grant"](k) for k in (owner, other)]
    image = root / "operations.knmcpjournal"
    with T["listener"](exe, root, unlock, grants=grants) as server:
        client, peer = Client(server, owner), Client(server, other)
        first = W["start"](client)["taskId"]
        assert server.cmd("dispatch") == "dispatched " + first
        assert control(client, CANCEL, first) == {} and control(client, GET, first)["status"] == "working"
        assert server.cmd("return") == "returned"
        settled = control(client, GET, first)
        assert settled["status"] == "cancelled" and "result" not in settled
        initial = stopped(client, first, 1, 0)

        job = two(client)
        with W["subscribe"](client, [job], "stop") as stream:
            original = W["snapshot"](stream, "stop", client, job)
            assert original["status"] == "working"
            hold(server, job)
            sibling = W["start"](client)["taskId"]
            before = image.read_bytes()
            for _ in range(2):
                assert control(client, CANCEL, job) == {}
                assert control(client, GET, job) == original
                assert lookup(client, job)["observe_charge"]["examined_events"] is None
                assert image.read_bytes() == before
            assert server.cmd("resume") == "interrupted 1"
            terminal = W["snapshot"](stream, "stop", client, job)
            assert terminal["status"] == "cancelled" and "result" not in terminal and "pollIntervalMs" not in terminal
            W["finish"](stream, "stop")
        actual = stopped(client, job, 2, 1)
        after = image.read_bytes()
        assert before != after and control(client, CANCEL, job) == {}
        assert control(client, GET, job) == terminal and image.read_bytes() == after
        usage = client.caps()["observe_budget"]
        assert usage["admitted_calls"]["used"] == 3 and usage["requested_events"]["used"] == 4
        assert usage["examined_events"]["used"] == 1 and usage["payload_utf8_bytes"]["used"] == 0
        assert server.cmd("dispatch") == "dispatched " + sibling
        assert control(peer, CANCEL, sibling, status=400, error=-32602) == control(
            peer, CANCEL, "0" * 32, status=400, error=-32602)
        assert server.cmd("return") == "returned"
        assert control(client, GET, sibling)["status"] == "completed"
        assert lookup(client, sibling)["state"] == "succeeded"
        assert server.cmd("dispatch") == "refused"
    rows = P["rows"](root, unlock)
    assert rows[:2] == [initial, actual] and len(rows) == 3 and rows[2]["operation_id"] == sibling
    saved = image.read_bytes()
    for reader in ([previous, exe] if previous else [exe]):
        with T["listener"](reader, root, unlock, grants=grants) as server:
            client = Client(server, owner)
            assert [lookup(client, k) for k in (first, job, sibling)] == rows
            control(client, GET, job, status=400, error=-32602)
            assert server.cmd("dispatch") == "refused"
        assert saved == image.read_bytes()
    print("Before first visit and during scan, one owner, independent sibling, polled and streamed state,",
          "reopened by", "parent and candidate" if previous else "candidate", flush=True)


def disconnect(exe, root):
    unlock, owner = T["secret"](), T["secret"]()
    with T["listener"](exe, root, unlock, grants=[T["grant"](owner)]) as server:
        client = Client(server, owner)
        job = client.reserve()
        request = P["query"](1, "progress", job, limit="2")
        with P["wire"](client, request) as stream:
            assert P["event"](stream) == P["progress"]("progress", 1)
            assert server.cmd("dispatch") == "dispatched " + job
            assert P["event"](stream) == P["progress"]("progress", 2)
            assert server.cmd("hold-scan") == "examined 1"
        P["wait_state"](client, job, "unknown_outcome")
        assert not lookup(client, job)["engine_finished"]
        assert server.cmd("resume") == "interrupted 1"
        P["wait_state"](client, job, STOPPED)
        actual = stopped(client, job, 2, 1)
        usage = client.caps()["observe_budget"]
        assert usage["examined_events"]["used"] == 1 and usage["payload_utf8_bytes"]["used"] == 0
    assert P["rows"](root, unlock) == [actual]
    print("Progress disconnect during scan, first visit charged and no partial payload", flush=True)


def missing_return(exe, root, crash):
    unlock, owner = T["secret"](), T["secret"]()
    grants = [T["grant"](owner)]
    image = root / "operations.knmcpjournal"
    with T["listener"](exe, root, unlock, grants=grants) as server:
        client = Client(server, owner)
        job = two(client)
        hold(server, job)
        before = image.read_bytes()
        assert control(client, CANCEL, job) == {} and control(client, GET, job)["status"] == "working"
        if crash:
            server.kill()
        else:
            with W["subscribe"](client, [job], 0) as stream:
                assert W["snapshot"](stream, 0, client, job)["status"] == "working"
                with image.open("rb"):
                    assert server.cmd("resume") == "interrupted 1"
                W["event"](stream, interrupted=True)
            control(client, GET, job, status=500, error=-32603)
            assert server.cmd("dispatch") == "refused"
    assert before == image.read_bytes()
    row, = P["rows"](root, unlock)
    assert row["operation_id"] == job and row["state"] == "unknown_outcome"
    assert row["engine_dispatched"] and not row["engine_finished"] and not row["operation_finished"]
    assert row["journal"]["last_recorded_phase"] == "dispatch_authorized" and row["journal"]["recovered"]
    assert row["observe_charge"]["examined_events"] is row["observe_charge"]["payload_utf8_bytes"] is None
    with T["listener"](exe, root, unlock, grants=grants) as server:
        client = Client(server, owner)
        assert lookup(client, job) == row and not row["automatic_retry"]
        control(client, GET, job, status=400, error=-32602)
        assert server.cmd("dispatch") == "refused"
    print("Only dispatch recovered after", "process exit" if crash else "failed final publication", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--previous-exe", type=Path, help="also reopen this fixture with the preceding task-aware build")
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions")
    exe = args.exe.resolve(strict=True)
    previous = args.previous_exe.resolve(strict=True) if args.previous_exe else None
    with tempfile.TemporaryDirectory(prefix="kn-interrupt-") as tmp:
        base = Path(tmp)
        tasks(exe, previous, base / "tasks")
        disconnect(exe, base / "disconnect")
        missing_return(exe, base / "exit", True)
        missing_return(exe, base / "lock", False)
    assert not base.exists()
    print("Cooperative stop fixtures removed")


if __name__ == "__main__":
    main()
