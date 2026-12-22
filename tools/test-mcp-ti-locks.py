"""Exercise TI status cancellation with each real subscriber lock held separately."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import secrets
import tempfile
import time


Q = runpy.run_path(str(Path(__file__).with_name("test-mcp-session-scans.py")))
F, TI, RECEIPT = Q["F"], Q["TI"], Q["RECEIPT"]


def deadline(client, stream, key, identity):
    # The ordinary event reader waits 15 seconds. Consume the heartbeat
    # comments until the listener's 30-second response deadline.
    end = time.monotonic() + 45
    while time.monotonic() < end and stream.peek(1).startswith(b":"):
        assert stream.readline() == b":\n" and stream.readline() == b"\n"
    message = Q["event"](stream)
    assert message["id"] == identity and stream.read() == b""
    result = message["result"]
    assert result["isError"] and result["_meta"][RECEIPT] == client.lookup(key)
    pending = result["_meta"][RECEIPT]
    assert pending["state"] == "unknown_outcome" and not pending["operation_finished"]
    assert pending["observe_charge"]["payload_utf8_bytes"] is None
    Q["cancel"](client, identity)


def contended(client, lock, action, expected):
    server = client.server
    identity = lock + "-" + action
    token = "private-ti-lock-" + identity
    message = Q["scan"](TI, identity, token, action="status")
    with Q["admitted"](client, message) as (stream, key):
        Q["dispatch"](server, stream, key, token)
        started = time.perf_counter_ns()
        # The owner waits for two actual failed acquisitions, then keeps the
        # mutex until the test explicitly releases it or confirms settlement.
        assert server.cmd("lock-ti-" + lock) == "contended"
        retried = time.perf_counter_ns()
        Q["cancel"](client, identity, session="stale")
        pending = client.lookup(key)
        assert pending["engine_dispatched"] and not pending["operation_finished"]
        assert pending["observe_charge"]["payload_utf8_bytes"] is None
        if action == "cancel":
            sent = time.perf_counter_ns()
            Q["cancel"](client, identity)
            assert server.cmd("confirm") == "interrupted while locked"
            row = Q["charge"](client, key, TI, "cancelled_after_dispatch", 0)
            settled = time.perf_counter_ns()
            Q["event"](stream, interrupted=True)
            print(f"{lock} lock: two misses {(retried-started)/1e6:.3f} ms, "
                  f"cancel to receipt {(settled-sent)/1e6:.3f} ms", flush=True)
        else:
            if action == "deadline":
                deadline(client, stream, key, identity)
            assert server.cmd("release") == "returned after release"
            row = Q["charge"](client, key, TI, "succeeded", 0)
            assert row["observe_charge"]["payload_utf8_bytes"] == len(expected.encode("utf-8"))
            if action != "deadline":
                result = Q["completed"](stream, identity)
                assert result["_meta"] == {RECEIPT: row}
                assert result["content"][0]["text"] == expected
                assert result["structuredContent"]["eventsReceived"] == 7
        Q["cancel"](client, identity)
        assert client.lookup(key) == row
        return row


def check(exe, previous, root, initial):
    secret = secrets.token_urlsafe(24)
    assert initial.count('"eventsReceived":0') == 1
    expected = initial.replace('"eventsReceived":0', '"eventsReceived":7')
    rows = []
    with F["listener"](exe, root, secret) as server:
        client = Q["Client"](server, secret)
        for lock in ("state", "trace", "ring"):
            for action in ("cancel", "release"):
                rows.append(contended(client, lock, action, expected))
        rows.append(contended(client, "ring", "deadline", expected))
        usage = client.caps()["observe_budget"]
        assert usage["admitted_calls"]["used"] == len(rows) == 7
        assert usage["examined_events"]["used"] == usage["requested_events"]["used"] == 0
        assert usage["payload_utf8_bytes"]["used"] == 4 * len(expected.encode("utf-8"))
        assert server.cmd("dispatch") == "refused"
    print("Three stops before unlock, three fresh samples after release and one late return", flush=True)
    raw, _, saved = F["read_owned_journal"](root, secret)
    audit = (root / "fixture-audit.jsonl").read_bytes()
    for marker in (secret, client.session, "private-ti-lock-", "private-scan-stop", "kn-live-dbg.ti-stats.v1"):
        assert marker.encode() not in raw + audit
    records = [json.loads(line) for line in audit.splitlines()]
    for index, row in enumerate(rows):
        decisions = [e["decision"] for e in records if e.get("tool") == TI and
                     e.get("operation", {}).get("operation_id") == row["operation_id"]]
        assert decisions == ["tool-error" if index == 6 else "ok" if index % 2 else "progress_interrupted"]
        row["journal"]["recovered"] = True
    assert saved == rows
    for reader in (exe, previous):
        if reader is not None:
            with F["listener"](reader, root, secret) as server:
                assert all(server.lookup(row["operation_id"]) == row for row in rows)
                assert server.cmd("dispatch") == "refused"
    print("Seven receipts recovered without replay, zero event charges and four payloads", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--previous-exe", type=Path, help="also compare ordinary JSON and reopen receipts")
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions")
    exe = args.exe.resolve(strict=True)
    previous = args.previous_exe.resolve(strict=True) if args.previous_exe else None
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="kn-mcp-ti-locks-") as tmp:
        base = Path(tmp)
        initial = Q["ti_compatibility"](exe, None, base)
        if previous is not None:
            # Both controllers may already support SSE. Exercise the same
            # three plain JSON controls on each, in separate journal roots.
            prior = base / "prior"
            prior.mkdir()
            assert initial == Q["ti_compatibility"](previous, None, prior)
            print("Previous TI JSON matched all three current controls", flush=True)
        check(exe, previous, base / "locks", initial)
    assert not base.exists() and hashlib.sha256(exe.read_bytes()).hexdigest() == digest
    print("TI lock fixtures removed, product SHA-256", digest)


if __name__ == "__main__":
    main()
