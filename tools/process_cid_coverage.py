"""Check CID observation counts and closed-log publication without opening a device."""

import json


SETUP = ("directory_layout", "table_layout", "process_layout", "type_layout", "entry_geometry", "type_metadata")
BEFORE = ("anchor_unavailable", "snapshot_unavailable", "snapshot_check_unavailable", "snapshot_changed", "no_slots")
DURING = ("slot_overflow", "pointer_decode", "object_type", "process_identity", "thread_identity",
          "entry_check_unavailable", "entry_changed")
AFTER = ("final_check_unavailable", "final_changed", "membership_incomplete", "complete")


def check(condition, label):
    if not condition:
        raise ValueError(label)


def same(actual, expected, label):
    check(json.dumps(actual, sort_keys=True, allow_nan=False) ==
          json.dumps(expected, sort_keys=True, allow_nan=False), label)


def number(value):
    check(type(value) is int and 0 <= value < 2**64, "unsigned count")
    return value


def reads(values):
    keys = ("requests", "requested_bytes", "failed")
    check(set(values) == set(keys), "reader fields")
    result = [number(values[k]) for k in keys]
    check(result[2] <= result[0] and (result[0] or not result[1]), "reader failures")
    return result


def verify(row):
    same([row["source"], row["scope"], row["phase"], row["call_count"], row["last_call"], row["close"]],
         ["cid", "collector_only", "discovery", 0, None, None], "collector boundary")
    check(int(row["start_ms"]) <= int(row["end_ms"]), "interval")
    stopped = row["stopped"]
    check(type(stopped) is str, "stop reason")
    completed = False
    observed = 0
    succeeded = None
    reason = ""
    if "cid_attempts" not in row:
        check(bool(stopped), "missing CID observation")
    else:
        obs = row["cid_attempts"]
        check(set(obs) == {"schema", "scope", "maximum_attempts", "setup", "setup_reads", "attempts", "total_reads"},
              "CID fields")
        same([obs["schema"], obs["scope"], obs["maximum_attempts"]],
             ["kn.process_cid_attempts.v1", "collector_reader", 3], "scope")
        attempts = obs["attempts"]
        check(type(attempts) is list and len(attempts) <= 3, "attempt bound")
        check(obs["setup"] in SETUP + ("ready",) and bool(attempts) == (obs["setup"] == "ready"), "setup")
        totals = reads(obs["setup_reads"])
        for index, attempt in enumerate(attempts, 1):
            check(set(attempt) == {"sequence", "outcome", "reads", "classification"}, "attempt fields")
            same(attempt["sequence"], index, "attempt order")
            totals = [a + b for a, b in zip(totals, reads(attempt["reads"]))]
            outcome = attempt["outcome"]
            check(outcome in BEFORE + DURING + AFTER, "outcome")
            if outcome in ("complete", "anchor_unavailable"):
                check(index == len(attempts), "terminal outcome")
            counts = attempt["classification"]
            observed = 0
            if outcome in BEFORE:
                check(counts is None, "classification not started")
                continue
            check(type(counts) is dict and set(counts) ==
                  {"nonempty_visited", "processes", "threads", "unclassified", "system_seen"}, "classification")
            process, thread, other = (number(counts[k]) for k in ("processes", "threads", "unclassified"))
            system = counts["system_seen"]
            check(type(system) is bool and process >= int(system), "system")
            check(process + thread + other == number(counts["nonempty_visited"]), "entry conservation")
            check(other == int(outcome in DURING), "first unclassified entry")
            observed = process - int(system)
            completed = outcome == "complete"
            if completed or outcome == "membership_incomplete":
                check(completed == bool(system and thread), "membership")
        same(reads(obs["total_reads"]), totals, "reader totals")
        succeeded = completed or bool(observed)
        reason = "" if completed else ("partial" if succeeded else "collector_failed")
    same([row[k] for k in ("collector_succeeded", "collector_complete", "complete", "observed", "published", "reason")],
         [succeeded, None if succeeded is None else completed, completed and not stopped,
          observed, 0 if stopped else observed, reason], "publication")


def decimal_u64(value):
    check(type(value) is str and 1 <= len(value) <= 20 and value.isascii() and value.isdecimal()
          and str(int(value)) == value, "unsigned decimal")
    return number(int(value))


def verify_supplement(extra, collector, totals, scan_stop):
    requests, requested, failures = totals
    if extra is None:
        return requests == 0, 0
    same([extra[k] for k in ("call_limit", "byte_limit", "lookups")], [131071, 16 << 20, 0], "shared limits")
    recorded, refused, invoked, charged, accepted, omitted = (number(extra[k]) for k in
        ("recorded", "refused", "invoked", "charged_bytes", "accepted", "undescribed"))
    stopped, outcomes = extra["stopped"], extra["outcomes"]
    check(0 < recorded <= 131072 and accepted <= invoked <= min(recorded, 131071)
          and invoked == number(extra["charged_calls"]) and invoked <= charged <= min(4096 * invoked, 16 << 20)
          and type(outcomes) is list and 0 < len(outcomes) <= 24 and (not omitted or len(outcomes) == 24)
          and stopped in ("", "cancelled", "deadline", "source_changed", "receipt_limit", "byte_limit",
                          "call_limit", "parse_limit", "clock_conflict")
          and (not stopped or collector["stopped"] and collector["stopped"] in (stopped, scan_stop))
          and (not refused or stopped),
          "supplementary coverage")
    counts = calls = successes = transferred = exact = sent = 0
    deferred = None
    ids = set()
    mixed = False
    for row in outcomes:
        key, n = number(row["id"]), number(row["count"])
        check(0 < key <= recorded and key not in ids and n > 0, "group")
        ids.add(key)
        check(row["kind"] in ("cid", "handle_owners"), "origin")
        mixed |= row["kind"] != "cid"
        check(all(type(row[k]) is bool for k in ("invoked", "accepted", "cancellation_observed",
                                                  "operation_deadline_exceeded")), "read flags")
        check(type(row["rejection"]) is str and row["accepted"] == (row["rejection"] == ""), "admission")
        decimal_u64(row["source_epoch"])
        transport, delivered = row["transport_win32"], row["transport_succeeded"]
        check((transport is None and delivered is None) or
              (row["invoked"] and number(transport) < 1 << 32 and type(delivered) is bool), "transport")
        if not row["invoked"]:
            check(row["transferred_bytes"] is None and row["backend_copy_attempted"] is None
                  and row["source_epoch"] == "0" and row["side_effects_possible"] is False
                  and row["validation_reason"] == ""
                  and row["cancellation_observed"] == (row["rejection"] == "cancelled")
                  and row["operation_deadline_exceeded"] == (row["rejection"] == "deadline"), "local refusal")
            check(row["state"] in ("skipped", "budget_deferred"), "local read state")
            if row["state"] == "budget_deferred":
                # Admit records one terminal row. Later requests cannot
                # reserve another row, even in a subsequent retry.
                check(deferred is None and n == 1 and stopped not in ("", "receipt_limit", "source_changed")
                      and row["rejection"] == stopped, "admission stop")
                deferred = key
        if row["rejection"] == "cancelled":
            check(row["cancellation_observed"], "cancellation")
        if row["rejection"] == "deadline":
            check(row["operation_deadline_exceeded"], "deadline")
        if row["cancellation_observed"] or row["operation_deadline_exceeded"]:
            check(bool(stopped), "missing stop")
        if row["accepted"]:
            check(row["invoked"] and row["state"] == "complete" and not row["cancellation_observed"]
                  and not row["operation_deadline_exceeded"] and delivered is not False
                  and row["source_epoch"] in ("0", extra["connection_epoch"])
                  and (row["status"] is None or number(row["status"]) == 0) and row["validation_reason"] == ""
                  and (row["backend_copy_attempted"] is None or row["backend_copy_attempted"] is True),
                  "accepted read")
            if row["transferred_bytes"] is not None:
                length = number(row["transferred_bytes"])
                check(0 < length <= 4096, "accepted length")
                transferred += length * n
                exact += n
        if row["kind"] == "cid" and transport is not None:
            sent += n
        counts += n
        calls += n * row["invoked"]
        successes += n * row["accepted"]
    check(counts + omitted == recorded and calls <= invoked <= calls + omitted
          and successes <= accepted <= successes + invoked - calls
          and invoked - exact <= charged - transferred <= 4096 * (invoked - exact), "outcome totals")
    # A bounded status summary can omit groups. Shared counters cannot
    # assign every refused request to a particular collector.
    if mixed or omitted:
        return False, sent
    check(ids == set(range(1, len(ids) + 1)), "group order")
    check(deferred is None or deferred == len(ids), "terminal admission group")
    if stopped == "receipt_limit":
        check(recorded == 131072 and refused > 0, "receipt limit")
    if stopped in ("call_limit", "byte_limit"):
        check(deferred is not None, "missing deferred receipt")
        # The scan-wide budget may stop an operation before the smaller
        # supplementary budget fills. Only apply local bounds otherwise.
        if stopped != scan_stop:
            if stopped == "call_limit":
                check(invoked == extra["call_limit"], "local call limit")
            else:
                remaining = extra["byte_limit"] - charged
                check(remaining < 4096 and requested - charged > remaining, "local byte limit")
    check(recorded + refused == requests and accepted == requests - failures
          and int(deferred is not None) <= requested - charged <= (requests - invoked) * (2**32 - 1),
          "CID reader totals")
    return True, sent


class CidCoverage:
    """Retain denominators across all process operations, including skipped qualification."""

    def __init__(self):
        self.result = dict(operations=0, batches=0, batch_incomplete=0, no_inventory=0, not_called=0,
                           missing_history=0, unmatched_reads=0, complete=0, partial=0, failed=0, stopped=0,
                           setups={}, attempts=0, outcomes={}, stops={}, retries=0, recovered=0,
                           requests=0, requested_bytes=0, failed_requests=0, known_transports=0,
                           matched_calls=0, matched_bytes=0, uncharged_requests=0, uncharged_bytes=0,
                           recorded_not_invoked=0, refused_without_record=0, invoked_failures=0,
                           observed=0, published=0, withheld=0, max_collector_ms=None)

    @staticmethod
    def increment(counts, key):
        counts[key] = counts.get(key, 0) + 1

    def add(self, inventory, extra, budget, batch):
        r = self.result
        r["operations"] += 1
        r["batches"] += int(bool(batch))
        if inventory is None:
            check(not batch and budget["stopped"] and extra is None and not budget["groups"][2]["calls"],
                  "missing discovery")
            r["no_inventory"] += 1
            self.increment(r["stops"], budget["stopped"])
            return
        collectors = inventory["collectors"]
        check(type(collectors) is list and len(collectors) in (4, 6), "inventory")
        row = collectors[3]
        same([row["id"], row["source"], row["calls"]], [4, "cid", None], "CID collector")
        duration = decimal_u64(row["end_ms"]) - decimal_u64(row["start_ms"])
        check(duration >= 0, "negative duration")
        r["max_collector_ms"] = max(r["max_collector_ms"] or 0, duration)
        r["batch_incomplete"] += int(bool(batch) and not row["complete"])
        r["observed"] += number(row["observed"])
        r["published"] += number(row["published"])
        r["withheld"] += row["observed"] - row["published"]
        obs = row.get("cid_attempts")
        if "cid_attempts" not in row and row["collector_succeeded"] is not None:
            r["missing_history"] += 1
            return
        verify(row)
        if row["stopped"]:
            self.increment(r["stops"], row["stopped"])
        if obs is None:
            if extra is not None:
                check(all(o["kind"] == "handle_owners" for o in extra["outcomes"]), "unstarted CID")
                r["unmatched_reads"] += int(bool(extra["undescribed"]))
            r["not_called"] += 1
            return
        self.increment(r["setups"], obs["setup"])
        attempts = obs["attempts"]
        r["attempts"] += len(attempts)
        r["retries"] += max(0, len(attempts) - 1)
        r["recovered"] += int(row["complete"] and len(attempts) > 1)
        for attempt in attempts:
            self.increment(r["outcomes"], attempt["outcome"])
        if row["stopped"]:
            r["stopped"] += 1
        elif row["complete"]:
            r["complete"] += 1
        elif row["published"]:
            r["partial"] += 1
        else:
            r["failed"] += 1
        totals = reads(obs["total_reads"])
        r["requests"] += totals[0]
        r["requested_bytes"] += totals[1]
        r["failed_requests"] += totals[2]
        matched, sent = verify_supplement(extra, row, totals, budget["stopped"])
        if matched and extra is not None:
            r["matched_calls"] += extra["charged_calls"]
            r["matched_bytes"] += extra["charged_bytes"]
            r["uncharged_requests"] += totals[0] - extra["charged_calls"]
            r["uncharged_bytes"] += totals[1] - extra["charged_bytes"]
            r["recorded_not_invoked"] += extra["recorded"] - extra["invoked"]
            r["refused_without_record"] += extra["refused"]
            r["invoked_failures"] += extra["invoked"] - extra["accepted"]
        r["unmatched_reads"] += int(not matched)
        r["known_transports"] += sent

    def finish(self, batches, recording):
        r = self.result
        check(sum(r[k] for k in ("no_inventory", "not_called", "missing_history", "complete",
                                 "partial", "failed", "stopped")) == r["operations"], "CID operation totals")
        if recording["matched"]:
            check(r["operations"] == recording["operations"] and r["batches"] == batches["batch_rows"]
                  and r["batch_incomplete"] == batches["incomplete_sources"]["cid_table"], "batch counts")
            for key in ("observed", "published", "withheld"):
                check(r[key] == batches["collectors"]["cid"][key], "publication counts")
        r["matched"] = recording["matched"] and not r["missing_history"] and not r["unmatched_reads"]
        if r["matched"]:
            check(r["requests"] - r["matched_calls"] == r["uncharged_requests"] ==
                  r["recorded_not_invoked"] + r["refused_without_record"]
                  and r["requested_bytes"] == r["matched_bytes"] + r["uncharged_bytes"]
                  and r["failed_requests"] == r["uncharged_requests"] + r["invoked_failures"],
                  "CID failure accounting")
        r["passed"] = r["matched"] and r["complete"] == r["operations"]
        return r
