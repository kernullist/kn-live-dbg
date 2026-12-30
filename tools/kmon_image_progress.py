"""Reconcile final resident image cursors in a closed KMON recording."""

import json


CAPACITY = 2048
BYTE_FIELDS = ("requested", "compared", "failed", "skipped")
OUTCOMES = ("not_attempted", "fully_compared_slice", "comparison_gaps", "reference_unavailable",
            "reference_preparation_pending", "not_due", "not_admitted", "invalid_clock", "fault")


def check(condition):
    if not condition:
        raise ValueError("inconsistent image progress")


def number(value):
    check(type(value) is str and 0 < len(value) <= 20 and value.isascii() and value.isdecimal())
    n = int(value)
    check(n < 2**64 and str(n) == value)
    return n


def identity(boot, pid, created, base, path):
    check(type(boot) is str and type(pid) is int and 0 <= pid < 2**32 and (not pid or created))
    check(base and type(path) is str and path and len(path) <= 65536 and "\0" not in path)
    return boot, pid, created, base, path


def byte_counts(f, prefix):
    result = tuple(number(f[prefix + k + "_bytes"]) for k in BYTE_FIELDS)
    check(sum(result[1:]) <= result[0])
    check(number(f[prefix + "function_override_compared_bytes"]) <= result[1])
    return result


def check_ranges(f, base, current, cursor):
    # Ranges are RVAs translated to virtual addresses. A final identity
    # rejection can charge a whole failed cycle without any retained ranges.
    truncated = f["ranges_truncated"]
    check(truncated in ("true", "false"))
    intervals = []
    for name, value in zip(BYTE_FIELDS[1:], current[1:]):
        raw = f[name + "_ranges"]
        check(type(raw) is str and len(raw) <= 256 * 42)
        ranges = raw.split(",") if raw else []
        check(len(ranges) <= 256)
        size = end = 0
        for pair in ranges:
            address, length = map(number, pair.split(":"))
            check(base <= address and end < address and length > 0)
            end = address + length
            check(end < 2**64 and end - base < 2**32)
            size += length
            intervals.append((address, end))
        check(size <= value)
        if name == "compared":
            check(number(f["unique_compared_bytes"]) == size)
        if not cursor:
            check(not size)
        elif truncated == "false":
            check(size == value)
    intervals.sort()
    check(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])))
    # An executable range never crosses a 4 KiB RVA boundary. Adjacent
    # outcomes inside a page may describe a single range. Truncation drops
    # intermediate fragments, so only use the lower bound for a full list.
    if truncated == "false":
        minimum = 0
        previous = None
        for start, end in intervals:
            minimum += 1 + (end - 1 - base) // 4096 - (start - base) // 4096
            if previous == start and (start - base) % 4096:
                minimum -= 1
            previous = end
        check(minimum <= cursor)
    return truncated == "true"


def cursor(f, base, loaded):
    total, pos, left, cycle, cycles, last = (number(f[k]) for k in (
        "total_pages", "cursor", "remaining_pages", "cycle", "completed_cycles", "last_completion_ms"))
    check(total == pos + left and total <= 262144 and bool(total) == loaded)
    status, reason = f["coverage_status"], f["coverage_reason"]
    check(status in ("unknown", "partial", "complete") and type(reason) is str and reason)
    current = byte_counts(f, "")
    previous = byte_counts(f, "last_cycle_")
    check(total <= current[0] <= total * 4096 and cycle >= 1)
    check(bool(last) == bool(cycles) and (not cycles or loaded))
    check(previous[0] == (current[0] if cycles else 0) and sum(previous[1:]) == previous[0])
    at_end = loaded and left == 0
    check(cycle >= cycles + int(not at_end))
    if at_end:
        check(cycles and current == previous and
              f["function_override_compared_bytes"] == f["last_cycle_function_override_compared_bytes"])
    lost = number(f["lost_events"])
    truncated = check_ranges(f, base, current, pos)
    full = at_end and current[0] == current[1] and not truncated and not lost
    check((status == "complete") == full)
    check((reason == "cycle_complete") == full and (reason == "cycle_complete_with_gaps") == (at_end and not full))
    if status == "unknown":
        check(pos == cycles == sum(current[1:]) == 0 and cycle == 1)
        check(reason == ("scheduled" if loaded else "not_measured"))
    elif pos:
        check(pos <= sum(current[1:]) <= 4096 * pos)
        check(left <= current[0] - sum(current[1:]) <= 4096 * left)
        check(at_end or reason in ("page_budget", "time_budget", "publication_budget"))
    else:
        check(loaded and cycle > 1 and current[1] == current[3] == 0 and current[2] in (0, current[0]))
        check(reason not in ("scheduled", "not_measured", "page_budget", "time_budget", "publication_budget"))
    return dict(loaded=loaded, scheduled=status != "unknown", total_pages=total, remaining_pages=left,
                traversed=bool(cycles), completed_cycles=cycles, at_end=at_end, complete=full, last=last,
                range_truncations=truncated, lost_events=lost, current=current, last_cycle=previous)


def observation(item, now, episode):
    d = item["debt"]
    check(d["outcome"] in OUTCOMES)

    def tick(key):
        value = d[key + "_ms"]
        if value is not None:
            n = number(value)
            check(first <= n <= now)
            return n

    first = number(d["first_seen_ms"])
    check(first <= number(d["last_seen_ms"]) <= now)
    pending, attempt, success, parser, exact, first_pass, last_pass, first_clean, clean = (
        tick(k) for k in ("pending_since", "last_attempt", "last_successful_slice", "first_parser_attempt",
                          "first_exact_read", "first_traversal", "last_traversal",
                          "first_gap_free_traversal", "last_gap_free_traversal"))
    success_id = d["last_success_episode"]
    clean_id = d["last_gap_free_episode"]
    check((success_id is None) == (success is None) and (clean_id is None) == (clean is None))
    for value in (success_id, clean_id):
        if value is not None:
            check(number(value) > 0 and (episode is None or number(value) <= episode))
    check((first_pass is None) == (last_pass is None) and (first_clean is None) == (clean is None))
    if exact is not None:
        check(parser is not None and parser <= exact)
    if last_pass is not None:
        check(first_pass <= last_pass and attempt is not None)
    if clean is not None:
        check(first_pass is not None and success is not None and exact is not None)
        check(first_pass <= first_clean <= clean <= last_pass and clean <= success and exact <= first_clean)
        check(number(clean_id) <= number(success_id))
    if success is not None:
        check(attempt is not None and exact is not None and exact <= success)
    check(not item["scheduled"] or attempt is not None)
    if item["traversed"]:
        check(last_pass is not None and first <= item["last"] <= last_pass and item["last"] <= attempt)
    if pending is None:
        check(item["complete"] and clean is not None and success == last_pass == clean and clean_id == success_id)
        check(d["outcome"] == "fully_compared_slice" and item["last"] == attempt <= clean)
        check(episode is None or number(clean_id) == episode)
    else:
        check(clean is None or pending >= clean)
    if d["outcome"] == "fully_compared_slice":
        check(success is not None and attempt <= success)
    if d["outcome"] != "invalid_clock":
        check((attempt is None) == (d["outcome"] == "not_attempted"))
    if attempt is None:
        check(parser is None)
    since = first if clean is None else clean
    check(number(d["observation_debt_ms"]) == now - since)
    return since, pending is not None, exact is not None


class ImageProgress:
    def __init__(self, evidence):
        self.evidence = evidence
        self.items = {}
        self.final = None

    def add(self, row):
        if row["kind"] == "coverage.pipeline":
            if row["evidence"].get("final_drain") == "true":
                self.final = row["evidence"]
            else:
                check(not self.items)
            return
        if row["kind"] != "coverage.image_progress":
            if row["kind"] in ("coverage.process_reads", "coverage.process_candidates"):
                check(not self.items)
            return
        check(self.final is None and len(self.items) < CAPACITY)
        f = row["evidence"]
        check(f["source"] == "executable_page_sweep" and f["coverage_denominator"] == "declared_byte_count"
              and f["observation_schema"] == "kmon.observation.v1" and f["reference_loaded"] in ("true", "false"))
        base = number(f["image_base"])
        key = identity(f["boot_id"], row["pid"], number(f["process_create_time"]), base, row["image"])
        check(key not in self.items and len(f["observation_debt_json"]) <= 2048)
        item = cursor(f, base, f["reference_loaded"] == "true")
        item.update(debt=self.evidence(f, "observation_debt_json"), sweep=number(f["last_sweep_ms"]),
                    tick=number(f["observed_tick_ms"]), turns=number(f["scheduling_turns"]),
                    priority=number(f["completion_priority_turns"]), bulk=number(f["bulk_progress_turns"]))
        check(item["priority"] + item["bulk"] <= item["turns"])
        self.items[key] = item

    def details(self, snapshot):
        rows = snapshot["details"]
        omitted = number(snapshot["details_omitted"])
        check(snapshot["detail_capacity"] == "64" and snapshot["detail_utf16_capacity"] == "65536")
        check(type(rows) is list and len(rows) <= 64 and len(rows) + omitted == len(self.items))
        content = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))[1:-1]
        check(len(content.encode("utf-16-le")) <= 65536 * 2)
        episodes = {}
        seen = set()
        for d in rows:
            key = identity(d["boot_id"], number(d["pid"]), number(d["create_time"]), number(d["base"]), d["path"])
            item = self.items[key]
            episode = number(d["retention_episode"])
            check(episode and episode not in seen and key not in episodes)
            episodes[key] = episode
            seen.add(episode)
            check(d["reference_loaded"] is item["loaded"] and d["observation"] == item["debt"])
            check(d["remaining_pages"] == (str(item["remaining_pages"]) if item["loaded"] else None))
        return episodes, omitted

    def finish(self, recording):
        f = self.final
        if f is None or "image_scheduling_json" not in f:
            return dict(matched=False, passed=False, resident=None, progress_rows=len(self.items))
        s = self.evidence(f, "image_scheduling_json")
        check(s["schema"] == "kn.image_scheduling.v1" and s["scope"] == "resident_image_work_entries"
              and s["clock_domain"] == "GetTickCount64_ms" and s["parser_attempt_is_native_read"] is False
              and s["success_scope"] == "qualified_comparison_not_execution_or_durable_publication"
              and s["debt_origin"] == "last_gap_free_traversal_or_first_discovery")
        now = number(s["snapshot_ms"])
        size = len(self.items)
        check(now == number(f["interval_end_ms"]) and number(f["image_work_capacity"]) == CAPACITY
              and number(f["image_work_items"]) == number(s["resident"]) == number(s["debt_known"]) == size)
        episodes, omitted = self.details(s)
        values = self.items.values()
        r = {name: sum(i[name] for i in values) for name in (
            "loaded", "scheduled", "traversed", "total_pages", "remaining_pages", "completed_cycles",
            "at_end", "complete", "range_truncations", "lost_events", "turns", "priority", "bulk")}
        r.update(resident=size, progress_rows=size, details_omitted=omitted, evicted=number(s["evicted"]),
                 unloaded=size - r["loaded"], loaded_unattempted=r["loaded"] - r["scheduled"],
                 deferred_attempts=number(s["deferred_admission_attempts"]), pending=0, max_debt_ms=0,
                 exact_reads_seen=0, exact_without_current_comparison=0, invalid_clocks=0, current_gap_free=0)
        for key, item in self.items.items():
            check(key[0] == f["boot_id"] and item["last"] <= item["sweep"] <= now <= item["tick"])
            since, pending, exact = observation(item, now, episodes.get(key))
            item["order"] = since, item["sweep"], key[3]
            r["pending"] += pending
            r["max_debt_ms"] = max(r["max_debt_ms"], now - since)
            r["exact_reads_seen"] += exact
            r["exact_without_current_comparison"] += exact and not item["current"][1]
            r["invalid_clocks"] += item["debt"]["outcome"] == "invalid_clock"
            r["current_gap_free"] += item["complete"] and not pending and key in episodes
        check(list(episodes) == sorted(episodes, key=lambda k: self.items[k]["order"]))
        check(r["loaded"] == number(s["loaded"]) and r["pending"] == number(s["pending"])
              and r["max_debt_ms"] == number(s["max_resident_observation_debt_ms"])
              and r["deferred_attempts"] == number(f["image_admission_deferred_attempts"])
              and number(s["snapshot_invalid_clocks"]) == 0)
        check(r["scheduled"] == number(f["image_scheduled_items"])
              and r["traversed"] == number(f["image_traversed_items"])
              and r["remaining_pages"] == number(f["image_remaining_pages"]))
        # Scheduling turns survive reference changes. Evicted entries can
        # account for additional turns outside this resident snapshot.
        background = number(f["image_first_background_turns"])
        r["background_turns"] = background + number(f["image_repeat_background_turns"])
        r["watched_turns"] = number(f["image_first_watched_turns"]) + number(f["image_repeat_watched_turns"])
        priority, bulk = number(f["image_completion_priority_turns"]), number(f["image_bulk_progress_turns"])
        check(priority + bulk <= background and number(f["image_borrowed_background_turns"]) <= background)
        for key, n in (("turns", r["background_turns"] + r["watched_turns"]), ("priority", priority), ("bulk", bulk)):
            check(r[key] <= n and (r["evicted"] or r[key] == n))
        for name in ("current", "last_cycle"):
            r[name] = {field + "_bytes": sum(item[name][i] for item in values) for i, field in enumerate(BYTE_FIELDS)}
        r["last_cycle_with_gaps"] = sum(bool(i["last_cycle"][2] or i["last_cycle"][3]) for i in values)
        last = max((i["last"] for i in values), default=0)
        # This cached value can predate eviction or reference replacement.
        reported = number(f["image_last_complete_ms"])
        check(last <= reported <= now)
        r["last_completion_matched"] = last == reported
        r["matched"] = recording["matched"] and last == reported and not (omitted or r["invalid_clocks"])
        r["passed"] = r["matched"] and size > 0 and r["current_gap_free"] == size
        return r
