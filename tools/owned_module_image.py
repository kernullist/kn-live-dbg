"""Replay concurrent, verified fixture sweeps alongside a fixed module cohort."""
from bisect import bisect_left, bisect_right

from owned_module_benchmark import MIB, bracket, check, decimal, fields, identity, uint
from owned_module_intervals import distribution
from owned_module_recovery import original_window, phase_campaign
from owned_module_steady import Sustained


SLICE_BYTES = 2 * MIB


def intersect(requests, slices):
    """Leave a one-tick margin at each cross-thread boundary."""
    ends = [b for _, b in slices]
    elapsed = overlap = touched = completed = 0
    for left, right in requests:
        elapsed += right-left
        left += 1
        right -= 1
        if left >= right:
            continue
        lo, hi = bisect_right(ends, left), bisect_left(ends, right)
        completed += hi-lo
        covered = sum(max(0, min(b, right)-max(a, left)) for a, b in slices[lo:hi+1])
        overlap += covered
        touched += covered > 0
    return dict(requests=len(requests), native_ticks=elapsed, intersecting_requests=touched,
                overlapping_ticks=overlap, slice_completions=completed)


def stop_crossing(row, stop_reply, stop_event):
    # Clipping both adjacent phases excludes the drain. Look for a real
    # revisit spanning the entire stop request, including the worker join.
    hits = row.get("hits", [])
    prior = next(((i, t) for i, t in reversed(hits) if i < stop_reply), None)
    after = next(((i, t) for i, t in hits if i > stop_reply), None)
    return dict(before_reply=prior[0] if prior else None, after_reply=after[0] if after else None,
                last_to_stop_ms=stop_event["start"]-prior[1] if prior else None,
                response_to_next_ms=after[1]-stop_event["end"] if after else None,
                stop_crossing_ms=after[1]-prior[1] if prior and after else None)


def sweep_report(active, mib, hz, opening, closing, requests):
    (begin, acknowledged), start = opening
    (stop, done), end = closing
    fields(start, "kind active", "image load start")
    fields(end, "kind requested_qpc observed_stop_qpc joined_qpc sweep_passes sweep_slices", "image load stop")
    check(start["active"] is active, "unexpected image load mode")
    requested, joined = uint(end["requested_qpc"]), uint(end["joined_qpc"])
    check(stop <= requested <= joined <= done, "image join outside stop bracket")
    passes = uint(end["sweep_passes"])
    slices = end["sweep_slices"]
    check(type(slices) is list and len(slices) <= 32768 and (passes > 0) == active and
          len(slices)*SLICE_BYTES == passes*mib*MIB, "wrong number of verified slices")
    last = begin-1
    for item in slices:
        check(type(item) is list and len(item) == 2 and last <= uint(item[0]) < uint(item[1]) <= joined+1,
              "invalid image comparison interval")
        last = item[1]
    observed = uint(end["observed_stop_qpc"])
    if active:
        check(slices[0][1] <= acknowledged+1 and requested <= observed+1 and
              slices[-1][1] <= observed <= joined+1, "image handshake outside worker lifetime")
    else:
        check(observed == 0, "image thread on a quiet run")
    first, final = requests[0][1][0], requests[-1][1][1]
    check(acknowledged <= first <= final <= stop, "image phase outside request markers")
    calls = {kind: intersect([bounds for op, bounds in requests if op == kind], slices)
             for kind in ("inventory", "dispatch")}
    progress = sum(a > first+1 and b < final-1 for a, b in slices)
    span = slices[-1][1]-slices[0][0] if slices else 0
    size = len(slices)*SLICE_BYTES
    return dict(active=active, image_mib=mib, qpc_hz=hz, sweep_passes=passes, verified_bytes=size,
                slice_bytes=SLICE_BYTES, comparison_ticks=sum(b-a for a, b in slices),
                first_to_last_ticks=span, bytes_per_second=size*hz//span if span else None,
                start_to_ack_ticks=acknowledged-begin, stop_to_join_ticks=joined-requested,
                last_slice_to_stop_seen_ticks=observed-last if active else None,
                observation_span_ticks=final-first, interior_slices=progress, native_overlap=calls,
                overlap_verified=progress > 0 and any(v["overlapping_ticks"] for v in calls.values()))


class ImageRequests:
    """One collector clock covers marker replies and all ordinary module requests."""

    def bind_image(self, manifest, collector, ready):
        fields(ready, "kind sweep_fixture_sha256 sweep_file_id", "image readiness")
        file_id = manifest["sweep_file_id"]
        volume = int.from_bytes(bytes.fromhex(file_id[:16]), "little")
        check(ready["sweep_file_id"] == f"{volume}:{file_id[16:]}" and
              ready["sweep_fixture_sha256"] == manifest["sweep_fixture_sha256"], "different leased fixture")
        self.collector, self.hz = collector, decimal(manifest["qpc_hz"])
        self.first_qpc = self.last_qpc = 0
        self.requests = []

    def request(self, event, replies, previous, index):
        fields(event, "kind start end begin_qpc end_qpc", "image controller request")
        previous = bracket(event, previous, "start", "end")
        payload, qpc = replies.take(event["kind"], measured=True)
        fields(qpc, "process hz begin end", "image native request")
        check(identity(qpc["process"]) == self.collector and decimal(qpc["hz"]) == self.hz,
              "image collector or frequency mismatch")
        a, b = uint(event["begin_qpc"]), uint(event["end_qpc"])
        x, y = decimal(qpc["begin"]), decimal(qpc["end"])
        check(0 < a <= b and self.last_qpc <= a and a <= x+1 and x <= y <= b+1 and
              (not self.requests or self.requests[-1][1][1] <= x), "invalid image request counter bounds")
        self.first_qpc = self.first_qpc or a
        self.last_qpc = b
        self.requests.append((event["kind"], (x, y)))
        return payload, replies.index, previous


class ImageStudy(ImageRequests, Sustained):
    def __init__(self, events, name, manifest, collector, ready):
        settings = manifest["image_schedule"]
        self.bind_image(manifest, collector, ready)
        self.active = name == "changing"
        self.mib, self.width = settings["image_mib"], settings["image_rounds"]
        self.early = settings["position"] == "early"
        self.start = settings["warmup_rounds"] + (0 if self.early else self.width)
        self.marks = {}
        self.choices = []
        super().__init__(events, name, settings)

    def schedule_events(self, name, schedule):
        result = ["pace", "inventory"] * (self.warmup-1)
        period = ["pace", "inventory"] * self.width
        pressure = ["image_begin", *period, "image_end"]
        return result + ["steady"] + (pressure+period if self.early else period+pressure) + ["cooldown"] + period

    def selection(self, population, members, picked, loan, admission, number):
        super().selection(population, members, picked, loan, admission, number)
        self.choices.append((set(picked), loan))

    def marker(self, event, replies, previous, index, rounds):
        kind = event["kind"]
        if kind == "cooldown":
            fields(event, "kind at", "cooldown")
            check(rounds == self.warmup+2*self.width, "misplaced image cooldown")
            self.cooldown = event["at"], replies.index, index
            return bracket(event, previous, "at")
        check(rounds == self.start + (self.width if kind == "image_end" else 0), "misplaced image request")
        payload, reply, previous = self.request(event, replies, previous, index)
        self.marks[kind] = (event, reply, index, len(self.requests)-1, (self.requests[-1][1], payload))
        return previous

    def phases(self, members, cutoff):
        startup = self.setup_timeline()
        original = [r for r in members if r["role"] == "initial"]
        check(len(original) == 12 and all(r["exit_boundary"] == "workload_cutoff" for r in original),
              "image run lost a persistent child")
        begin, rb, ib, low, opening = self.marks["image_begin"]
        end, re, ie, high, closing = self.marks["image_end"]
        cool, last, ic = self.cooldown
        pressure = (begin["start"], end["start"], rb, re-1)
        quiet = ((end["end"], cool, re, last) if self.early else
                 (self.cut, begin["start"], self.last_warmup_reply, rb-1))
        recovery = cool, cutoff, last, 1+len(self.requests)
        sweeps = sweep_report(self.active, self.mib, self.hz, opening, closing, self.requests[low+1:high])
        result = dict(boundary_event=self.cut_event, last_warmup_reply=self.last_warmup_reply,
                      image_begin_event=ib, image_end_event=ie, cooldown_event=ic,
                      first_qpc=self.first_qpc, last_qpc=self.last_qpc, image_work=sweeps,
                      stop_request_ms=end["end"]-end["start"], warmup=self.phase(startup, self.cut, self.warmup))
        result["warmup"]["initial"] = self.cohort(original, False)
        pairs = [dict(truth_event=r["truth_event"], **stop_crossing(r, re, end)) for r in original]
        result["stop_crossing_ms"] = distribution(p["stop_crossing_ms"] for p in pairs if p["stop_crossing_ms"] is not None)
        for label, bounds, offset in [("quiet", quiet, self.warmup + (self.width if self.early else 0)),
                                      ("pressure", pressure, self.start),
                                      ("recovery", recovery, self.warmup+2*self.width)]:
            phase = self.phase(*bounds[:2], self.width)
            phase["initial"] = self.cohort(original, True, bounds=bounds)
            choices = self.choices[offset:offset+self.width]
            for row, pair in zip(original, pairs):
                key = identity(self.events[row["truth_event"]-1]["child"])
                pair[label] = original_window(row, key, choices, bounds)
            result[label] = phase
        result["original_trajectories"] = pairs
        return result


def image_delta(workload):
    phases = workload["phase_measurements"]
    pairs = phases["original_trajectories"]
    result = {}
    for label in ("pressure", "recovery"):
        deltas = [p[label]["longest_unobserved_ms"]-p["quiet"]["longest_unobserved_ms"] for p in pairs]
        a, b = (phases[k]["initial"] for k in (label, "quiet"))
        result[label+"_minus_quiet"] = dict(generations_worse=sum(d > 0 for d in deltas),
            original_gap_deltas_ms=distribution(deltas),
            maximum_gap_ms=a["longest_unobserved_ms"]["maximum"]-b["longest_unobserved_ms"]["maximum"],
            no_success=a["no_success"]-b["no_success"], attempts=a["attempts"]-b["attempts"],
            failed_attempts=a["failed_attempts"]-b["failed_attempts"])
    return result


def image_campaign(plan, rows):
    def withheld(row):
        if not row["passed"]:
            return "workload_failed"
        if not row["workloads"][1]["phase_measurements"]["image_work"]["overlap_verified"]:
            return "no_verified_overlap"
        return None

    return phase_campaign(plan, rows, image_delta, "position", lambda setting: setting["position"],
                          size_key="image_mib", withheld=withheld)
