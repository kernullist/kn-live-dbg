"""Verify serial and batched EOF requests and the return to the original roster."""
from owned_module_benchmark import bracket, check, fields, identity, uint
from owned_module_image import intersect
from owned_module_intervals import distribution
from owned_module_pipeline import Pipeline, compare_pipeline, pipeline_campaign


class Removal(Pipeline):
    def __init__(self, events, name, manifest, collector, ready):
        self.stops = {}
        self.confirmations = {}
        super().__init__(events, name, manifest, collector, ready)

    def removal_events(self, mode):
        if mode == "batch_exit":
            return ["stop_request"]*self.size + ["exit"]*self.size
        return ["stop_request", "exit"]*self.size

    def transition(self, event, previous, index, rounds, last_reply, population, live):
        kind = event["kind"]
        if kind in ("drain", "recovered"):
            event = event.copy()
            counter = uint(event.pop("begin_qpc" if kind == "drain" else "end_qpc", None))
            check(self.last_qpc <= counter, "removal outside collector chronology")
            self.last_qpc = counter
            if kind == "drain":
                self.removal_start = counter
            else:
                first = self.markers[-1][0]
                check((uint(event.get("at"))-first-32)*self.hz <= (counter-self.removal_start)*1000,
                      "removal exceeds counter interval")
        return super().transition(event, previous, index, rounds, last_reply, population, live)

    def operation(self, event, previous, *clocks):
        end = bracket(event, previous, *clocks)
        lo, hi = uint(event["begin_qpc"]), uint(event["end_qpc"])
        check(self.last_qpc <= lo <= hi and (end-event[clocks[0]]-32)*self.hz <= (hi-lo)*1000,
              "invalid removal operation timing")
        self.last_qpc = hi
        return end

    def request_exit(self, event, previous, index, population, live):
        fields(event, "kind key request sent begin_qpc end_qpc", "EOF request")
        key = identity(event["key"])
        mode = self.current_mode()
        pending = next((k for k, r in population.items()
                        if r["role"] == mode and k in live and r["member"] and k not in self.stops), None)
        check(len(self.markers) in (2, 5) and key == pending, "missing, repeated or out-of-order exit request")
        self.stops[key] = (index, event)
        return self.operation(event, previous, "request", "sent")

    def confirm_exit(self, event, previous, index, key):
        fields(event, "kind key request ack wait_start received confirmed code begin_qpc end_qpc", "exit confirmation")
        check(key in self.stops and key not in self.confirmations, "unrequested or repeated confirmation")
        request_index, request = self.stops[key]
        # A child may acknowledge before the parent sends any later
        # request. Only receipt and the process wait advance its clock.
        confirmed = self.operation(event, previous, "wait_start", "received", "confirmed")
        check(uint(event["request"]) == request["request"] <= uint(event["ack"]) <= event["received"],
              "child acknowledgement outside its own request")
        self.confirmations[key] = (request_index, index)
        return confirmed

    def phases(self, members, cutoff):
        result = super().phases(members, cutoff)
        work = result["image_work"]
        slices = self.sweep["image_end"][1][1]["sweep_slices"]
        for mode in self.order:
            item = result["entries"][mode]
            start = self.events[item["drain_event"]-1]
            end = self.events[item["recovered_event"]-1]
            overlap = intersect([(start["begin_qpc"], end["end_qpc"])], slices)
            exits = []
            for row in members:
                if row["role"] != mode:
                    continue
                key = identity(self.events[row["truth_event"]-1]["child"])
                request, confirmation = self.confirmations[key]
                sent, done = self.events[request-1], self.events[confirmation-1]
                exits.append(dict(truth_event=row["truth_event"], stop_request_event=request,
                                  exit_event=confirmation, drain_to_request_ms=sent["request"]-start["at"],
                                  request_to_ack_ms=done["ack"]-sent["request"],
                                  ack_to_confirmation_ms=done["confirmed"]-done["ack"]))
            check(len(exits) == self.size, "incomplete exit set")
            duration = item["removal"]["duration_ms"]
            # The fixed job has no exit witnesses, even on a zero-tick drain.
            last_sent = last_ack = last_confirmed = after = None
            if exits:
                last_sent = self.events[exits[-1]["stop_request_event"]-1]["sent"]-start["at"]
                last_ack = max(self.events[x["exit_event"]-1]["ack"] for x in exits)-start["at"]
                last_confirmed = self.events[exits[-1]["exit_event"]-1]["confirmed"]-start["at"]
                after = duration-last_confirmed
                if not overlap["overlapping_ticks"]:
                    work["pipeline_verified"] = False
            item["removal"].update(exit_witnesses=exits, drain_to_last_sent_ms=last_sent,
                                   drain_to_last_ack_ms=last_ack, drain_to_last_confirmation_ms=last_confirmed,
                                   confirmation_to_roster_ms=after, removal_overlap=overlap)
            for pair in item["initial_crossings"]:
                cross = pair["drain_crossing"]
                # Entry's right-hand marker is the recovered roster.
                wait = cross["previous_to_marker_ms"]
                cross["previous_to_drain_ms"] = None if wait is None else wait-duration
        return result


def compare_removal(workload):
    modes = ("batch_exit", "serial_exit")
    result = compare_pipeline(workload, *modes)
    entries = workload["phase_measurements"]["entries"]
    measurements = [entries[m]["removal"] for m in modes]
    for name in ("duration_ms", "drain_to_last_sent_ms", "drain_to_last_ack_ms",
                 "drain_to_last_confirmation_ms", "confirmation_to_roster_ms"):
        a, b = (r[name] for r in measurements)
        result["removal_ms" if name == "duration_ms" else name] = None if a is None or b is None else a-b
    crossings = [{p["truth_event"]: p["drain_crossing"]["crossing_ms"]
                  for p in entries[mode]["initial_crossings"]} for mode in modes]
    for delta in result["original_deltas"]:
        a, b = (c[delta["truth_event"]] for c in crossings)
        delta["drain_crossing_ms"] = None if a is None or b is None else a-b
    result["drain_crossing_ms"] = distribution(d["drain_crossing_ms"] for d in result["original_deltas"]
                                              if d["drain_crossing_ms"] is not None)
    return result


def removal_campaign(plan, rows):
    return pipeline_campaign(plan, rows, compare_removal, "batch_exit_minus_serial_exit")
