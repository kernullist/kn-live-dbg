"""Cross-check image publication diagnostics in a closed recording, without opening artifacts."""

from collections import Counter, defaultdict
from pathlib import PureWindowsPath


LANES = ("first_difference", "observation_gap", "repeat_or_clean")
DYNAMIC_RELOCATION = frozenset((
    "not_checked no_table_reported parsed load_config_unavailable location_invalid header_unavailable "
    "table_limit table_unavailable unsupported_version invalid_table unsupported_guard_import "
    "unsupported_symbol override_rejected overlapping_fixups range_invalid").split())
MIB = 1 << 20
DROP_COUNTS = ("before_ticket_exception", "retention_denied", "estimate_limit", "slice_inputs_unavailable",
               "payload_limit", "archive_failed", "queue_rejected", "after_ticket_exception")
DROP_BYTES = ("estimate_limit_bytes", "payload_limit_bytes", "max_rejected_estimate_bytes", "max_rejected_payload_bytes")


def check(condition):
    if not condition:
        raise ValueError("inconsistent image publication")


def number(value):
    check(type(value) is str and value.isascii() and 0 < len(value) <= 20 and value.isdecimal())
    n = int(value)
    check(n < 2**64 and str(n) == value)
    return n


def flag(value):
    check(value in ("true", "false"))
    return value == "true"


def published(fields, key, expected):
    check(fields["persistence"] in ("committed", "failed"))
    saved = fields["persistence"] == "committed"
    for name in (key, "failure", "store_admission_failure", "original_claim_failure"):
        check(type(fields[name]) is str)
    check((saved and not fields["store_admission_failure"] and not fields["failure"] and
           PureWindowsPath(fields[key]).name == expected) or (not saved and fields["failure"] and not fields[key]))
    claim = flag(fields["original_claim_recorded"])
    check(not claim or (saved and not fields["original_claim_failure"]))
    return saved, claim


def check_io(io, collection, sweep, terminal, saved, claim, committed):
    check(io["schema"] == "kn.sweep_io.v1" and io["clock_domain"] == "collector_steady_us"
          and io["collection_id"] == collection and io["sweep_id"] == sweep and io["timeline_valid"] is True)
    check(io["file_published"] is saved and io["claim_written"] is claim and io["journal_committed"] is committed
          and io["at_collection_close"] is (not terminal))
    check(all(type(io[k]) is bool for k in ("writer_shutdown", "ready_shutdown", "journal_indexed", "journal_reused")))
    trigger = io["trigger_read_set_id"]
    check((terminal and number(trigger)) or (not terminal and trigger is None and
                                             io["writer_shutdown"] and io["ready_shutdown"]))
    check(not io["ready_shutdown"] or io["writer_shutdown"])
    if io["interleaved_id"] is None:
        check(io["interleaved_family"] is io["interleaved_start_us"] is io["interleaved_end_us"] is None)
    else:
        check(terminal and not io["ready_shutdown"] and type(io["interleaved_id"]) is str)
        parts = io["interleaved_id"].split(":")
        check(number(parts[0]) and ((io["interleaved_family"] == "evidence_bundle" and len(parts) == 1) or
              (io["interleaved_family"] == "captured_page" and len(parts) == 2)))
        if len(parts) == 2:
            number(parts[1])
        check(io["interleaved_start_us"] is not None and io["interleaved_end_us"] is not None)
    check((io["claim_start_us"] is None) == (io["claim_end_us"] is None) and
          (io["save_start_us"] is None) == (io["save_end_us"] is None))
    check((io["manifest_rename_us"] is not None) == saved and (not saved or io["save_start_us"] is not None))
    check((not claim or io["claim_end_us"] is not None) and (not committed or saved))
    check((io["journal_start_us"] is not None) == (io["journal_return_us"] is not None) == saved)
    check((io["segment_sequence"] is not None) == committed and (not committed or number(io["segment_sequence"])))
    check((committed or not (io["journal_indexed"] or io["journal_reused"])) and
          (io["segment_accepted_us"] is not None) == (committed and not io["journal_reused"]))
    check(all(io[k] is not None for k in ("ready_us", "manifest_start_us", "manifest_end_us")))
    fields = ("ready", "interleaved_start", "interleaved_end", "manifest_start", "claim_start", "claim_end",
              "save_start", "manifest_rename", "save_end", "journal_start", "segment_accepted",
              "journal_return", "manifest_end")
    ticks = [number(io[k + "_us"]) for k in fields if io[k + "_us"] is not None]
    check(ticks == sorted(ticks))
    return trigger


def retention(policy, f, counts, saved, eligible):
    check(policy["schema"] == "kn.image_retention.v1" and policy["scope"] == "recording_session" and
          policy["policy"] == "kn.image_retention_partition.v1" and policy["first_retained_requires_complete_journal_batch"] is True)
    check(all(policy[k] is False for k in ("cross_session_dedup_established", "maliciousness_established", "disk_space_reserved")))
    check(number(policy["tracked_keys"]) <= number(policy["key_limit"]) == 8192)
    classes = policy["classes"]
    check(type(classes) is list and len(classes) == len(LANES))
    totals = Counter()
    for index, lane in enumerate(classes):
        label = LANES[index]
        check(lane["class"] == label)
        v = {k: number(x) for k, x in lane.items() if k != "class"}
        size = 64 * MIB if not index else 32 * MIB
        check((v["slot_limit"], v["reference_memory_limit"], v["read_bytes_limit"], v["reference_bytes_limit"],
               v["recipe_bytes_limit"]) == (4 if not index else 2, 64 * MIB, size, 64 * MIB, size))
        check(all(v[k] <= v[k + "_limit"] for k in ("read_bytes", "reference_bytes", "recipe_bytes")))
        check(v["peak"] <= min(v["admitted"], v["slot_limit"]) and bool(v["peak"]) == bool(v["admitted"]))
        denied = sum(v[k + "_denied"] for k in ("key", "slot", "reference", "preparation"))
        check(v["attempted"] == v["admitted"] + denied)
        check(v["in_flight"] == v["reference_held"] == 0)
        check(v["admitted"] == v["finished"] + v["abandoned"])
        check(v["finished"] == counts[label] and v["complete"] <= eligible[label])
        check(saved[label] <= v["read_bytes"] <= saved[label] * 2 * MIB and
              eligible[label] <= v["recipe_bytes"] <= eligible[label] * 2 * MIB)
        totals.update(v)
        totals["denied"] += denied
    for name, key in (("read_bytes", "image_read_set_bytes"), ("recipe_bytes", "image_slice_recipe_bytes"),
                      ("reference_bytes", "image_reference_bytes"), ("reference_held", "image_reference_reserved_bytes")):
        check(totals[name] == number(f[key]))
    return totals


def drop_stages(data, lanes, dropped):
    check(type(data) is dict and data["schema"] == "kn.image_read_drops.v1" and
          set(data) == {"schema", *DROP_COUNTS, *DROP_BYTES})
    stages = {name: number(data[name]) for name in (*DROP_COUNTS, *DROP_BYTES)}
    check(stages["estimate_limit_bytes"] == 2 * MIB and stages["payload_limit_bytes"] == 2 * MIB - 256)
    for key in ("estimate", "payload"):
        peak = stages["max_rejected_" + key + "_bytes"]
        check(peak > stages[key + "_limit_bytes"] if stages[key + "_limit"] else peak == 0)
    check(stages["max_rejected_estimate_bytes"] % 2 == 0)
    check(sum(stages[name] for name in DROP_COUNTS) == dropped)
    check(stages["retention_denied"] == lanes["denied"])
    check(sum(stages[name] for name in DROP_COUNTS[2:]) == lanes["abandoned"])
    return stages


class ImagePublication:
    def __init__(self, evidence):
        self.evidence = evidence
        self.reads = {}
        self.relocation = Counter()
        self.slices = defaultdict(dict)
        self.subjects = {}
        self.manifests = {}
        self.terminals = {}
        self.segments = set()
        self.stats = Counter(dict.fromkeys((
            "read_files reference_ready reference_missing reference_failed recipes slice_claims ineligible "
            "manifest_files sweep_claims sweep_commits sweep_unindexed terminal_manifests close_manifests "
            "missing_entries").split(), 0))
        self.root = None
        self.operation_ids = set()
        self.sweep_ids = set()
        self.counts = Counter()
        self.saved = Counter()
        self.eligible = Counter()
        self.collection = self.boot = self.final = None

    def location(self, label, folder):
        # Compare reported labels only. Never open a path supplied by the log.
        path = PureWindowsPath(label)
        check(path.parent.name == folder and ".." not in path.parts and not label.endswith(("/", "\\")))
        check(self.root is None or self.root == path.parent.parent)
        self.root = path.parent.parent

    def add(self, row):
        kind, f = row["kind"], row.get("evidence")
        if kind == "coverage.pipeline":
            if f.get("final_drain") == "true":
                self.final = f
            return
        if kind not in ("coverage.image", "coverage.image_reads", "coverage.image_sweep_manifest"):
            return
        if kind == "coverage.image" and not f.get("image_sweep_id"):
            return
        check(self.final is None and f["observation_schema"] == "kmon.observation.v1")
        check(self.boot in (None, f["boot_id"]))
        self.boot = f["boot_id"]
        pid = row["pid"]
        born = number(f["process_create_time"])
        check(type(pid) is int and 0 <= pid < 2**32 and (not pid or born))
        sweep = f["image_sweep_id"]
        check(type(sweep) is str)
        collection, key = sweep.split("-")
        check(number(collection) and number(key) and self.collection in (None, collection))
        self.collection = collection
        self.sweep_ids.add(key)
        check(self.subjects.setdefault(sweep, (pid, born)) == (pid, born))
        if kind == "coverage.image_reads":
            self.read(f, sweep)
        elif kind == "coverage.image_sweep_manifest":
            self.manifest(f, sweep)
        else:
            check(sweep not in self.terminals)
            prefix = "kmon-image:" + collection + ":"
            op = f["read_operation_id"]
            check(type(op) is str and op.startswith(prefix) and number(op[len(prefix):]))
            op_id = op[len(prefix):]
            check(op_id not in self.operation_ids)
            self.operation_ids.add(op_id)
            mode, ref = f["read_set_persistence"], f["read_set_queued_id"]
            check(mode in ("queued", "not_queued") and (mode == "queued") == bool(number(ref)))
            check(ref == "0" or number(ref) > number(op_id))
            ordinal = number(f["image_sweep_slice"])
            check(0 < ordinal <= 262144)
            self.terminals[sweep] = ordinal, ref

    def read(self, f, sweep):
        ref = f["read_set_id"]
        pos = number(f["image_sweep_slice"])
        lane = f["retention_class"]
        check(f["collection_id"] == self.collection and number(ref) and ref not in self.reads and lane in LANES)
        check(0 < pos <= 262144 and pos not in self.slices[sweep] and sweep not in self.manifests)
        check(number(ref) > number(sweep.split("-")[1]))
        stem = "reads-" + self.collection + "-" + ref
        saved, claim = published(f, "read_set_path", stem + ".knreads")
        if saved:
            self.location(f["read_set_path"], "image-reads")
        status, recipe = f["reference_persistence"], flag(f["verification_recipe_preserved"])
        if "reference_dynamic_relocation" in f:
            disposition = f["reference_dynamic_relocation"]
            check(type(disposition) is str and disposition in DYNAMIC_RELOCATION)
            self.relocation[disposition] += 1
        check(status in ("committed", "failed", "not_captured", "not_attempted"))
        check(type(f["reference_failure"]) is str and (status == "failed" or not f["reference_failure"]))
        check(type(f["slice_recipe_path"]) is str and type(f["slice_recipe_failure"]) is str)
        if recipe:
            self.location(f["slice_recipe_path"], "image-reads")
            check(saved and status == "committed" and not f["slice_recipe_failure"] and
                  PureWindowsPath(f["slice_recipe_path"]).name == stem + ".knslice")
        else:
            check(not f["slice_recipe_path"] and f["slice_recipe_failure"] and not claim and
                  f["original_claim_failure"] == "slice_not_published")
        self.counts[lane] += 1
        self.saved[lane] += saved
        self.eligible[lane] += recipe
        self.reads[ref] = sweep, pos
        self.slices[sweep][pos] = ref
        self.stats.update(dict(read_files=saved, reference_ready=status == "committed", reference_missing=status == "not_captured",
                               reference_failed=status == "failed", recipes=recipe, slice_claims=claim,
                               ineligible=f["slice_recipe_failure"] == "original_inputs_not_recipe_eligible"))

    def manifest(self, f, sweep):
        check(sweep not in self.manifests)
        saved, claim = published(f, "manifest_path", "sweep-" + sweep + ".knsweep")
        if saved:
            self.location(f["manifest_path"], "image-sweeps")
        terminal, missing = flag(f["terminal_observed"]), number(f["missing_entries"])
        check(f["collection_commit"] in ("committed", "failed") and type(f["collection_commit_failure"]) is str)
        committed = f["collection_commit"] == "committed"
        io = self.evidence(f, "sweep_io_json")
        trigger = check_io(io, self.collection, sweep, terminal, saved, claim, committed)
        check(not io["journal_indexed"] or not f["collection_commit_failure"])
        if committed:
            check(io["segment_sequence"] not in self.segments)
            self.segments.add(io["segment_sequence"])
        self.manifests[sweep] = trigger, missing
        self.stats.update(dict(manifest_files=saved, sweep_claims=claim, sweep_commits=committed,
                               sweep_unindexed=committed and not io["journal_indexed"],
                               terminal_manifests=terminal, close_manifests=not terminal, missing_entries=missing))

    def reconcile(self, counts, progress):
        # Only queued ordinals are observable. A stopped open sweep can
        # have further lost slices after the last one seen by the writer.
        check(self.sweep_ids.isdisjoint(self.reads) and self.operation_ids.isdisjoint(self.reads)
              and self.operation_ids.isdisjoint(self.sweep_ids))
        gaps = unqueued = extra = 0
        for sweep, series in self.slices.items():
            last = max(series)
            order = sorted(series)
            check(all(number(series[a]) < number(series[b]) for a, b in zip(order, order[1:])))
            holes = last - len(series)
            gaps += holes
            if sweep not in self.manifests:
                continue
            trigger, missing = self.manifests[sweep]
            check(missing >= holes)
            extra += missing - holes
            if trigger is not None:
                check(trigger == series[last])
        for sweep, (ordinal, ref) in self.terminals.items():
            if ref == "0":
                unqueued += 1
                last = max(self.slices.get(sweep, {}), default=0)
                check(last < ordinal)
                gaps += ordinal - last - 1
                check(sweep not in self.manifests or self.manifests[sweep][0] is None)
            else:
                check(self.reads[ref] == (sweep, ordinal))
                if sweep in self.manifests:
                    check(self.manifests[sweep][0] == ref)
        check(set(self.manifests) <= set(self.slices))
        check(len(self.subjects) <= counts["sweeps_started"])
        check(unqueued + gaps <= counts["read_sets_dropped"])
        check(len(self.terminals) <= counts["sweep_terminals_observed"] <= counts["sweeps_started"])
        check(self.stats["terminal_manifests"] + unqueued <= counts["sweep_terminals_observed"])
        metadata = (counts["sweep_manifest_admission_denied_slices"] + counts["sweep_metadata_failures"] +
                    counts["sweep_manifest_entry_drops"])
        check(extra <= metadata)
        if not metadata:
            check(set(self.manifests) == set(self.slices))
        progress.update(visible_ordinal_gaps=gaps, unqueued_terminal_rows=unqueued,
                        unlocated_drops=counts["read_sets_dropped"] - gaps - unqueued,
                        terminal_rows=len(self.terminals), metadata_losses=metadata,
                        missing_manifests=counts["sweeps_started"] - len(self.manifests))
        return (not metadata and len(self.terminals) == counts["sweep_terminals_observed"] and
                len(self.subjects) == counts["sweeps_started"] and gaps + unqueued == counts["read_sets_dropped"])

    def finish(self, recording):
        f = self.final
        report = dict(matched=False, passed=False, read_rows=len(self.reads), manifest_rows=len(self.manifests))
        # Each session has one producer. Older sessions lack the column
        # entirely. An unreported status is not evidence of an absent table.
        check(not self.relocation or sum(self.relocation.values()) == len(self.reads))
        report["dynamic_relocation"] = dict(sorted(self.relocation.items())) if self.relocation else None
        if f is None or "image_retention" not in f or "collection_timing_json" not in f:
            return report
        timing = self.evidence(f, "collection_timing_json")
        check(timing["schema"] == "kn.collection_timing.v1" and number(timing["collection_id"]))
        check(self.collection in (None, timing["collection_id"]) and self.boot in (None, f["boot_id"]))
        fields = ("read_sets_queued read_sets_written read_sets_failed read_sets_dropped read_sets_pending "
                  "read_ledger_failed reference_blobs_created reference_blobs_reused reference_blobs_failed "
                  "reference_captures_missing slice_recipes_queued slice_recipes_written slice_recipes_failed "
                  "slice_recipes_unavailable sweep_manifests_written sweep_manifests_failed sweep_manifest_pending "
                  "sweep_manifest_admission_denied_slices sweep_manifest_entry_drops sweeps_started "
                  "sweep_terminals_observed sweep_metadata_failures journal_read_batches_committed "
                  "journal_read_batches_failed journal_sweeps_committed journal_sweeps_failed journal_index_failed "
                  "journal_close_failed store_admission_failed").split()
        c = {name: number(f["image_" + name]) for name in fields}
        closed = flag(f["image_journal_closed"])
        check(type(timing["final"]) is bool and type(timing["writer_finished"]) is bool)
        if not timing["final"] or not timing["writer_finished"] or c["read_sets_pending"] or c["sweep_manifest_pending"]:
            return report
        read, manifest = len(self.reads), len(self.manifests)
        s = self.stats
        check(c["read_sets_queued"] == c["read_sets_written"] + c["read_sets_failed"] ==
              c["slice_recipes_queued"] + c["slice_recipes_unavailable"] ==
              c["journal_read_batches_committed"] + c["journal_read_batches_failed"])
        check(c["slice_recipes_queued"] == c["slice_recipes_written"] + c["slice_recipes_failed"])
        check(c["sweep_manifests_written"] + c["sweep_manifests_failed"] ==
              c["journal_sweeps_committed"] + c["journal_sweeps_failed"])
        check(read <= c["read_sets_queued"] and manifest <= c["sweep_manifests_written"] + c["sweep_manifests_failed"])
        if read < c["read_sets_queued"] or manifest < c["sweep_manifests_written"] + c["sweep_manifests_failed"]:
            return report
        check(s["read_files"] == c["read_sets_written"] and s["recipes"] == c["slice_recipes_written"]
              and s["ineligible"] == c["slice_recipes_unavailable"] and s["reference_missing"] == c["reference_captures_missing"]
              and s["reference_failed"] == c["reference_blobs_failed"])
        created = c["reference_blobs_created"] + c["reference_blobs_reused"]
        check(s["reference_ready"] <= created <= s["reference_ready"] + s["reference_failed"])
        check(bool(c["reference_blobs_created"]) == bool(number(f["image_reference_bytes"])))
        check(s["manifest_files"] == c["sweep_manifests_written"] and s["sweep_commits"] == c["journal_sweeps_committed"]
              and s["sweep_unindexed"] <= c["journal_index_failed"])
        lanes = retention(self.evidence(f, "image_retention"), f, self.counts, self.saved, self.eligible)
        rejected = lanes["abandoned"] + lanes["denied"]
        check(rejected <= c["read_sets_dropped"])
        stages = None
        if "image_read_drop_stages_json" in f:
            stages = drop_stages(self.evidence(f, "image_read_drop_stages_json"), lanes, c["read_sets_dropped"])
            rejected += stages["before_ticket_exception"]
        check(s["recipes"] - c["journal_read_batches_failed"] <= lanes["complete"] <=
              min(s["recipes"], c["journal_read_batches_committed"]))
        report.update(s)
        report.update(attempted=read + c["read_sets_dropped"], dropped=c["read_sets_dropped"], drop_stages=stages,
                      abandoned=lanes["abandoned"], denied=lanes["denied"], complete_batches=lanes["complete"],
                      read_commits=c["journal_read_batches_committed"], journal_closed=closed,
                      sweeps_started=c["sweeps_started"], sweep_terminals=c["sweep_terminals_observed"])
        exact = self.reconcile(c, report)
        report["matched"] = bool(exact and rejected == report["dropped"] and recording["matched"])
        report["passed"] = (report["matched"] and read > 0 and manifest > 0 and closed and
                            not any(c[k] for k in ("read_sets_dropped", "journal_index_failed", "read_ledger_failed",
                                                   "journal_close_failed", "store_admission_failed")) and
                            read == lanes["complete"] == s["slice_claims"] == report["read_commits"] and
                            manifest == c["sweeps_started"] == c["sweep_terminals_observed"] ==
                            s["terminal_manifests"] == s["sweep_claims"] == s["sweep_commits"])
        return report
