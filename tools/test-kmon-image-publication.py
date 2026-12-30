"""Closed image publication controls invoked from test-candidate-gaps.py."""

from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import runpy


def scenario(source, *, dropped=0, terminal=True, recipe=True):
    rows = deepcopy(source)
    final = rows[-3]["evidence"]
    base = dict(observation_schema="kmon.observation.v1", boot_id=final["boot_id"], process_create_time="0",
                image_sweep_id="22-30", persistence="committed", failure="", store_admission_failure="")
    ordinal = str(dropped + 1)
    entry = dict(base, read_set_id="31", image_sweep_slice=ordinal, collection_id="22", retention_class="observation_gap",
                 read_set_path="image-reads/reads-22-31.knreads", reference_persistence="committed" if recipe else "not_captured",
                 reference_failure="", verification_recipe_preserved="true" if recipe else "false",
                 original_claim_recorded="true" if recipe else "false",
                 original_claim_failure="" if recipe else "slice_not_published",
                 slice_recipe_path="image-reads/reads-22-31.knslice" if recipe else "",
                 slice_recipe_failure="" if recipe else "original_inputs_not_recipe_eligible")
    if terminal:
        mark = dict(base, read_set_queued_id="31", image_sweep_slice=ordinal, read_set_persistence="queued",
                    read_operation_id="kmon-image:22:29")
        rows.insert(-3, dict(pid=0, kind="coverage.image", evidence=mark))
    rows.insert(-3, dict(pid=0, kind="coverage.image_reads", evidence=entry))
    timeline = dict(schema="kn.sweep_io.v1", clock_domain="collector_steady_us", collection_id="22", sweep_id="22-30",
                    ready_us="40", trigger_read_set_id="31" if terminal else None, ready_shutdown=not terminal,
                    writer_shutdown=not terminal, at_collection_close=not terminal, interleaved_id=None,
                    interleaved_family=None, interleaved_start_us=None, interleaved_end_us=None,
                    manifest_start_us="41", manifest_end_us="55", claim_start_us="42", claim_end_us="43",
                    save_start_us="44", manifest_rename_us="45", save_end_us="46", journal_start_us="47",
                    segment_accepted_us="50", journal_return_us="54", file_published=True, journal_committed=True,
                    claim_written=recipe, journal_indexed=True, journal_reused=False, segment_sequence="2", timeline_valid=True)
    manifest = dict(base, sweep_io_json=json.dumps(timeline), original_claim_recorded="true" if recipe else "false",
                    original_claim_failure="" if recipe else "slice_recipe_not_published",
                    terminal_observed="true" if terminal else "false", missing_entries=str(dropped),
                    collection_commit="committed", collection_commit_failure="", manifest_path="image-sweeps/sweep-22-30.knsweep")
    rows.insert(-3, dict(pid=0, kind="coverage.image_sweep_manifest", evidence=manifest))
    policy = dict(schema="kn.image_retention.v1", scope="recording_session", policy="kn.image_retention_partition.v1",
                  first_retained_requires_complete_journal_batch=True, cross_session_dedup_established=False,
                  maliciousness_established=False, disk_space_reserved=False, tracked_keys="0", key_limit="8192", classes=[])
    for i, label in enumerate(("first_difference", "observation_gap", "repeat_or_clean")):
        size = str((64 if i == 0 else 32) << 20)
        lane = {"class": label, "slot_limit": "4" if i == 0 else "2", "reference_memory_limit": str(64 << 20),
                "read_bytes_limit": size, "reference_bytes_limit": str(64 << 20), "recipe_bytes_limit": size}
        lane.update(dict.fromkeys(("attempted admitted slot_denied reference_denied key_denied preparation_denied "
                                   "finished complete abandoned in_flight peak reference_held read_bytes "
                                   "reference_bytes recipe_bytes").split(), "0"))
        if i == 1:
            lane.update(attempted=ordinal, admitted=ordinal, abandoned=str(dropped), peak="1", finished="1",
                        complete="1" if recipe else "0", read_bytes="500", recipe_bytes="300" if recipe else "0",
                        reference_bytes="400" if recipe else "0")
        policy["classes"].append(lane)
    ok, missed = ("1", "0") if recipe else ("0", "1")
    final.update(image_retention=json.dumps(policy), image_read_sets_queued="1", image_read_sets_written="1",
                 image_read_sets_failed="0", image_read_sets_pending="0", image_read_sets_dropped=str(dropped),
                 image_read_ledger_failed="0", image_read_set_bytes="500", image_reference_bytes="400" if recipe else "0",
                 image_slice_recipe_bytes="300" if recipe else "0", image_reference_blobs_created=ok,
                 image_reference_blobs_reused="0", image_reference_blobs_failed="0", image_reference_captures_missing=missed,
                 image_reference_reserved_bytes="0", image_slice_recipes_queued=ok, image_slice_recipes_written=ok,
                 image_slice_recipes_failed="0", image_slice_recipes_unavailable=missed, image_sweep_manifests_written="1",
                 image_sweep_manifests_failed="0", image_sweep_manifest_pending="0", image_sweeps_started="1",
                 image_sweep_terminals_observed="1" if terminal else "0", image_sweep_manifest_admission_denied_slices="0",
                 image_sweep_manifest_entry_drops="0", image_sweep_metadata_failures="0", image_journal_closed="true",
                 image_journal_read_batches_committed="1", image_journal_read_batches_failed="0",
                 image_journal_sweeps_committed="1", image_journal_sweeps_failed="0", image_journal_index_failed="0",
                 image_journal_close_failed="0", image_store_admission_failed="0",
                 collection_timing_json=json.dumps(dict(schema="kn.collection_timing.v1", collection_id="22",
                                                         final=True, writer_finished=True)))
    return rows


def publication_controls(run, source, api, reject):
    def modern(*, unseen=0, **updates):
        stages = dict(schema="kn.image_read_drops.v1", estimate_limit_bytes="2097152", payload_limit_bytes="2096896",
                      max_rejected_estimate_bytes="0", max_rejected_payload_bytes="0", before_ticket_exception="0",
                      retention_denied="0", estimate_limit="0", slice_inputs_unavailable="0", payload_limit="0",
                      archive_failed="0", queue_rejected="0", after_ticket_exception="0")
        stages.update(updates)
        count = sum(int(v) for k, v in stages.items() if k != "schema" and not k.endswith("_bytes"))
        rows = scenario(source, dropped=count - unseen, terminal=not unseen)
        f = rows[-3]["evidence"]
        f["image_read_sets_dropped"] = str(count)
        f["image_read_drop_stages_json"] = json.dumps(stages)
        policy = json.loads(f["image_retention"])
        attempted = count + 1 - int(stages["before_ticket_exception"])
        admitted = attempted - int(stages["retention_denied"])
        policy["classes"][1].update(attempted=str(attempted), admitted=str(admitted), abandoned=str(admitted - 1),
                                    slot_denied=stages["retention_denied"])
        f["image_retention"] = json.dumps(policy)
        return rows

    def log(rows):
        for i, row in enumerate(rows, 1):
            row["seq"] = i
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)

    def read(rows, code):
        raw = log(rows)
        return run(raw, code, recording=hashlib.sha256(raw).hexdigest(), publication=True)["image_publication"]

    rows = scenario(source)
    raw = log(rows)
    run(raw, 2, publication=True)
    assert "image_publication" not in run(raw, 0, recording=hashlib.sha256(raw).hexdigest())
    good = read(rows, 0)
    assert good["matched"] and good["passed"] and good["read_commits"] == good["complete_batches"] == 1
    assert good["terminal_manifests"] == good["sweep_claims"] == good["sweep_commits"] == 1
    assert good["drop_stages"] is None
    assert good["dynamic_relocation"] is None
    assert all(type(v) is int for k, v in good.items()
               if k not in ("matched", "passed", "journal_closed", "drop_stages", "dynamic_relocation"))
    # A fully published comparison can still report unavailable metadata.
    for classification in (
            "not_checked no_table_reported parsed load_config_unavailable location_invalid header_unavailable "
            "table_limit table_unavailable unsupported_version invalid_table unsupported_guard_import "
            "unsupported_symbol override_rejected overlapping_fixups range_invalid").split():
        tagged = deepcopy(rows)
        tagged[-5]["evidence"]["reference_dynamic_relocation"] = classification
        assert read(tagged, 0) == dict(good, dynamic_relocation={classification: 1})
    raw_tagged = scenario(source, recipe=False)
    raw_tagged[-5]["evidence"]["reference_dynamic_relocation"] = "unsupported_guard_import"
    assert read(raw_tagged, 3)["dynamic_relocation"] == {"unsupported_guard_import": 1}
    publication = runpy.run_path(str(Path(__file__).with_name("kmon_image_publication.py")))["ImagePublication"]
    for omitted in (None, 1, 2):
        partial = publication(api["evidence"])
        for ordinal in (1, 2):
            entry = deepcopy(raw_tagged[-5])
            fields = entry["evidence"]
            fields.update(read_set_id=str(30 + ordinal), image_sweep_slice=str(ordinal),
                          read_set_path=f"image-reads/reads-22-{30 + ordinal}.knreads")
            if omitted == ordinal:
                del fields["reference_dynamic_relocation"]
            partial.add(entry)
        if omitted is None:
            cut = partial.finish({})
            assert cut["dynamic_relocation"] == {"unsupported_guard_import": 2} and not cut["matched"]
        else:
            reject(lambda: partial.finish({}))
    assert read(modern(), 0)["drop_stages"]["payload_limit"] == 0
    combined = modern(before_ticket_exception="1", retention_denied="2", estimate_limit="3", payload_limit="4",
                      slice_inputs_unavailable="1", archive_failed="2", queue_rejected="3", after_ticket_exception="4",
                      max_rejected_estimate_bytes="2097154", max_rejected_payload_bytes="2096897")
    split_drops = read(combined, 3)
    assert split_drops["matched"] and not split_drops["passed"] and split_drops["dropped"] == 20
    assert split_drops["abandoned"] == 17 and split_drops["denied"] == 2
    assert split_drops["drop_stages"]["max_rejected_payload_bytes"] == 2096897
    unlocated = read(modern(unseen=3, estimate_limit="4", max_rejected_estimate_bytes="9620992"), 3)
    assert not unlocated["matched"] and not unlocated["passed"]
    assert unlocated["unlocated_drops"] == 3 and unlocated["visible_ordinal_gaps"] == 1
    assert unlocated["drop_stages"]["estimate_limit"] == unlocated["abandoned"] == 4
    assert ".kn" not in json.dumps(good)
    parts = raw.splitlines(keepends=True)
    first, second = b"".join(parts[:-4]), b"".join(parts[-4:])
    split = run(first, 0, recording=hashlib.sha256(first).hexdigest(), publication=True,
                next_logs=[(second, hashlib.sha256(second).hexdigest())])
    assert split["image_publication"] == good

    lost = read(scenario(source, dropped=5), 3)
    assert lost["drop_stages"] is None
    assert lost["matched"] and not lost["passed"]
    assert lost["visible_ordinal_gaps"] == lost["abandoned"] == lost["missing_entries"] == 5
    close = read(scenario(source, terminal=False), 3)
    assert close["matched"] and close["close_manifests"] == 1 and not close["terminal_rows"]
    raw_only = read(scenario(source, recipe=False), 3)
    assert raw_only["matched"] and raw_only["read_files"] == 1 and not raw_only["recipes"]
    # A published recipe can outlive a failed journal batch.
    failed = deepcopy(rows)
    f = failed[-3]["evidence"]
    f.update(image_journal_read_batches_committed="0", image_journal_read_batches_failed="1")
    policy = json.loads(f["image_retention"])
    policy["classes"][1]["complete"] = "0"
    f["image_retention"] = json.dumps(policy)
    lost_commit = read(failed, 3)
    assert lost_commit["matched"] and not lost_commit["complete_batches"] and lost_commit["recipes"] == 1
    # An unqueued terminal exposes further lost ordinals after the last
    # slice the writer saw. A close manifest cannot cover this suffix.
    tail = scenario(source, terminal=False)
    mark = deepcopy(rows[-6])
    mark["evidence"].update(read_set_queued_id="0", image_sweep_slice="4", read_set_persistence="not_queued")
    tail.insert(-4, mark)
    f = tail[-3]["evidence"]
    f.update(image_sweep_terminals_observed="1", image_read_sets_dropped="3")
    policy = json.loads(f["image_retention"])
    policy["classes"][1].update(attempted="4", admitted="4", abandoned="3")
    f["image_retention"] = json.dumps(policy)
    missing = read(tail, 3)
    assert missing["matched"] and missing["visible_ordinal_gaps"] == 2 and missing["unqueued_terminal_rows"] == 1
    assert missing["missing_entries"] == missing["unlocated_drops"] == 0 and missing["dropped"] == 3
    assert not read(deepcopy(source), 3)["matched"]
    for i in (-6, -5, -4):
        incomplete = deepcopy(rows)
        del incomplete[i]
        assert not read(incomplete, 3)["matched"]
    for name, value in (("image_journal_closed", "false"), ("image_read_ledger_failed", "1"),
                        ("image_store_admission_failed", "1"), ("image_journal_index_failed", "1")):
        changed = deepcopy(rows)
        changed[-3]["evidence"][name] = value
        assert not read(changed, 3)["passed"]

    def variants():
        for value in ("", "unknown", "3", "parsed ", "PARSED", True, 3, None, [], {}):
            copy = deepcopy(rows)
            copy[-5]["evidence"]["reference_dynamic_relocation"] = value
            yield copy
        for k, value in (("schema", "kn.image_read_drops.v2"), ("new", "0"), ("estimate_limit_bytes", "2097154"),
                         ("payload_limit_bytes", "2096895"), ("max_rejected_estimate_bytes", "2097152"),
                         ("max_rejected_estimate_bytes", "2097153"), ("max_rejected_payload_bytes", "2096896"),
                         ("max_rejected_payload_bytes", "18446744073709551616"), ("estimate_limit", "2"),
                         ("payload_limit", "04"), ("queue_rejected", True), ("archive_failed", None),
                         ("slice_inputs_unavailable", "0"), ("after_ticket_exception", 4)):
            copy = deepcopy(combined)
            f = copy[-3]["evidence"]
            stages = json.loads(f["image_read_drop_stages_json"])
            stages[k] = value
            f["image_read_drop_stages_json"] = json.dumps(stages)
            yield copy
        for updates in (dict(retention_denied="1", before_ticket_exception="2"),
                        dict(retention_denied="1", queue_rejected="4"), dict(archive_failed="1", before_ticket_exception="2")):
            copy = deepcopy(combined)
            f = copy[-3]["evidence"]
            stages = json.loads(f["image_read_drop_stages_json"])
            stages.update(updates)
            f["image_read_drop_stages_json"] = json.dumps(stages)
            yield copy
        for k in ("max_rejected_estimate_bytes", "max_rejected_payload_bytes"):
            yield modern(**{k: "2097154"})
        for malformed in ("null", "[]", "{}", '{"schema":"a","schema":"b"}'):
            copy = modern()
            copy[-3]["evidence"]["image_read_drop_stages_json"] = malformed
            yield copy
        for i, fields in (
            (-6, (("read_set_queued_id", "30"), ("read_operation_id", "kmon-image:23:29"),
                  ("read_operation_id", "kmon-image:22:30"), ("read_operation_id", "kmon-image:22:32"),
                  ("image_sweep_slice", "2"), ("read_set_persistence", "not_queued"))),
            (-5, (("read_set_id", "0"), ("read_set_path", "image-reads/reads-22-34.knreads"),
                  ("reference_persistence", "failed"), ("retention_class", "unknown"), ("collection_id", "23"),
                  ("verification_recipe_preserved", "false"), ("original_claim_failure", "missing"),
                  ("slice_recipe_path", "other/image-reads/reads-22-31.knslice"),
                  ("image_sweep_slice", "01"), ("image_sweep_id", "22-31"), ("failure", "write_failed"))),
            (-4, (("terminal_observed", "false"), ("missing_entries", "1"), ("original_claim_recorded", "false"),
                  ("collection_commit_failure", "failed"),
                  ("persistence", "failed"), ("collection_commit", "failed"), ("manifest_path", "sweep-22-30.knsweep"),
                  ("boot_id", "ef" * 16), ("process_create_time", "5"))),
            (-3, (("image_slice_recipes_queued", "0"), ("image_read_sets_written", "0"),
                  ("image_reference_blobs_created", "2"), ("image_reference_blobs_failed", "2"),
                  ("image_slice_recipe_bytes", "302"), ("image_read_set_bytes", "501"),
                  ("image_sweep_terminals_observed", "0"), ("image_journal_sweeps_committed", "0"),
                  ("image_reference_captures_missing", "1"), ("image_journal_read_batches_failed", True)))):
            for k, value in fields:
                copy = deepcopy(rows)
                copy[i]["evidence"][k] = value
                yield copy
        for name, value in (("collection_id", "21"), ("sweep_id", "22-31"), ("trigger_read_set_id", None),
                            ("trigger_read_set_id", "32"), ("ready_us", "42"), ("manifest_rename_us", None),
                            ("journal_return_us", "49"), ("file_published", 1), ("claim_written", False),
                            ("segment_sequence", "0"), ("journal_reused", True), ("interleaved_family", "captured_page"),
                            ("at_collection_close", True), ("timeline_valid", 1)):
            copy = deepcopy(rows)
            f = copy[-4]["evidence"]
            io_data = json.loads(f["sweep_io_json"])
            io_data[name] = value
            f["sweep_io_json"] = json.dumps(io_data)
            yield copy
        for name, value in (("admitted", "2"), ("attempted", "0"), ("complete", "0"), ("peak", "3"),
                            ("abandoned", "1"), ("reference_held", "1"), ("slot_limit", "3"),
                            ("reference_bytes", "401"), ("slot_denied", "1"), ("class", "first_difference")):
            copy = deepcopy(rows)
            f = copy[-3]["evidence"]
            policy = json.loads(f["image_retention"])
            policy["classes"][1][name] = value
            f["image_retention"] = json.dumps(policy)
            yield copy
        for i in (-6, -5, -4):
            duplicate = deepcopy(rows)
            duplicate.insert(-3, deepcopy(rows[i]))
            yield duplicate
            late = deepcopy(rows)
            late.insert(-2, late.pop(i))
            yield late
        copy = scenario(source, dropped=5)
        copy[-4]["evidence"]["missing_entries"] = "0"
        yield copy
        copy = deepcopy(rows)
        copy[-3]["evidence"].update(image_journal_read_batches_committed="0", image_journal_read_batches_failed="1")
        yield copy
        copy = deepcopy(rows)
        copy[-4], copy[-5] = copy[-5], copy[-4]
        yield copy
        copy = deepcopy(rows)
        f = copy[-3]["evidence"]
        policy = json.loads(f["image_retention"])
        policy["classes"][1]["read_bytes"] = f["image_read_set_bytes"] = "0"
        f["image_retention"] = json.dumps(policy)
        yield copy

    count = 0
    for copy in variants():
        raw = log(copy)
        reject(lambda: api["read_parts"]([(io.BytesIO(raw), len(raw), hashlib.sha256(raw).hexdigest())],
                                         None, False, False, False, require_image_publication=True))
        count += 1
    run(raw, 1, recording=hashlib.sha256(raw).hexdigest(), publication=True)
    print(f"Simulated image publication passed, {count} rehashed changes rejected")
