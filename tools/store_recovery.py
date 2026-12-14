"""Shared offline validation and reconstruction of stopped Windows evidence stores."""
from collections import Counter, defaultdict
from contextlib import ExitStack
from copy import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

import direct_image_replay as direct
import store_irp_replay as irp
import store_source_replay as acquisition
from etl_reader_process import WindowsFiles, file_hash
from owned_module_benchmark import check, encoded, sha
from retained_corpus import CHUNK
from saved_etl_comparison import digest, local_path, write_result
from store_retention import (MAX_BYTES, MAX_COLLECTIONS, MAX_JSON, MAX_PATHS, check_history,
                             checked_sources, stable_page, summarize)
from windows_private_archive import encrypted, held, native_result, replay_directory, verified_protection, verify_single_stream


MAX_SEGMENTS = 8192
MAX_REFERENCES = 262144
INDEX_KEYS = ("session_sha256", "head_sha256", "committed_segments", "member_references", "unique_paths",
              "logical_bytes", "unique_content_bytes")
REPLAYS = {".knirp": ("replay-irp", irp.REPLAY),
           ".kncapture": ("replay-image", direct.REPLAY),
           ".knsource": ("replay-image-source", acquisition.REPLAY),
           ".knslice": ("replay-image", "kn.image_slice_replay.v1"),
           ".knsweep": ("replay-image", "kn.image_sweep_replay.v1")}


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), "duplicate_key")
    return result


def decode(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError("invalid_document") from None


def number(value, maximum=MAX_BYTES):
    check(type(value) is str and re.fullmatch(r"(0|[1-9][0-9]{0,19})", value) and int(value) <= maximum,
          "count_outside_limit")
    return int(value)


def relative(name):
    # Only use the native inventory's managed namespace. Replay arguments
    # must match one of those names before they can be used as a path.
    check(type(name) is str and re.fullmatch(r"(?:[a-z0-9-]+/)?[a-z0-9-]+\.kn[a-z0-9]+", name) and
          all(not Path(part).is_reserved() for part in name.split("/")), "invalid_artifact_name")
    return name


class Reader:
    def __init__(self, program, retention_files=None):
        self.program = program
        self.retention_files = retention_files
        self.deadline = time.monotonic() + 1800
        self.remaining = MAX_BYTES

    def budget(self):
        left = self.deadline - time.monotonic()
        check(left > 0, "recovery_deadline")
        return min(180, left)

    def query(self, *args, partial=False):
        response = native_result(self.program, *args, timeout=self.budget())
        self.budget()
        report = decode(response.stdout)
        ok = response.returncode == 0
        check(ok or (partial and response.returncode == 1 and report.get("status") == "partial"),
              args[0] + "_unavailable")
        return report

    def paths(self, roots):
        flags = [item for path in roots[1:] for item in ("/compare", path)]
        doc = self.query("store", roots[0], *flags, "/paths", "/limit", "1", partial=True)
        check(doc["schema"] == "kn.evidence_store_paths.v1" and doc["status"] in ("verified", "partial") and
              len(doc["comparison_sources"]) == len(roots), "path_report_unavailable")
        totals = doc["store_path_totals"]
        check(totals["input_paths_covered"] is True, "path_inputs_unresolved")
        check(totals["variant_file_paths"] == "0", "multiple_file_variants")
        check(doc["issue"] in ("", "local_input_gaps"), "path_report_unavailable")
        number(totals["store_path_count"], MAX_PATHS)
        return doc

    def local_chains(self, restored, workspace):
        # The comparison reader needs two participants. An empty peer
        # cannot hide a missing input by supplying an alternative.
        with replay_directory(workspace, ".knstore-recovery-") as empty:
            report = self.query("store", restored, "/compare", empty, "/chains", "/limit", "1")
            check(report["schema"] == "kn.evidence_store_chains.v1" and report["status"] == "verified"
                  and report["comparison_sources"][1]["artifact_count"] == "0", "restored_chain_failure")
            chains = report["input_chain_totals"]
            check(chains["input_chain_via_peers"] == chains["input_chain_blocked"] == "0" and
                  chains["local_input_links"] == chains["chain_links"], "restored_chain_failure")
            return number(chains["chain_links"], MAX_REFERENCES)

    def inventory(self, root, source, page_size, *, budget_peer=False):
        # Verify the entire serialized artifact table, including ownership,
        # without retaining the potentially large arrays of reverse links.
        header, cursor, rows = None, "", {}
        flags = ("/retention",) if self.retention_files else ()
        table = hashlib.sha256(b"[")
        while True:
            more = ("/cursor", cursor) if cursor else ()
            page = self.query("store", root, "/artifacts", "/limit", str(page_size), *flags, *more)
            check(page["schema"] == "kn.evidence_store_inventory.v1" and page["status"] == "verified" and
                  page["membership_complete"] is True and page["artifact_inventory_complete"] is True and
                  page["catalog_complete"] is True and page["artifacts_included"] is True, "incomplete_inventory")
            total = number(page["artifact_rows_total"], MAX_PATHS)
            if self.retention_files:
                current = stable_page(page)
                check(header is None or current == header["collection_retention"], "retention_page_changed")
            if header is None:
                if source:
                    check(source["artifact_count"] == str(total) and
                          all(page[k] == source[k] for k in ("artifacts_sha256", "catalog_sha256")), "source_changed")
                retired = number(page["retired_collections"], MAX_COLLECTIONS) if budget_peer else 0
                count = len(page["collections"])
                check(page["open_collections"] == page["unresolved_collections"] == "0" and
                      page["retired_collections"] == str(retired) and retired <= count and
                      page["closed_collections"] == str(count - retired) and page["collections_observed"] == str(count),
                      "inactive_or_open_collection")
                header = page
            check(all(page[k] == header[k] for k in ("catalog_sha256", "artifacts_sha256", "collections", "artifact_rows_total"))
                  and page["artifact_row_offset"] == str(len(rows)), "inventory_changed")
            for record in page.pop("artifacts"):
                member = record["artifact"]
                name = relative(member["path"])
                check(record["verified"] is True and name not in rows and len(rows) < total, "invalid_artifact")
                if rows:
                    table.update(b",")
                table.update(compact(record))
                rows[name] = member, record["collections"], number(record["journal_references"], MAX_REFERENCES)
            cursor = page["next_artifact_cursor"]
            check(page["artifact_rows_remaining"] == str(total - len(rows)) and bool(cursor) == (len(rows) < total),
                  "invalid_inventory_page")
            if not cursor:
                break
            check(number(page["artifact_row_offset"]) < len(rows), "empty_inventory_page")
        table.update(b"]")
        check(table.hexdigest() == header["artifacts_sha256"], "inventory_digest_mismatch")
        if self.retention_files:
            active = header
            if budget_peer and retired:
                # Retirement removes ownership. Keep retired rows in the pinned
                # catalog, but exclude them from the active closure checks.
                entries = [row for row in header["collections"] if row["status"] != "retired"]
                check(str(len(entries)) == header["closed_collections"], "retirement_count_changed")
                inactive = number(header["unattributed_files"], MAX_PATHS) + number(header["retired_only_files"], MAX_PATHS)
                active = dict(header, collections=entries, unattributed_files=str(inactive))
            header["stable_retention"] = summarize(self, root, active, rows)
        return header, rows


def plan(reader, roots, paths, page_size):
    journals, members = {}, {}
    observations = []
    for index, (root, source) in enumerate(zip(roots, paths["comparison_sources"])):
        header, rows = reader.inventory(root, source, page_size)
        check(sha(compact(header["collections"])) == header["catalog_sha256"], "catalog_digest_mismatch")
        if reader.retention_files:
            observations.append(dict(directory_sha256=source["directory_sha256"], **header["stable_retention"]))
        for entry in header["collections"]:
            key = entry["id"]
            check(number(key, (1 << 64) - 1) and entry["status"] == "verified_prefix" and entry["closed"] is True
                  and entry["pending_files"] == "0" and number(entry["committed_segments"], MAX_SEGMENTS),
                  "collection_not_final")
            first, stores = journals.setdefault(key, (entry, []))
            check(entry == first and index not in stores, "collection_history_conflict")
            stores.append(index)
        for name, (member, _, _) in rows.items():
            check(members.setdefault(name, (member, index))[0] == member, "member_conflict")
        check(len(journals) <= MAX_COLLECTIONS and len(members) <= MAX_PATHS, "union_outside_limit")
    check(journals, "no_closed_journal")
    check(len(members) == number(paths["store_path_totals"]["store_path_count"]), "path_union_mismatch")
    check(sum(number(row["member_references"]) for row, _ in journals.values()) <= MAX_REFERENCES,
          "reference_limit")
    return journals, members, checked_sources(observations) if reader.retention_files else None


def recheck_sources(reader, roots, initial, planned, page_size):
    check(reader.paths(roots) == initial, "source_changed")
    if reader.retention_files:
        check(plan(reader, roots, initial, page_size)[2] == planned[2], "source_retention_changed")


class Restore:
    resume_indexes = False

    def __init__(self, reader, files, destination, protection):
        self.reader, self.files = reader, files
        self.root = destination
        self.efs = protection["efs_required"]
        self.owners = defaultdict(set)
        self.references = Counter()

    def copy(self, source, name, member=None):
        # Recreate only the unnamed stream. Never copy indexes, lock state,
        # cleanup receipts, access policy or unrecognized source files.
        out = self.root / name
        with held(self.files, source / name) as original, ExitStack() as stack:
            size = os.fstat(original.fileno()).st_size
            check(0 < size <= self.reader.remaining, "copy_budget")
            if member is not None:
                check(size == number(member["bytes"]), "source_size_changed")
            else:
                check(size <= MAX_JSON, "record_too_large")
            check(self.efs or not encrypted(self.files, original), "encryption_required")
            self.reader.remaining -= size
            directory = self.root
            for component in out.relative_to(self.root).parts[:-1]:
                directory /= component
                directory.mkdir(exist_ok=True)
                stack.enter_context(self.files.hold(directory, directory=True, share_directory_writes=False))
            result = hashlib.sha256()
            with out.open("xb") as output:
                check(encrypted(self.files, output) == self.efs, "output_encryption")
                left = size
                while left:
                    self.reader.budget()
                    block = original.read(min(left, CHUNK))
                    check(block and output.write(block) == len(block), "incomplete_copy")
                    result.update(block)
                    left -= len(block)
            actual = result.hexdigest()
            if member is not None:
                check(actual == member["sha256"], "source_hash_changed")
            with self.files.hold(out) as copied:
                if member is None:
                    data = copied.read(size + 1)
                    check(sha(data) == actual, "journal_copy_mismatch")
                    return actual, decode(data)
                check(file_hash(copied) == actual, "member_copy_mismatch")

    def collection(self, source, entry, members, stores):
        key = entry["id"]
        folder = Path("collections", key)
        previous, session = self.copy(source, folder / "session.knsession")
        check(previous == entry["session_sha256"] and session["payload"]["collection_id"] == key, "session_changed")
        count = number(entry["committed_segments"])
        for n in range(1, count + 1):
            checksum, segment = self.copy(source, folder / "journal-segments" / f"{n:020}.knjseg")
            payload = segment["payload"]
            check(payload["collection_id"] == key and payload["sequence"] == str(n)
                  and payload["previous_sha256"] == previous, "journal_link_mismatch")
            for member in payload["transaction"]["members"]:
                name = member["path"]
                check(name in members and member == members[name][0], "journal_member_mismatch")
                self.owners[name].add(key)
                self.references[name] += 1
            previous = checksum
        check(previous == entry["head_sha256"], "head_changed")
        self.indexes(folder, entry)
        return dict(recovered_collection_id=key, recovered_from_stores=stores, session_sha256=entry["session_sha256"],
                    head_sha256=previous, recovered_index_entries=count + 1)

    def indexes(self, folder, entry):
        key, count = entry["id"], number(entry["committed_segments"])
        # The recovery reader opens an existing coordinator. Start with
        # an empty local lock, independent of the original writer's state.
        with ExitStack() as stack:
            self.files.parents(stack, self.root / folder, set(), share_directory_writes=False)
            lock = self.root / folder / "writer.knjlock"
            try:
                lock.touch(exist_ok=False)
            except FileExistsError:
                if not self.resume_indexes:
                    raise
                with self.files.hold(lock) as stream:
                    info = os.fstat(stream.fileno())
                    check(info.st_size == 0 and info.st_nlink == 1, "invalid_writer_lock")

        # Reopen the newly derived index in a second native process. It must
        # reuse every chunk and the head after checking the original bytes.
        for first_pass in (True, False):
            doc = self.reader.query("journal", self.root / folder, "/index")
            check(doc["schema"] == "kn.evidence_journal_recovery.v1" and doc["status"] == "verified_prefix" and
                  doc["collection_id"] == key and doc["closed"] is True and doc["tail_unknown"] is False and
                  doc["pending_segment_files"] == "0" and all(doc[k] == entry[k] for k in INDEX_KEYS),
                  "journal_not_recovered")
            created, reused = number(doc["index_created"]), number(doc["index_reused"])
            # The native reader compares each existing chunk with freshly
            # derived JSON. Only a planned retry can start with a partial index.
            check(doc["index_status"] == "ready" and created + reused == count + 1 and
                  ((self.resume_indexes or reused == 0) if first_pass else created == 0), "index_not_reproduced")

    def verify(self, journals, members, page_size):
        header, rows = self.reader.inventory(self.root, None, page_size)
        check({c["id"]: c for c in header["collections"]} == {k: v[0] for k, v in journals.items()} and
              rows.keys() == members.keys(), "restored_membership_mismatch")
        for name, (member, owners, count) in rows.items():
            check(member == members[name][0] and sorted(owners) == sorted(self.owners.get(name, ())) and
                  count == self.references[name], "restored_ownership_mismatch")
        sizes = {p: number(members[p][0]["bytes"]) for p in self.owners}
        content = {members[p][0]["sha256"]: size for p, size in sizes.items()}
        totals = dict(member_references=sum(self.references.values()),
                      committed_segments=sum(number(entry["committed_segments"]) for entry, _ in journals.values()),
                      collection_path_references=sum(map(len, self.owners.values())),
                      logical_reference_bytes=sum(sizes[k] * n for k, n in self.references.items()),
                      collection_path_bytes=sum(sizes[k] * len(v) for k, v in self.owners.items()),
                      unique_path_bytes=sum(sizes.values()), unique_content_bytes=sum(content.values()),
                      unattributed_files=len(rows) - len(sizes), observed_artifact_files=len(rows))
        check(all(header[k] == str(value) for k, value in totals.items()), "restored_counts_mismatch")
        totals["recovered_named_bytes"] = sum(number(item["bytes"]) for item, _, _ in rows.values())
        check(totals["recovered_named_bytes"] == totals["unique_path_bytes"] + number(header["verified_unattributed_bytes"]),
              "restored_named_bytes_mismatch")
        check(all(header[k] == "0" for k in ("missing_approval_inputs", "mismatched_approval_inputs",
                  "missing_image_inputs", "mismatched_image_inputs", "missing_irp_references",
                  "mismatched_irp_references", "unreadable_approval_catalogs", "unreadable_image_catalogs",
                  "unreadable_irp_catalogs", "unverified_artifact_files", "unmanaged_entries")), "restored_input_gaps")
        result = dict(recovered_catalog_sha256=header["catalog_sha256"], recovered_artifacts_sha256=header["artifacts_sha256"],
                      recovered_counts=totals)
        if self.reader.retention_files:
            result["recovered_retention"] = header["stable_retention"]
        return result

    def read_member(self, source, member, limit):
        size = number(member["bytes"], limit)
        check(size > 0 and os.fstat(source.fileno()).st_size == size, "replay_member_changed")
        verify_single_stream(self.files, source, size)
        data = source.read(size + 1)
        check(len(data) == size and sha(data) == member["sha256"], "replay_member_changed")
        return decode(data)

    def direct_inputs(self, stack, source, member, members):
        document = self.read_member(source, member, direct.MAX_CAPTURE)
        schema, recipe, reference = direct.identity(document)
        path = "image-references/" + reference + ".knblob"
        check(schema == member["schema"] and path in members, "replay_reference_unavailable")
        blob = members[path][0]
        length = number(blob["bytes"], direct.MAX_REFERENCE)
        check(length > 0 and blob["sha256"] == reference and blob["schema"] == "raw.bytes",
              "replay_reference_mismatch")
        stream = stack.enter_context(held(self.files, self.root / path))
        verify_single_stream(self.files, stream, length)
        check(file_hash(stream) == reference, "replay_reference_mismatch")
        return document, recipe, reference, path

    def direct_record(self, report, name, document, recipe, reference, path):
        issue = "selected_replay_mismatch"
        direct.check_original(report, document["schema"], recipe, reference, issue)
        original = report["original_claim_replay"]
        if document["schema"] == direct.PUBLICATION:
            check(document["publication_sha256"] == original["publication_sha256"] and
                  compact(document["payload"]["recorded_claim"]) == compact(report["claim_assessment"]), issue)
        # A loose capture may resolve to a blob used by other collections.
        # Only verified journal transactions establish membership of each path.
        return dict(recovered_recipe_sha256=recipe, recovered_reference_sha256=reference,
                    recovered_publication_sha256=original["publication_sha256"] or None,
                    recovered_assessment_sha256=original["recorded_assessment_sha256"] or None,
                    recovered_capture_collections=sorted(self.owners.get(name, ()), key=int),
                    recovered_reference_collections=sorted(self.owners.get(path, ()), key=int))

    def run_replay(self, command, schema, name, *args):
        result = native_result(self.reader.program, command, self.root / name, *args, timeout=self.reader.budget())
        report = decode(result.stdout)
        check(result.returncode == 0 and report["schema"] == schema and report["status"] == "replayed" and
              report["execution_observed"] is False, "selected_replay_failed")
        return report, sha(result.stdout)

    def selection(self, names, members, irp_mode=None):
        irp.paths(irp_mode, names, members, bound=True)
        rows = [self.replay(name, members, irp_mode) for name in names]
        return dict(recovered_replays=rows, **acquisition.coverage(rows, members),
                    **irp.coverage(irp_mode, rows, members))

    def replay(self, name, members, irp_mode=None):
        check(name in members and Path(name).suffix in REPLAYS, "unsupported_replay_selection")
        command, schema = REPLAYS[Path(name).suffix]
        member = members[name][0]
        with ExitStack() as stack:
            source = stack.enter_context(held(self.files, self.root / name))
            if schema == acquisition.REPLAY:
                return acquisition.replay(self, stack, source, name, members, command)
            if schema == direct.REPLAY:
                inputs = self.direct_inputs(stack, source, member, members)
            elif schema == irp.REPLAY and irp_mode:
                inputs = irp.inputs(self, stack, source, name, members)
            else:
                check(file_hash(source) == member["sha256"], "replay_member_changed")
            report, replay_sha256 = self.run_replay(command, schema, name)
            record = dict(recovered_replay_path=name, recovered_file_sha256=member["sha256"],
                          recovered_replay_schema=schema, recovered_replay_sha256=replay_sha256,
                          recovered_journal_member=name in self.owners,
                          recovered_claim_status=report["original_claim_replay"]["status"])
            if command == "replay-irp":
                check(report["summary_matched"] is True and report["reference_status"] == "verified",
                      "irp_reference_not_reproduced")
                record.update(qualified_observation_reproduced=report["qualified_observation_reproduced"])
                if irp_mode:
                    record.update(irp.observation(self, name, report, member, *inputs))
            elif schema == direct.REPLAY:
                record.update(self.direct_record(report, name, *inputs))
            else:
                check(report["mode"] == "original_policy" and report["proof"] is not None, "image_proof_unavailable")
                if Path(name).suffix == ".knsweep":
                    record.update(recovered_sweep_complete=report["proof"]["whole_sweep_complete"])
            return record


def disjoint(roots):
    # Compare actual ancestor identities as two local spellings can refer to
    # the same directory even without a reparse point.
    identities = [root.stat() for root in roots]
    for i, root in enumerate(roots):
        for path in (root, *root.parents):
            info = path.stat()
            check(not any(i != j and os.path.samestat(info, other) for j, other in enumerate(identities)),
                  "overlapping_roots")


def open_reader(args, stack):
    check(os.name == "nt", "windows_required")
    check(1 <= args.page_size <= 4096, "store_or_page_limit")
    check(len(args.replay) == len(set(args.replay)) <= 128, "replay_selection_limit")
    files = WindowsFiles()
    program = local_path(args.debugger)
    binary = stack.enter_context(held(files, program))
    check(file_hash(binary) == digest(args.debugger_sha256), "debugger_pin_mismatch")
    return Reader(program, files if args.retention else None), files


def sources(files, stack, args, workspace=None):
    check(2 <= len(args.store) <= 4, "store_or_page_limit")
    roots = [local_path(value) for value in args.store]
    directories = set()
    for folder in roots:
        files.parents(stack, folder, directories)
    disjoint([workspace, *roots] if workspace else roots)
    return roots


def check_sources(reader, roots, efs):
    policies = []
    for root in roots:
        if (root / "store.knprivacy").exists():
            source = verified_protection(reader.query("privacy", root))
            check(efs or not source["efs_required"], "encryption_required")
            policies.append(source["policy_sha256"])
        else:
            policies.append(None)
    return policies


def reconstruct(reader, files, args, roots, initial, planned, destination, workspace, protection, *,
                restore=None, peer_workspace=None):
    journals, members, observations = planned
    if restore is None:
        restore = Restore(reader, files, destination, protection)
    for name, (entry, index) in members.items():
        restore.copy(roots[index], name, entry)
    receipts = [restore.collection(roots[stores[0]], entry, members, stores)
                for _, (entry, stores) in sorted(journals.items())]
    restored = restore.verify(journals, members, args.page_size)
    links = reader.local_chains(destination, peer_workspace or workspace)
    audit = verified_protection(reader.query("privacy", workspace, "/audit"))
    check(audit["audit_complete"] is True and audit["efs_required"] == protection["efs_required"],
          "private_copy_not_verified")
    selection = restore.selection(args.replay, members, getattr(args, "irp_coverage", None))
    if args.replay or reader.retention_files:
        check(restore.verify(journals, members, args.page_size) == restored, "restored_store_changed")
    if observations is not None:
        check_history(observations, restored["recovered_retention"])
        restored["source_retention"] = observations
    return dict(status="replayed" if args.replay else "journals_recovered", debugger_sha256=args.debugger_sha256,
                comparison_sources=initial["comparison_sources"], store_path_rows_sha256=initial["store_path_rows_sha256"],
                recovery_input_status=initial["status"], recovered_journals=receipts,
                **selection, recovery_copy_bytes=MAX_BYTES - reader.remaining,
                recovered_local_links=links, **restored)


def recover(args):
    with ExitStack() as stack:
        reader, files = open_reader(args, stack)
        workspace = local_path(args.private_workspace)
        files.parents(stack, workspace, set())
        roots = sources(files, stack, args, workspace)
        budget = getattr(args, "budget", None)
        if budget:
            budget.open(reader, files, stack, sources=roots, private=[workspace])
        protection = verified_protection(reader.query("privacy", workspace))
        check_sources(reader, roots, protection["efs_required"])
        initial = reader.paths(roots)
        planned = plan(reader, roots, initial, args.page_size)
        args = copy(args)
        args.replay = irp.paths(getattr(args, "irp_coverage", None), args.replay, planned[1])
        with replay_directory(workspace, ".knstore-recovery-") as temporary:
            with files.hold(temporary, directory=True):
                result = reconstruct(reader, files, args, roots, initial, planned, temporary, workspace, protection)
        check(not temporary.exists(), "private_cleanup_incomplete")
        recheck_sources(reader, roots, initial, planned, args.page_size)
        if budget:
            budget.finish(result)
        reader.budget()
        return result


def cli(parser, argv, schema, operation):
    # A file redirection can alias even a nested journal or an old index.
    # Require a console or pipe for diagnostics as well as the private result.
    if sys.stdout is None or any(stat.S_ISREG(os.fstat(s.fileno()).st_mode)
                                 for s in (sys.stdout, sys.stderr) if s is not None):
        return 2
    parser.add_argument("--debugger", required=True, help="installed offline KnLiveDbg executable")
    parser.add_argument("--debugger-sha256", required=True, help="independent SHA-256 of the executable")
    parser.add_argument("--replay", action="append", default=[],
                        help="exact inventory path to a .knirp, .knsource, .kncapture, .knsweep or .knslice")
    parser.add_argument("--irp-coverage", choices=("selected", "all"),
                        help="count selected IRP paths or append all remaining IRPs in sorted order (128 total replays)")
    parser.add_argument("--page-size", type=int, default=4096, help="artifact rows per native query, 1 to 4096")
    parser.add_argument("--retention", action="store_true",
                        help="bind source and recovered collection write times, priorities and protected bytes")
    args = parser.parse_args(argv)
    report = dict(schema=schema, scope="image_and_irp_collection_namespace",
                  status="unavailable", deletion_authorized=False,
                  collector_authenticated=False, power_loss_durability_established=False, execution_observed=False)
    try:
        report.update(operation(args))
    except (OSError, subprocess.TimeoutExpired):
        report["issue"] = "recovery_io_unavailable"
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, OverflowError):
        report["issue"] = "invalid_recovery_record"
    except ValueError as exc:
        report["issue"] = str(exc) if re.fullmatch(r"[a-z_]+", str(exc)) else "invalid_recovery_input"
    return write_result(encoded(report)) or int(report["status"] == "unavailable")
