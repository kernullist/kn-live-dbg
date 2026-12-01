"""Archive and replay an original process-image/KMON comparison inside a Windows private store."""
import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import runpy
import stat
import struct
import subprocess
import sys

from etl_reader_process import WindowsFiles, file_hash
from kmon_query_workspace import copy_paths, discard_workspace, private_workspace, sink_inputs
from owned_module_benchmark import check, encoded, sha
from retained_corpus import OutputCollision
from saved_etl_comparison import digest, local_path, outputs_safe, write_result
from windows_private_archive import (check_archive_name, encrypted, held, native_result, private_archive_stream,
                                     publish_archive, seal_archive, verified_protection,
                                     verify_pending_file)


MIB = 1 << 20
# Fixed positions, with no paths or executable names supplied by an archive.
LIMITS = dict(comparison=4 * MIB, source=4 * MIB, recipe=4 * MIB, reference=64 * MIB,
              bundle=2 * MIB, mapping=12 * 1024, allocation=12 * 1024)
MAGIC = b"KNKQARC1"
READS_MAGIC = b"KNKQARC2"
GAP_MAGIC = b"KNKQARC3"
# The archive flags bind the selected role above the low EFS bit.
GAP_ROLES = (None, "bundle", "mapping", "allocation")
# A file refused by the native size check may be retained under a separate, operator-supplied pin.
RETENTION_LIMITS = dict(LIMITS, bundle=8 * MIB, mapping=64 * 1024, allocation=64 * 1024)
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
KMON_PINS = dict(bundle="bundle_sha256", mapping="mapping_receipt_sha256", allocation="allocation_receipt_sha256")
HEADER = struct.Struct("<8sI32s" + "I32s" * len(LIMITS))
MAXIMUM = HEADER.size + sum(RETENTION_LIMITS.values())
PENDING = ".knqueryarchive.pending-"
DECODE = runpy.run_path(str(Path(__file__).with_name("evaluate-corpus.py")))["decode_document"]


def header_bytes(blobs, require_efs, reader, detailed, gap):
    fields = []
    for role in LIMITS:
        data = blobs[role]
        fields.extend((len(data), hashlib.sha256(data).digest()) if data is not None else (0, bytes(32)))
    magic = READS_MAGIC if detailed else MAGIC
    if gap:
        magic = GAP_MAGIC
    flags = (GAP_ROLES.index(gap) << 1) | int(require_efs)
    return HEADER.pack(magic, flags, bytes.fromhex(reader), *fields)


def parse_header(raw, gap):
    magic, flags, reader, *fields = HEADER.unpack(raw)
    role_index = flags >> 1
    check((magic == GAP_MAGIC and 0 < role_index < len(GAP_ROLES)) or
          (magic in (MAGIC, READS_MAGIC) and role_index == 0), "invalid query archive header")
    check(GAP_ROLES[role_index] == gap, "archive read gap differs from the selected role")
    detailed = magic != MAGIC
    entries = {}
    for index, (role, maximum) in enumerate((RETENTION_LIMITS if detailed else LIMITS).items()):
        size, pin = fields[2 * index:2 * index + 2]
        empty_file = detailed and role in KMON_PINS and pin.hex() == EMPTY_SHA
        check(size <= maximum and (size or pin == bytes(32) or empty_file), "invalid query archive member extent")
        entries[role] = size, pin.hex()
    check(entries["comparison"][0] and entries["source"][0], "archive lacks the original comparison or image report")
    return bool(flags & 1), reader.hex(), entries, detailed


def historical_failure(context, role):
    """Only zero-transfer failures with no recorded file hash may remain historical."""
    check(context["status"] == "unfulfilled" and context["query"] is None and context["edge"] is None and
          context["page_backing_established"] is False, "read gap requires an unfulfilled comparison without a query or edge")
    row = context["input_reads"][role]
    status, size, error = row["status"], row["file_bytes"], row["win32_error"]
    limit = LIMITS[role]
    if status in ("size_limit_exceeded", "read_failed"):
        check(isinstance(size, str) and re.fullmatch(r"[1-9][0-9]{0,18}", size), "invalid historical read size")
        length = int(size)
        if status == "size_limit_exceeded":
            valid = limit < length <= (1 << 63) - 1 and error is None
        else:
            valid = length <= limit and error == "33"
    else:
        valid = size is None and (status, error) in (("open_failed", "32"), ("directory_rejected", None),
                                                     ("parent_unavailable", "2"), ("parent_unavailable", "3"))
    expected = dict(status=status, limit_bytes=str(limit), file_bytes=size, bytes_read="0", win32_error=error, bytes_sha256=None)
    check(valid and row == expected and context[KMON_PINS[role]] == "", "unsupported historical read gap")
    return expected


def read_inputs(args, files, protection, *, prefix=None, entries=None, detailed=None):
    """Accept complete retained members or verify a partial member against its supplied original."""
    blobs = {}

    def member(role, expected=None, *, present=True, measured=None, maximum=None):
        size, pin = entries[role] if entries is not None else (None, None)
        limit = maximum if maximum is not None else LIMITS[role]
        if entries is not None:
            check(bool(size or pin == EMPTY_SHA) == present, role + " presence disagrees with the original reports")
        if measured is not None:
            check(0 <= measured <= limit and (size is None or size == measured), role + " measured size outside archive limit or differs")
        if not present:
            check(getattr(args, role, None) is None, role + " was not cited by the original reports")
            blobs[role] = None
            return None
        if expected is not None:
            digest(expected)
            check(entries is None or pin == expected, role + " pin disagrees with the original report")
        part = prefix.read(size) if entries is not None else b""
        if size is not None and len(part) == size:
            data = part
        else:
            path = getattr(args, role, None)
            check(path is not None, "original " + role + " file required")
            with held(files, local_path(path), share_directory_writes=True) as source:
                count = os.fstat(source.fileno()).st_size
                check((count or measured == 0) and count <= limit and (size is None or size == count) and
                      (measured is None or count == measured), role + " size mismatch or limit exceeded")
                check(protection["efs_required"] or not encrypted(files, source), "destination would drop original encryption")
                data = source.read(count)
                check(len(data) == count and data.startswith(part), role + " retained prefix or size differs")
        actual = sha(data)
        check((expected is None or actual == expected) and (pin is None or actual == pin), role + " digest mismatch")
        blobs[role] = data
        return data

    original = DECODE(member("comparison", args.comparison_sha256))
    context = original["kmon_process_context"]
    check(original["schema"] == "kn.image_source_replay.v1" and original["status"] == "replayed" and
          context["schema"] == "kn.kmon_process_image_context.v1" and
          context["status"] in ("supported", "contradicted", "unfulfilled"), "expected an original replayed KMON comparison")
    reads = context.get("input_reads")
    gap = args.retain_read_gap
    check(gap is None or isinstance(reads, dict), "read gap requires native input receipts")
    check(detailed is None or detailed == ("input_reads" in context), "archive version disagrees with the original input receipts")
    if "input_reads" in context:
        check(isinstance(reads, dict) and reads.get("schema") == "kn.kmon_query_input_reads.v1", "invalid native input receipts")
    source = DECODE(member("source", original["report_sha256"]))
    check(source["schema"] == "kn.image_capture.v3" and source["status"] == original["capture_status"],
          "image acquisition differs from its comparison")
    has_case = source["status"] in ("recorded", "interrupted")
    check(has_case or args.recipe_sha256 is None, "image acquisition has no recipe to pin")
    member("recipe", args.recipe_sha256, present=has_case)
    reference = digest(source["reference_sha256"]) if has_case else None
    member("reference", reference, present=has_case)
    for role, field in KMON_PINS.items():
        pin = context[field]
        check(type(pin) is str, "invalid KMON source digest")
        supplied = getattr(args, role + "_sha256", None)
        if role == gap:
            check(not pin and supplied is None, "unread gap cannot take a file digest")
            member(role, present=False)
            continue
        measured = None
        limit = LIMITS[role]
        if reads is not None:
            row = reads[role]
            check(row["bytes_sha256"] == (pin or None), role + " native input digests disagree")
            if row["status"] in ("complete", "empty_file", "size_limit_exceeded"):
                size_text = row["file_bytes"]
                check(type(size_text) is str and re.fullmatch(r"0|[1-9][0-9]{0,18}", size_text), "invalid native input file size")
                measured = int(size_text)
                if row["status"] == "size_limit_exceeded":
                    limit = RETENTION_LIMITS[role]
                    check(not pin and measured > LIMITS[role] and row["bytes_read"] == "0", "invalid native limit receipt")
                    pin = supplied or (entries[role][1] if entries is not None else None)
                    check(pin, "independent " + role + " SHA-256 required for unread bytes")
                else:
                    check(pin and row["bytes_read"] == size_text, role + " complete native read lacks a matching digest")
        check(supplied is None or supplied == pin, role + " supplied digest differs from the original")
        member(role, pin or None, present=bool(pin), measured=measured, maximum=limit)
    return blobs, original, reference


def unread_digests(original, blobs):
    reads = original["kmon_process_context"].get("input_reads")
    if reads is None:
        return {}
    pins = {role: sha(blobs[role]) for role in KMON_PINS if reads[role]["status"] == "size_limit_exceeded" and blobs[role] is not None}
    return dict(retained_unread_sha256=pins)


class NativeMismatch(ValueError):
    def __init__(self, original, result):
        super().__init__("original native comparison did not reproduce")
        self.details = dict(historical_context_status=original["kmon_process_context"]["status"],
                            current_context_status=None, current_context_reason=None, native_exit_code=result.returncode)
        try:
            current = DECODE(result.stdout)
            context = current["kmon_process_context"]
            if (current["schema"] == "kn.image_source_replay.v1" and context["schema"] == "kn.kmon_process_image_context.v1"
                    and context["status"] in ("supported", "contradicted", "unfulfilled")
                    and re.fullmatch(r"[a-z_]{1,80}", context["reason"])):
                self.details.update(current_context_status=context["status"], current_context_reason=context["reason"])
                historical = original["kmon_process_context"].get("input_reads")
                if isinstance(historical, dict):
                    current_reads = context.get("input_reads")
                    if not isinstance(current_reads, dict):
                        current_reads = {}
                    self.details["different_input_reads"] = [role for role in KMON_PINS if current_reads.get(role) != historical.get(role)]
        except (ValueError, TypeError, KeyError, RecursionError):
            pass


def verify_read_gap(original, comparison, current_stdout, role):
    historical = historical_failure(original["kmon_process_context"], role)
    current = DECODE(current_stdout)["kmon_process_context"]["input_reads"]
    missing = dict(status="attributes_failed", limit_bytes=str(LIMITS[role]), file_bytes=None,
                   bytes_read="0", win32_error="2", bytes_sha256=None)
    check(current[role] == missing, "reader did not observe the omitted input as missing")
    # Substitute only the receipt at its native position. Preserve every byte outside it,
    # including the image, any IAT result, the remaining receipts and the final newline.
    def section(reads):
        return b'"input_reads":' + encoded(reads).removesuffix(b"\n")
    block = section(current)
    historical_block = section({**current, role: historical})
    check(current_stdout.count(block) == 1 and current_stdout.replace(block, historical_block, 1) == comparison,
          "native output differs outside the selected historical read receipt")
    return dict(read_gap=dict(role=role, pointer="/kmon_process_context/input_reads/" + role,
                              historical_read=historical, replay_read=current[role], replay_stdout_sha256=sha(current_stdout),
                              matching_input_roles=[other for other in KMON_PINS if other != role]))


def reproduce(files, program, workspace, protection, blobs, original, reference, gap):
    with private_workspace(files, workspace, protection, blobs, reference) as work, ExitStack() as leases:
        case = work / "image"
        case.mkdir()
        leases.enter_context(files.hold(case, directory=True))
        paths = copy_paths(work, reference)
        for role, path in paths.items():
            data = blobs[role]
            if data is None:
                continue
            with private_archive_stream(files, path, protection, create=True) as output:
                check(output.write(data) == len(data), "incomplete private replay copy")
            retained = leases.enter_context(held(files, path, share_directory_writes=True))
            verify_pending_file(files, retained, protection)
            check(file_hash(retained) == sha(data), "private replay member changed")
        options = [case] if reference is not None else []
        if "iat_reference" in original:
            iat = original["iat_reference"]
            check(isinstance(iat, dict) and isinstance(iat.get("export"), str) and re.fullmatch(r"[!-~]{1,255}", iat["export"]),
                  "original comparison does not identify the requested IAT export")
            options.append("/iat:" + iat["export"])
        query = "/kmon-query-inputs" if "input_reads" in original["kmon_process_context"] else "/kmon-query"
        result = native_result(program, "replay-image-source", paths["source"], original["report_sha256"],
                               *options, query, paths["bundle"], work)
        if result.returncode == 0 and gap:
            return verify_read_gap(original, blobs["comparison"], result.stdout, gap)
        if result.returncode != 0 or result.stdout != blobs["comparison"]:
            raise NativeMismatch(original, result)
        return {}


def residual(stream, sections):
    # Verify the whole prefix before the first write. A later interruption can only extend it.
    size = os.fstat(stream.fileno()).st_size
    stream.seek(0)
    left = size
    tail = []
    for data in sections:
        shared = min(left, len(data))
        view = memoryview(data)
        check(stream.read(shared) == view[:shared], "pending archive prefix differs")
        left -= shared
        if shared < len(data):
            tail.append(view[shared:])
    check(left == 0, "unexpected bytes after the last member")
    return tail


def seal_comparison(args, files, program, workspace, protection):
    target = local_path(args.out)
    check_archive_name(target)
    check(not os.path.lexists(target), "archive destination already exists")
    recovering = args.command == "recover"
    with ExitStack() as stack:
        entries = pending = detailed = None
        reader = args.debugger_sha256
        if recovering:
            candidate = local_path(args.pending)
            check(candidate.parent == workspace and re.fullmatch(re.escape(PENDING) + "[0-9a-f]{32}", candidate.name),
                  "select a pending query archive in the destination store")
            pending = stack.enter_context(private_archive_stream(files, candidate, protection))
            check(os.fstat(pending.fileno()).st_size <= MAXIMUM and file_hash(pending) == args.pending_sha256,
                  "pending archive size or pin mismatch")
            pending.seek(0)
            raw = pending.read(HEADER.size)
            reader = args.packing_reader_sha256 or reader
            if len(raw) == HEADER.size:
                efs, recorded_reader, entries, detailed = parse_header(raw, args.retain_read_gap)
                check(reader == recorded_reader and efs == protection["efs_required"], "pending reader or private policy differs")
        blobs, original, reference = read_inputs(args, files, protection, prefix=pending, entries=entries, detailed=detailed)
        verification = reproduce(files, program, workspace, protection, blobs, original, reference, args.retain_read_gap)
        header = header_bytes(blobs, protection["efs_required"], reader, "input_reads" in original["kmon_process_context"], args.retain_read_gap)
        sections = [header, *(blobs[role] for role in LIMITS if blobs[role] is not None)]
        archive_hash = hashlib.sha256()
        for data in sections:
            archive_hash.update(data)
        result = dict(archive_sha256=archive_hash.hexdigest(), packing_reader_sha256=reader, archive_requires_efs=protection["efs_required"],
                      recipe_file_sha256=sha(blobs["recipe"]) if reference else None,
                      member_count=len(sections) - 1, comparison_status=original["kmon_process_context"]["status"],
                      **unread_digests(original, blobs), **verification)

        def write(stream, parts):
            for data in parts:
                check(stream.write(data) == len(data), "incomplete query archive write")
            stream.flush()
            verify_pending_file(files, stream, protection)
            return result
        if recovering:
            remaining = residual(pending, sections)
            result.update(retained_prefix_bytes=str(pending.tell()), appended_bytes=str(sum(map(len, remaining))))
            write(pending, remaining)
            seal_archive(pending, target, result["archive_sha256"])
            return result
        return publish_archive(target, files, protection, lambda out: write(out, sections), pending_prefix=PENDING)


def replay(args, files, program, workspace, protection):
    with held(files, local_path(args.archive), share_directory_writes=True) as archive:
        size = os.fstat(archive.fileno()).st_size
        check(HEADER.size < size <= MAXIMUM and file_hash(archive) == args.archive_sha256, "archive size or pin mismatch")
        archive.seek(0)
        efs, reader, entries, detailed = parse_header(archive.read(HEADER.size), args.retain_read_gap)
        check(HEADER.size + sum(n for n, _ in entries.values()) == size, "archive extent mismatch")
        check(protection["efs_required"] or not (efs or encrypted(files, archive)), "workspace would drop archive encryption")
        blobs, original, reference = read_inputs(args, files, protection, prefix=archive, entries=entries, detailed=detailed)
        verification = reproduce(files, program, workspace, protection, blobs, original, reference, args.retain_read_gap)
        if args.command == "discard-replay":
            cleared = discard_workspace(files, workspace, local_path(args.scratch), protection, blobs, reference)
            return dict(cleared, archive_sha256=args.archive_sha256, comparison_status=original["kmon_process_context"]["status"], **verification)
        observation = dict(historical_observation=original) if args.retain_read_gap else dict(observation=original)
        return dict(archive_sha256=args.archive_sha256, packing_reader_sha256=reader, archive_requires_efs=efs,
                    recipe_file_sha256=sha(blobs["recipe"]) if reference else None,
                    member_count=sum(data is not None for data in blobs.values()), **observation, **unread_digests(original, blobs), **verification)


def safe_sinks(argv):
    try:
        if not any(stream is not None and stat.S_ISREG(os.fstat(stream.fileno()).st_mode) for stream in (sys.stdout, sys.stderr)):
            return True
        paths = list(argv)
        for i, token in enumerate(argv):
            name, equals, value = token.partition("=")
            if name in ("--out", "--private-workspace") and (equals or i + 1 < len(argv)):
                path = local_path(value if equals else argv[i + 1])
                root = path.parent if name == "--out" else path
                paths.extend(str(root / control) for control in ("store.knprivacy", "store.knstorelock"))
            if name == "--scratch" and (equals or i + 1 < len(argv)):
                paths.extend(sink_inputs(WindowsFiles(), local_path(value if equals else argv[i + 1])))
        return outputs_safe(paths)
    except (OSError, ValueError):
        return False


def main(argv):
    if not safe_sinks(argv):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("pack", "recover", "replay", "discard-replay"):
        op = commands.add_parser(name, allow_abbrev=False)
        op.add_argument("--debugger", required=True, help="installed offline KnLiveDbg executable")
        op.add_argument("--debugger-sha256", required=True)
        op.add_argument("--comparison-sha256", required=True, help="independent digest of the original native stdout")
        op.add_argument("--recipe-sha256", help="independent digest of the complete recipe file, including its wrapper")
        op.add_argument("--retain-read-gap", choices=GAP_ROLES[1:],
                        help="retain one original zero-byte failure and require identical native output outside its input receipt")
        for role in KMON_PINS:
            op.add_argument("--" + role + "-sha256", help="independent physical digest if the native reader skipped the " + role + " bytes")
        if name in ("replay", "discard-replay"):
            op.add_argument("--archive", required=True)
            op.add_argument("--archive-sha256", required=True)
            op.add_argument("--private-workspace", required=True, help="initialized private store for replay copies")
            if name == "discard-replay":
                op.add_argument("--scratch", required=True, help="one stopped replay directory in that private store")
        else:
            op.add_argument("--out", required=True, help="new archive directly inside an initialized private store")
            for role in LIMITS:
                op.add_argument("--" + role, required=name == "pack" and role in ("source", "comparison"),
                                help="original " + role + " file")
        if name == "recover":
            op.add_argument("--pending", required=True)
            op.add_argument("--pending-sha256", required=True)
            op.add_argument("--packing-reader-sha256", help="publishing reader digest if different from the replay reader")
    args = parser.parse_args(argv)
    report = dict(schema="kn.kmon_query_archive.v1", operation=args.command, status="rejected")
    try:
        for name in ("debugger_sha256", "comparison_sha256", "recipe_sha256", "archive_sha256", "pending_sha256",
                     "packing_reader_sha256", *(role + "_sha256" for role in KMON_PINS)):
            pin = getattr(args, name, None)
            if pin is not None:
                setattr(args, name, digest(pin.lower()))
        check(os.name == "nt", "native replay requires Windows")
        program = local_path(args.debugger)
        reading = args.command in ("replay", "discard-replay")
        workspace = local_path(args.private_workspace) if reading else local_path(args.out).parent
        files = WindowsFiles()
        with ExitStack() as stack:
            exe = stack.enter_context(held(files, program))
            check(0 < os.fstat(exe.fileno()).st_size <= 256 * MIB, "debugger exceeds the reader size limit")
            check(file_hash(exe) == args.debugger_sha256, "debugger pin mismatch")
            files.parents(stack, workspace.parent, set())
            stack.enter_context(files.hold(workspace, directory=True))
            stack.enter_context(held(files, workspace / "store.knprivacy", share_directory_writes=True))
            private = native_result(program, "privacy", workspace)
            check(private.returncode == 0, "private store validation failed")
            protection = verified_protection(DECODE(private.stdout))
            action = replay if reading else seal_comparison
            report.update(action(args, files, program, workspace, protection))
        statuses = {"pack": "archived", "recover": "recovered", "replay": "reproduced", "discard-replay": "discarded"}
        if args.retain_read_gap:
            statuses.update(pack="archived_with_gap", recover="recovered_with_gap", replay="partially_reproduced")
        report.update(status=statuses[args.command],
                      comparison_sha256=args.comparison_sha256, debugger_sha256=args.debugger_sha256)
    except OutputCollision:
        return 2
    except NativeMismatch as error:
        report.update(error.details, reason=str(error), comparison_sha256=args.comparison_sha256, debugger_sha256=args.debugger_sha256)
    except (KeyError, TypeError, IndexError, struct.error, RecursionError, AttributeError, UnicodeError):
        report["reason"] = "invalid comparison or archive structure"
    except OSError as error:
        report["reason"] = "archive I/O or native reader unavailable"
        if getattr(error, "winerror", None) is not None:
            report["win32_error"] = error.winerror
    except subprocess.TimeoutExpired:
        report["reason"] = "native reader timed out"
    except ValueError as error:
        report["reason"] = str(error)
    if not safe_sinks(argv):
        return 2
    code = write_result(encoded(report))
    return code or int(report["status"] == "rejected")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
