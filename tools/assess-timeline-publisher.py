"""Compare one archived image-load reference with an offline, independently pinned TUF release."""
import argparse
from contextlib import ExitStack
import hashlib
import os
import re
import struct
import subprocess
import sys

from etl_reader_process import WindowsFiles, file_hash
from image_approval_policy import DECODE
from owned_module_benchmark import encoded, sha
import publisher_history
import timeline_deployment
import timeline_windows_signature
from retained_corpus import OutputCollision, visit_original
from saved_etl_comparison import digest, local_path, outputs_safe, write_result
from windows_private_archive import held


SCHEMA = "kn.timeline_publisher_assessment.v1"
HEADER = struct.Struct("<8sQ6I64s")
REFERENCE_LIMIT = 64 << 20
PACKAGE_LIMIT = HEADER.size + (1 << 20) + 12288 + 4096 + REFERENCE_LIMIT + 8192


class Rejected(ValueError):
    """A stable reason for rejecting a package or reader before making a claim."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def guarded_paths(argv):
    # Protect implicit store markers even if a misspelled flag, help or a displaced
    # operand prevents normal argument parsing. Do not open any case contents here.
    paths = []
    for index, arg in enumerate(argv):
        inline = arg.startswith("-") and "=" in arg
        if inline:
            option, value = arg.split("=", 1)
        else:
            option = argv[index - 1] if index else ""
            value = arg
        try:
            path = local_path(value)
        except ValueError:
            # Only ignore a relative publisher name that cannot resolve as a local input.
            # Extended paths, ADS and existing DOS aliases still reach the fail-closed output guard.
            if option == "--deployment-scope" and timeline_deployment.valid_scope(value) and not value.endswith("."):
                continue  # A reserved DOS device name can still identify an operator's deployment group.
            logical = option in ("--target", "--deployment-target") and not value.startswith("/") and ":" not in value and "\\" not in value
            if not logical or os.path.lexists(value):
                paths.append(arg)
        else:
            paths.extend((str(path), str(path.parent / "store.knprivacy")))
    return paths


def replay(program, path, pin):
    try:
        proc = subprocess.run([str(program), "--offline", "!timeline", "replay-mapped-from", str(path), pin],
                              executable=program, cwd=program.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=120, creationflags=subprocess.CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired:
        raise Rejected("native_replay_timed_out") from None
    require(0 < len(proc.stdout) <= (64 << 10), "native_replay_unavailable")
    report = DECODE(proc.stdout)
    require(report.get("schema") == "kn.timeline_image_archive.v1", "unsupported_native_report")
    if proc.returncode == 1 and report.get("status") == "rejected":
        reason = report.get("reason")
        raise Rejected("native_" + reason if isinstance(reason, str) and re.fullmatch("[a-z_]{1,64}", reason)
                       else "native_replay_rejected")
    require(proc.returncode == 0 and report.get("status") == "replayed" and report.get("package_sha256") == pin and
            report.get("included_events") == 1 and report.get("source_timeline_membership") == "locally_attested_at_pack",
            "native_replay_unverified")
    return report


def retained_member(stream, package):
    observation = package["observation"]
    ref = observation["reference_stream"]
    edge = observation["edge"]
    evidence = edge["evidence"]
    require(observation["schema"] == "kn.timeline_image_backing_replay.v1" and observation["status"] == "bound" and
            edge["kind"] == "mapped_from" and evidence["scope"] == "image_load_callback" and
            ref["retention_verified"] is True and ref["reference_trust"] == "R-retained" and
            ref["supplied_bytes_match"] is True, "native_retention_unverified")
    stream.seek(0)
    magic, line, efs, row, receipt, policy, length, reserved, timeline = HEADER.unpack(stream.read(HEADER.size))
    offset = HEADER.size + row + receipt + policy
    tail = os.fstat(stream.fileno()).st_size - offset - length
    require(magic == b"KNTLIMG1" and reserved == 0 and efs in (0, 1) and bool(efs) is package["package_requires_efs"] and
            0 < line == observation["line"] and timeline == digest(observation["archive_sha256"]).encode("ascii") and
            0 < row <= 1 << 20 and 0 < receipt <= 12288 and 0 < policy <= 4096 and
            0 < length <= REFERENCE_LIMIT and str(length) == ref["supplied_bytes"] and 0 < tail <= 8192,
            "reference_extent_unverified")
    pin = digest(ref["supplied_sha256"])
    sha512 = hashlib.sha512()
    visit_original(stream, pin, (offset, length), sha512.update)
    same_edge = ref["edge"]
    if ref["status"] == "same_stream":
        require(ref["recorded_comparison"] == "same_stream" and isinstance(same_edge, dict) and
                same_edge.get("kind") == "mapped_from" and same_edge.get("scope") == "compared_file_stream" and
                same_edge.get("from") == edge["from"] and
                same_edge.get("to") == "stream-reference:" + pin + ":" + digest(evidence["original_event_sha256"]),
                "native_stream_edge_unverified")
    else:
        require(same_edge is None, "native_stream_edge_unverified")
    facts = dict(timeline_sha256=observation["archive_sha256"], line=line, receipt_sha256=digest(observation["receipt_sha256"]),
                 original_event_sha256=digest(evidence["original_event_sha256"]), event_filetime=evidence["timestamp_filetime"],
                 capture_store_policy_sha256=digest(evidence["stream_comparison"]["retention"]["policy_sha256"]),
                 current_store_policy_sha256=digest(package["current_store_policy_sha256"]),
                 stream_status=ref["status"], reference_bytes=length, reference_sha256=pin, reference_sha512=sha512.hexdigest())
    return facts, (offset, length), same_edge


def assess(args, stack, *, windows=False):
    if windows:
        program, archive = map(local_path, (args.debugger, args.archive))
    else:
        try:
            import publisher_truth as publisher
        except (ImportError, ValueError):
            raise Rejected("publisher_verifier_unavailable") from None
        program, archive, envelope = map(local_path, (args.debugger, args.archive, args.publisher_reference))
    require(program.suffix.lower() == ".exe" and archive.suffix.lower() == ".kntimeline", "invalid_input_name")
    reader_pin, case_pin = map(digest, (args.debugger_sha256, args.package_sha256))
    if not windows:
        metadata_pin, root_pin = map(digest, (args.publisher_reference_sha256, args.trusted_root_sha256))
        target = publisher.target_name(args.target)
        instant = publisher.verification_time(args.verification_time)
        floor = publisher.root_version_floor(args.minimum_root_version)
        checkpoint = digest(args.previous_checkpoint_sha256) if args.previous_checkpoint_sha256 is not None else None
    files = WindowsFiles()

    def lease(path):
        return stack.enter_context(held(files, path, share_directory_writes=True))

    reader = lease(program)
    case = lease(archive)
    marker = lease(archive.parent / "store.knprivacy")
    reader_stat, case_stat, marker_stat = (os.fstat(f.fileno()) for f in (reader, case, marker))
    require(len({(s.st_dev, s.st_ino) for s in (reader_stat, case_stat, marker_stat)}) == 3, "input_roles_alias")
    require(0 < reader_stat.st_size <= 256 << 20 and file_hash(reader) == reader_pin, "debugger_pin_mismatch")
    require(HEADER.size < case_stat.st_size <= PACKAGE_LIMIT, "invalid_package_size")
    # Native replay authenticates the private store and both Windows statements before Python reads any case bytes.
    native = replay(program, archive, case_pin)
    require(file_hash(case) == case_pin, "held_package_pin_mismatch")
    facts, extent, stream_edge = retained_member(case, native)
    if windows:
        return timeline_windows_signature.assess(args, reader_pin, case_pin, case, marker, facts, extent, stream_edge)
    result = dict(schema=SCHEMA, status="unresolved", reference_trust="R-retained", debugger_sha256=reader_pin,
                  package_sha256=case_pin, publisher_reference_sha256=metadata_pin, trusted_root_sha256=root_pin,
                  verification_time=args.verification_time, target_path=target, minimum_root_version=floor,
                  previous_checkpoint_sha256=checkpoint, observation=facts, signed_target_stream_edge=None)

    def verify_target(path, *, envelope_pin, anchor, name, at, minimum, previous):
        try:
            metadata = lease(path)
            metadata_stat = os.fstat(metadata.fileno())
            require(not any(os.path.samestat(metadata_stat, other) for other in (reader_stat, case_stat, marker_stat)),
                    "publisher_input_roles_alias")
            length = metadata_stat.st_size
            require(0 < length <= publisher_history.MAX_REFERENCE, "invalid_publisher_reference_size")
            raw = metadata.read(length)
            require(len(raw) == length and sha(raw) == envelope_pin, "publisher_reference_pin_mismatch")
        except Rejected as exc:
            return "unknown", dict(reason=str(exc)), None
        except OutputCollision:
            raise
        except (OSError, ValueError):
            return "unknown", dict(reason="publisher_reference_unavailable"), None
        targets, proof = publisher.check_reference(raw, DECODE, anchor, at, minimum, previous)
        if proof["status"] != "verified":
            return "unknown", dict(publisher_proof=proof, reason=proof["status"]), None
        pin = facts["reference_sha256"]
        comparison, selected = publisher.compare_target_with_metadata((name, extent[1], False), pin, extent, targets,
                                                                     case, {pin: facts["reference_sha512"]})
        verdict, reason, descriptor = comparison
        return verdict, dict(publisher_proof=proof, reason=reason, target_comparison=descriptor), selected

    verdict, details, _ = verify_target(envelope, envelope_pin=metadata_pin, anchor=root_pin, name=target, at=instant,
                                        minimum=floor, previous=checkpoint)
    result.update(details)
    if verdict == "positive":
        result.update(status="matched", reference_trust="R-approved", signed_target_stream_edge=stream_edge)
    elif verdict == "negative":
        result["status"] = "different"
    if args.deployment_reference is not None:
        return timeline_deployment.assess(args, publisher, result, verify_target)
    return result, int(verdict == "unknown")


def main(argv):
    paths = guarded_paths(argv)
    if not outputs_safe(paths):
        return 2
    windows = bool(argv and argv[0] == "windows-signature")
    if windows:
        parser = argparse.ArgumentParser(prog=os.path.basename(__file__) + " windows-signature",
                                         description=timeline_windows_signature.__doc__, allow_abbrev=False)
    else:
        parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                         epilog="For Windows PE signing evidence, use windows-signature --help.")
    for flag, help_text in (
            ("--debugger", "installed Windows KnLiveDbg executable"), ("--debugger-sha256", "trusted executable SHA-256"),
            ("--archive", "single image-load .kntimeline in a private store"), ("--package-sha256", "retained archive SHA-256")):
        parser.add_argument(flag, required=True, help=help_text)
    if windows:
        args = timeline_windows_signature.arguments(parser, argv[1:])
        schema = timeline_windows_signature.SCHEMA
    else:
        for flag, help_text in (
                ("--publisher-reference", "offline TUF reference envelope or publisher history"),
                ("--publisher-reference-sha256", "retained envelope or history SHA-256"),
                ("--trusted-root-sha256", "independently obtained publisher trust anchor SHA-256"),
                ("--target", "exact publisher target path"), ("--verification-time", "metadata evaluation UTC, YYYYMMDDTHHMMSSZ")):
            parser.add_argument(flag, required=True, help=help_text)
        parser.add_argument("--minimum-root-version", help="lowest accepted terminal publisher root version")
        parser.add_argument("--previous-checkpoint-sha256", help="previous publisher history checkpoint retained independently")
        timeline_deployment.add_arguments(parser)
        args = parser.parse_args(argv)
        schema = timeline_deployment.SCHEMA if timeline_deployment.requested(args, parser) else SCHEMA
    with ExitStack() as stack:
        try:
            result, code = assess(args, stack, windows=windows)
        except OutputCollision:
            return 2
        except Rejected as exc:
            result, code = dict(schema=schema, status="rejected", reason=str(exc)), 1
        except (ValueError, OSError, KeyError, TypeError, AttributeError, struct.error):
            result, code = dict(schema=schema, status="rejected", reason="invalid_or_unavailable_input"), 1
        return (write_result(encoded(result)) or code) if outputs_safe(paths) else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
