"""Pin image claims and complete acquisition reports through private case publication."""
from collections import Counter
import os
import stat

from direct_image_replay import MAX_CAPTURE, MAX_REFERENCE, PUBLICATION, RECIPES, check_original, identity
from etl_reader_process import file_hash
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import digest, local_path
from store_recovery import decode
from windows_private_archive import encrypted, native_result, verify_single_stream


MAX_IMAGES = 64
OUTCOMES = ("recorded", "interrupted", "failed")
INITIALIZATION = ("ready", "open_failed", "address_shape_unsupported", "duplicate_failed",
                  "target_identity_unavailable", "target_generation_mismatch", "collector_identity_unavailable")


def facts(data):
    schema, recipe, reference = identity(decode(data))
    return dict(case_image_schema=schema, case_image_recipe_sha256=recipe,
                case_image_reference_sha256=reference,
                case_image_claim_status="reproduced" if schema == PUBLICATION else "not_recorded")


def direct_descriptor(row, number):
    schema = row["case_image_schema"]
    claim = "reproduced" if schema == PUBLICATION else "not_recorded"
    policy = row["case_image_policy_sha256"]
    check((schema in RECIPES or schema == PUBLICATION) and row["case_image_claim_status"] == claim and
          (number is None or row["case_image_collection_id"] == str(number)), "invalid_case_image_record")
    for key, limit in (("case_image_file_bytes", MAX_CAPTURE), ("case_image_reference_bytes", MAX_REFERENCE)):
        check(type(row[key]) is int and 0 < row[key] <= limit, "invalid_case_image_size")
    identifier = {} if number is None else dict(case_image_collection_id=str(number))
    return dict(**identifier, case_image_schema=schema,
                case_image_file_sha256=digest(row["case_image_file_sha256"]),
                case_image_file_bytes=row["case_image_file_bytes"],
                case_image_recipe_sha256=digest(row["case_image_recipe_sha256"]),
                case_image_reference_sha256=digest(row["case_image_reference_sha256"]),
                case_image_reference_bytes=row["case_image_reference_bytes"],
                case_image_policy_sha256=None if policy is None else digest(policy),
                case_image_claim_status=claim, case_image_replay_sha256=digest(row["case_image_replay_sha256"]))


def is_acquisition(row):
    return "case_acquisition_sha256" in row


def report_facts(report):
    status = report["status"]
    receipt = report["source_initialization"]
    check(report["schema"] == "kn.image_capture.v3" and receipt["schema"] == "kn.process_image_source.v1" and
          status in OUTCOMES and report["original_claim_recorded"] is (status != "failed") and
          type(report["open_status"]) is int and 0 <= report["open_status"] < 2**32, "invalid_case_acquisition")
    result = dict(case_acquisition_status=status, case_acquisition_initialization=receipt["status"],
                  case_acquisition_open_status=report["open_status"])
    identifiers = report["recipe_sha256"], report["reference_sha256"]
    if status == "failed":
        check(identifiers == ("", ""), "case_acquisition_unexpected_claim")
        return result, None
    return result, tuple(map(digest, identifiers))


def check_pair(expected, claim):
    actual = None if claim is None else (claim["case_image_recipe_sha256"], claim["case_image_reference_sha256"])
    check(expected == actual, "case_acquisition_binding_changed")


def descriptor(row, number):
    if not is_acquisition(row):
        return direct_descriptor(row, number)
    size = row["case_acquisition_bytes"]
    policy = row["case_acquisition_policy_sha256"]
    status = row["case_acquisition_status"]
    source = row["case_acquisition_initialization"]
    opened = row["case_acquisition_open_status"]
    claim = row["case_acquisition_claim"]
    check(row["case_image_collection_id"] == str(number) and type(size) is int and 0 < size <= MAX_CAPTURE and
          status in OUTCOMES and (claim is None) == (status == "failed") and
          type(opened) is int and 0 <= opened < 2**32 and source in INITIALIZATION, "invalid_case_acquisition")
    if claim is not None:
        claim = direct_descriptor(claim, None)
        check(claim["case_image_schema"] == PUBLICATION and source == "ready", "case_acquisition_claim_required")
    return dict(case_image_collection_id=str(number), case_acquisition_sha256=digest(row["case_acquisition_sha256"]),
                case_acquisition_bytes=size, case_acquisition_policy_sha256=None if policy is None else digest(policy),
                case_acquisition_status=status, case_acquisition_initialization=source, case_acquisition_open_status=opened,
                case_acquisition_replay_sha256=digest(row["case_acquisition_replay_sha256"]), case_acquisition_claim=claim)


def claim_record(row):
    return row.get("case_acquisition_claim", row)


def replay_source(reader, path, row, companion=None, original=None):
    pin = row["case_acquisition_sha256"]
    args = [companion] if companion is not None else []
    result = native_result(reader.program, "replay-image-source", path, pin, *args, timeout=reader.budget())
    reader.budget()
    check(result.returncode == 0, "case_acquisition_replay_failed")
    report = decode(result.stdout)
    check(report["schema"] == "kn.image_source_replay.v1" and report["status"] == "replayed" and
          report["report_sha256"] == pin and report["capture_status"] == row["case_acquisition_status"] and
          report["source_initialization"]["status"] == row["case_acquisition_initialization"] and
          report["original_claim_matched"] is (claim_record(row) is not None) and
          report["collector_authenticated"] is False and report["execution_observed"] is False,
          "case_acquisition_replay_mismatch")
    if original is not None:
        check(encoded(report["source_initialization"]) == encoded(original["source_initialization"]),
              "case_acquisition_receipt_changed")
    return sha(result.stdout)


def coverage(rows):
    sources = [r for r in rows if is_acquisition(r)]
    if not sources:
        return {}
    distinct = {r["case_acquisition_sha256"]: r for r in sources}

    def outcomes(records):
        counts = Counter(r["case_acquisition_status"] for r in records)
        return {key: counts[key] for key in OUTCOMES}

    return dict(case_acquisition_count=len(sources), case_acquisition_distinct=len(distinct),
                case_acquisition_claims=sum(claim_record(row) is not None for row in sources),
                case_acquisition_outcomes=outcomes(sources), case_acquisition_distinct_outcomes=outcomes(distinct.values()))


def replay(reader, path, record):
    result = native_result(reader.program, "replay-image", path, timeout=reader.budget())
    reader.budget()
    check(result.returncode == 0, "case_image_replay_failed")
    report = decode(result.stdout)
    check_original(report, record["case_image_schema"], record["case_image_recipe_sha256"],
                   record["case_image_reference_sha256"], "case_image_replay_mismatch")
    check(report["original_claim_replay"]["status"] == record["case_image_claim_status"], "case_image_replay_mismatch")
    return sha(result.stdout)


class ImageSources:
    """Lease every selected file through final confirmation, even when objects are shared."""

    def __init__(self, reader, files, stack, recipes, acquisitions, efs, policy):
        self.reader, self.files, self.efs = reader, files, efs
        self.leases, self.objects, self.records = [], {}, []
        self.policies = {}
        self.policy = policy
        directories = set()

        def protect(folder):
            files.parents(stack, folder, directories)
            if folder not in self.policies:
                self.policies[folder] = policy(folder)
            return self.policies[folder]

        def bind(path, expected, limit):
            files.parents(stack, path.parent, directories)
            stream = stack.enter_context(files.hold(path))
            size = os.fstat(stream.fileno()).st_size
            check(0 < size <= limit, "case_image_size")
            self.validate(stream, expected, size)
            self.leases.append((stream, expected, size))
            self.objects[expected] = stream
            return size

        def direct(path, pin, *, managed=False):
            if managed:
                check(path.parent.name.lower() == "image-captures", "case_image_capture_path")
                root = path.parent.parent
                recipe, blobs = path, root / "image-references"
            else:
                root = blobs = path
                recipe = path / "recipe.knverify"
            protection = protect(root)
            length = bind(recipe, pin, MAX_CAPTURE)
            row = facts(self.read(pin, length))
            ref = row["case_image_reference_sha256"]
            size = bind(blobs / (ref + ".knblob"), ref, MAX_REFERENCE)
            return dict(**row, case_image_file_sha256=pin, case_image_file_bytes=length, case_image_reference_bytes=size,
                        case_image_replay_sha256=replay(reader, path, row), case_image_policy_sha256=protection)

        for folder, pin in recipes:
            row = direct(local_path(folder), digest(pin))
            self.records.append(dict(row, case_image_collection_id=str(len(self.records) + 1)))

        for selection in acquisitions:
            path, pin = local_path(selection[0]), digest(selection[1])
            root = path.parent
            if root.name.lower() == "image-captures":
                root = root.parent
            protection = protect(root)
            size = bind(path, pin, MAX_CAPTURE)
            original = decode(self.read(pin, size))
            summary, identifiers = report_facts(original)
            published = summary["case_acquisition_status"] != "failed"
            check(published == (len(selection) == 4), "case_acquisition_claim_count")
            case = claim = None
            if published:
                case = local_path(selection[2])
                claim = direct(case, digest(selection[3]), managed=case.suffix.lower() == ".kncapture")
                check(claim["case_image_schema"] == PUBLICATION, "case_acquisition_claim_required")
            check_pair(identifiers, claim)
            row = dict(**summary, case_image_collection_id=str(len(self.records) + 1), case_acquisition_claim=claim,
                       case_acquisition_sha256=pin, case_acquisition_bytes=size, case_acquisition_policy_sha256=protection)
            row["case_acquisition_replay_sha256"] = replay_source(reader, path, row, case, original)
            self.records.append(row)

    def validate(self, stream, expected, size):
        self.reader.budget()
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_size == size, "case_image_size")
        check(self.efs or not encrypted(self.files, stream), "encryption_required")
        verify_single_stream(self.files, stream, size)
        check(file_hash(stream) == expected, "case_image_pin_mismatch")

    def confirm(self):
        for folder, pin in self.policies.items():
            check(self.policy(folder) == pin, "case_source_changed")
        for lease in self.leases:
            self.validate(*lease)

    def read(self, key, size):
        stream = self.objects[key]
        stream.seek(0)
        data = stream.read(size + 1)
        check(len(data) == size and sha(data) == key, "case_image_changed")
        return data


def members(record):
    parts = []
    if is_acquisition(record):
        parts.append((record["case_acquisition_sha256"], record["case_acquisition_bytes"]))
    claim = claim_record(record)
    if claim:
        parts.extend(((claim["case_image_file_sha256"], claim["case_image_file_bytes"]),
                      (claim["case_image_reference_sha256"], claim["case_image_reference_bytes"])))
    return parts
