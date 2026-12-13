"""Pinned direct-image inputs and original-policy replay for version 2 case packages."""
import os
import stat

from etl_reader_process import file_hash
from owned_module_benchmark import check, sha
from saved_etl_comparison import digest
from store_recovery import decode
from windows_private_archive import encrypted, native_result, verify_single_stream


MAX_IMAGES = 64
MAX_CAPTURE = 4 << 20
MAX_REFERENCE = 64 << 20
PUBLICATION = "kn.image_claim_publication.v1"
RECIPES = ("kn.image_recipe.v1", "kn.image_recipe.v2", "kn.image_recipe.v3")


def facts(data):
    # The pinned reader validates the native canonical spelling, read set
    # and policy. Resolve only the hash-named dependency from this document.
    document = decode(data)
    wrapped = document["schema"] == PUBLICATION
    recipe = document["payload"]["recipe"] if wrapped else document
    check(recipe["schema"] in RECIPES, "unknown_case_recipe")
    return dict(case_image_schema=document["schema"], case_image_recipe_sha256=digest(recipe["recipe_sha256"]),
                case_image_reference_sha256=digest(recipe["payload"]["reference_sha256"]),
                case_image_claim_status="reproduced" if wrapped else "not_recorded")


def descriptor(row, number):
    schema = row["case_image_schema"]
    claim = "reproduced" if schema == PUBLICATION else "not_recorded"
    policy = row["case_image_policy_sha256"]
    check((schema in RECIPES or schema == PUBLICATION) and row["case_image_claim_status"] == claim and
          row["case_image_collection_id"] == str(number), "invalid_case_image_record")
    for key, limit in (("case_image_file_bytes", MAX_CAPTURE), ("case_image_reference_bytes", MAX_REFERENCE)):
        check(type(row[key]) is int and 0 < row[key] <= limit, "invalid_case_image_size")
    return dict(case_image_collection_id=str(number), case_image_schema=schema,
                case_image_file_sha256=digest(row["case_image_file_sha256"]),
                case_image_file_bytes=row["case_image_file_bytes"],
                case_image_recipe_sha256=digest(row["case_image_recipe_sha256"]),
                case_image_reference_sha256=digest(row["case_image_reference_sha256"]),
                case_image_reference_bytes=row["case_image_reference_bytes"],
                case_image_policy_sha256=None if policy is None else digest(policy),
                case_image_claim_status=claim, case_image_replay_sha256=digest(row["case_image_replay_sha256"]))


def replay(reader, path, record):
    result = native_result(reader.program, "replay-image", path, timeout=reader.budget())
    reader.budget()
    check(result.returncode == 0, "case_image_replay_failed")
    report = decode(result.stdout)
    original = report["original_claim_replay"]
    recorded = record["case_image_schema"] == PUBLICATION
    check(report["schema"] == "kn.image_replay.v1" and report["status"] == "replayed" and
          report["mode"] == "original_policy" and report["execution_observed"] is False and
          report["collector_authenticated"] is False and report["recorded_result"] == report["result"] and
          report["recipe_sha256"] == report["proof"]["recipe_sha256"] == record["case_image_recipe_sha256"] and
          original["status"] == record["case_image_claim_status"] and
          original["original_claim_policy_reproduced"] is recorded and
          original["assessment_matches_current_report"] is recorded, "case_image_replay_mismatch")
    return sha(result.stdout)


class ImageSources:
    """Lease every selected file through final confirmation, even when objects are shared."""

    def __init__(self, reader, files, stack, selections, efs):
        self.reader, self.files, self.efs = reader, files, efs
        self.leases, self.objects, self.records = [], {}, []

        def bind(path, expected, limit):
            stream = stack.enter_context(files.hold(path))
            size = os.fstat(stream.fileno()).st_size
            check(0 < size <= limit, "case_image_size")
            self.validate(stream, expected, size)
            self.leases.append((stream, expected, size))
            self.objects[expected] = stream
            return size

        for number, (folder, pin) in enumerate(selections, 1):
            length = bind(folder / "recipe.knverify", pin, MAX_CAPTURE)
            row = facts(self.read(pin, length))
            ref = row["case_image_reference_sha256"]
            size = bind(folder / (ref + ".knblob"), ref, MAX_REFERENCE)
            self.records.append(dict(**row, case_image_collection_id=str(number), case_image_file_sha256=pin,
                                     case_image_file_bytes=length, case_image_reference_bytes=size,
                                     case_image_replay_sha256=replay(reader, folder, row)))

    def validate(self, stream, expected, size):
        self.reader.budget()
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_size == size, "case_image_size")
        check(self.efs or not encrypted(self.files, stream), "encryption_required")
        verify_single_stream(self.files, stream, size)
        check(file_hash(stream) == expected, "case_image_pin_mismatch")

    def confirm(self):
        for lease in self.leases:
            self.validate(*lease)

    def read(self, key, size):
        stream = self.objects[key]
        stream.seek(0)
        data = stream.read(size + 1)
        check(len(data) == size and sha(data) == key, "case_image_changed")
        return data


def members(record):
    return ((record["case_image_file_sha256"], record["case_image_file_bytes"]),
            (record["case_image_reference_sha256"], record["case_image_reference_bytes"]))
