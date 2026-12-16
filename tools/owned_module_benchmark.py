"""Private, offline evidence for the two owned Windows module-observation workloads."""
from collections import Counter, deque
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tempfile
import zipfile


MIB = 1024 * 1024
MANIFEST = "owned-module-manifest.json"
WORLDS = ("fixed", "changing")
PAIRED_SCHEMA = "kn.owned_module_benchmark.v2"
STUDY_SCHEMA = "kn.owned_module_benchmark.v3"
STEADY_SCHEMA = "kn.owned_module_benchmark.v4"
RECOVERY_SCHEMA = "kn.owned_module_benchmark.v5"
ENTRY_SCHEMA = "kn.owned_module_benchmark.v6"
IMAGE_SCHEMA = "kn.owned_module_benchmark.v7"
BURST_SCHEMA = "kn.owned_module_benchmark.v8"
PIPELINE_SCHEMA = "kn.owned_module_benchmark.v9"
ADMISSION_SCHEMA = "kn.owned_module_benchmark.v10"
REMOVAL_SCHEMA = "kn.owned_module_benchmark.v11"
IO_FIELDS = ("read_operations", "write_operations", "other_operations", "read_bytes", "written_bytes", "other_bytes")
COST_COUNTERS = ("user_100ns", "kernel_100ns", *IO_FIELDS)
COST_METRICS = ("roundtrip_ns", "native_service_ns", *COST_COUNTERS, "working_set_change_bytes")
LIMITS = {MANIFEST: 64 * 1024, "truth.json": 2 * MIB, "fixed.jsonl": 4 * MIB, "changing.jsonl": 4 * MIB,
          "collector.bin": 32 * MIB, "target.bin": 32 * MIB, "controller.py": MIB}
MAX_PACKAGE = sum(LIMITS.values()) + 64 * 1024
UNAVAILABLE = {"identity_unavailable", "generation_changed", "access_denied", "unsupported", "cancelled"}
ERRORS = {"fault", "incomplete", "invalid_clock"}
SOURCE_RESULTS = UNAVAILABLE | ERRORS | {"observed"}


class PackagePinMismatch(ValueError):
    pass


def check(ok, message):
    if not ok:
        raise ValueError(message)


def safe_outputs(args, *, directories=(), snapshots=()):
    """Protect explicit paths and implicit campaign inputs before even writing usage."""
    try:
        sinks = [os.fstat(s.fileno()) for s in (sys.stdout, sys.stderr) if s is not None]
        sinks = [s for s in sinks if stat.S_ISREG(s.st_mode)]
        if not sinks:
            return True

        def aliases(path):
            try:
                item = os.stat(path)
            except (FileNotFoundError, NotADirectoryError):
                return False
            return any(os.path.samestat(s, item) for s in sinks)

        roots = set()
        for i, arg in enumerate(args):
            option, sep, value = arg.partition("=")
            if not arg.startswith("--"):
                if aliases(arg):
                    return False
                continue
            if sep and value and aliases(value):
                return False
            if not sep:
                value = args[i+1] if i+1 < len(args) else ""
            if value and any(name.startswith(option) for name in directories):
                roots.add(Path(value))
            if value and any(name.startswith(option) for name in snapshots):
                roots.add(Path(value).parent)
        suffixes = (".knbench", ".knruns", ".kncampaign", ".kncampaign-wal", ".kncampaign-shm", ".kncampaign-journal")
        for root in roots:
            try:
                with os.scandir(root) as entries:
                    if any(e.name.lower().endswith(suffixes) and aliases(e.path) for e in entries):
                        return False
            except (FileNotFoundError, NotADirectoryError):
                continue
        return True
    except (ValueError, OSError):
        return False


def fields(value, names, where):
    check(type(value) is dict and value.keys() == set(names.split()), "invalid fields in " + where)


def uint(value, hi=(1 << 64) - 1):
    check(type(value) is int and 0 <= value <= hi, "invalid unsigned integer")
    return value


def decimal(value):
    check(isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value), "invalid decimal integer")
    return uint(int(value))


def identity(value, *, nullable=False):
    check(type(value) is list and len(value) == 2, "invalid process identity")
    pid, generation = uint(value[0], 0xffffffff), decimal(value[1])
    check((pid > 4 and generation > 0) or (nullable and pid == generation == 0), "unbound process identity")
    return pid, value[1]


def identities(values, limit):
    check(type(values) is list and len(values) <= limit, "invalid identity list")
    keys = [identity(v) for v in values]
    check(len(keys) == len(set(keys)), "duplicate identity in one census or selection")
    return keys


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def publish_new(destination, write):
    """Seal in the destination directory and publish without replacing an existing file."""
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".knbench-", suffix=".tmp", delete=False) as out:
            temp = Path(out.name)
            write(out)
            out.flush()
            os.fsync(out.fileno())
            out.seek(0)
            pin = hashlib.file_digest(out, "sha256").hexdigest()
        if os.name == "nt":
            os.rename(temp, destination)  # Windows fails if the destination exists.
            temp = None
        else:
            os.link(temp, destination)
        return pin
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def write_bundle(destination, manifest, contents):
    check(set(contents) == LIMITS.keys() - {MANIFEST}, "incomplete acquisition inputs")
    manifest = dict(manifest, artifacts={name: sha(data) for name, data in contents.items()})
    contents = {MANIFEST: encoded(manifest), **contents}
    check(all(0 < len(data) <= LIMITS[name] for name, data in contents.items()), "artifact exceeds format bounds")
    def write(out):
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as archive:
            for name in LIMITS:
                archive.writestr(name, contents[name])
    return publish_new(destination, write)


def stored_directory(stream, minimum, maximum):
    # ZipFile eagerly materializes the central directory. Admit only the bounded ZIP32 layout written here.
    length = stream.seek(0, 2)
    check(length >= 42, "truncated package directory")
    stream.seek(-42, 2)
    check(stream.read(4) != b"PK\x06\x07", "unexpected ZIP64 locator")
    stream.seek(-22, 2)
    sig, disk, directory_disk, entries, total, size, offset, comment = struct.unpack("<4s4H2IH", stream.read(22))
    check(sig == b"PK\x05\x06" and disk == directory_disk == comment == 0 and minimum <= entries == total <= maximum and
          0 < size <= 4096 and offset + size == length - 22, "invalid package directory")
    return offset, total


def stored_extent(stream, entry, cursor, offset):
    name = entry.filename.encode("ascii")
    end = cursor + 30 + len(name) + entry.file_size
    check(entry.orig_filename == entry.filename and entry.header_offset == cursor and not entry.extra and not entry.comment and
          end <= offset, "invalid local member extent")
    stream.seek(cursor)
    raw = stream.read(30)
    check(len(raw) == 30, "truncated local member header")
    sig, _, flags, method, _, _, crc, packed, length, namesize, extra = struct.unpack("<4s5H3I2H", raw)
    check(sig == b"PK\x03\x04" and flags == method == extra == 0 and packed == length == entry.file_size and
          crc == entry.CRC and namesize == len(name) and stream.read(namesize) == name, "inconsistent local member header")
    return end


def is_paired(manifest):
    return (manifest.get("schema") == PAIRED_SCHEMA or
            manifest.get("schema") == STUDY_SCHEMA and manifest.get("paired_costs") is True)


def steady_schedule(rounds, cadence):
    check(32 <= uint(rounds, 640) and rounds % 16 == 0, "steady rounds must be a multiple of 16 from 32 to 640")
    check(25 <= uint(cadence, 1000), "steady census spacing must be 25 to 1000 ms")
    return dict(startup="batch", cadence_ms=cadence, warmup_rounds=16, steady_rounds=rounds,
                burst=6, replace_every=16, replace_count=2)


def validate_steady(schedule):
    fields(schedule, "startup cadence_ms warmup_rounds steady_rounds burst replace_every replace_count", "steady schedule")
    expected = steady_schedule(schedule["steady_rounds"], schedule["cadence_ms"])
    check(all(type(schedule[k]) is type(v) and schedule[k] == v for k, v in expected.items()),
          "unrecognized steady schedule")
    return schedule["warmup_rounds"] + schedule["steady_rounds"]


def recovery_schedule(rounds, cadence, burst, every, first):
    check(32 <= uint(rounds, 208) and rounds % 16 == 0,
          "recovery phases require a multiple of 16 from 32 to 208")
    check(uint(burst) in (6, 12) and uint(every) in (8, 16) and first in WORLDS, "invalid recovery condition")
    return dict(steady_schedule(3*rounds, cadence), phase_rounds=rounds, burst=burst,
                replace_every=every, first_workload=first)


def validate_recovery(schedule):
    fields(schedule, "startup cadence_ms warmup_rounds steady_rounds burst replace_every replace_count "
           "phase_rounds first_workload", "recovery schedule")
    expected = recovery_schedule(schedule["phase_rounds"], schedule["cadence_ms"], schedule["burst"],
                                 schedule["replace_every"], schedule["first_workload"])
    check(all(type(schedule[k]) is type(v) and schedule[k] == v for k, v in expected.items()),
          "unrecognized recovery schedule")
    return expected["warmup_rounds"] + expected["steady_rounds"]


def image_fixture(mib):
    """A deterministic PE32+ reference used only as comparison data."""
    import struct
    check(uint(mib) in (4, 32), "unknown image size")
    size = mib * MIB
    header = bytearray(512)
    struct.pack_into("<H", header, 0, 0x5a4d)
    struct.pack_into("<I", header, 60, 128)
    struct.pack_into("<IHH", header, 128, 0x4550, 0x8664, 1)
    struct.pack_into("<H", header, 148, 240)
    struct.pack_into("<H", header, 152, 0x20b)
    struct.pack_into("<I", header, 168, 4096)
    struct.pack_into("<QII", header, 176, 0x180000000, 4096, 512)
    struct.pack_into("<II", header, 208, 4096 + size, 512)
    struct.pack_into("<I", header, 260, 16)
    struct.pack_into("<IIII", header, 400, size, 4096, size, 512)
    struct.pack_into("<I", header, 428, 0x60000000)
    return bytes(header) + bytes(range(256)) * (size // 256)

def image_schedule(rounds, cadence, mib, position, first):
    check(16 <= uint(rounds, 64) and rounds % 16 == 0, "image phases require 16..64 censuses in multiples of 16")
    check(25 <= uint(cadence, 125) and uint(mib) in (4, 32) and position in ("early", "late") and first in WORLDS,
          "invalid image comparison condition")
    return dict(startup="batch", cadence_ms=cadence, warmup_rounds=16, steady_rounds=3*rounds,
                image_rounds=rounds, image_mib=mib, position=position, first_workload=first)


def validate_image(schedule):
    fields(schedule, "startup cadence_ms warmup_rounds steady_rounds image_rounds image_mib position first_workload",
           "image schedule")
    expected = image_schedule(schedule["image_rounds"], schedule["cadence_ms"], schedule["image_mib"],
                              schedule["position"], schedule["first_workload"])
    check(all(type(schedule[k]) is type(v) and schedule[k] == v for k, v in expected.items()),
          "unrecognized image schedule")
    return expected["warmup_rounds"] + expected["steady_rounds"]


def entry_schedule(rounds, cadence, burst, first_entry, first_workload):
    check(16 <= uint(rounds, 112) and rounds % 16 == 0,
          "entry phases require a multiple of 16 from 16 to 112")
    check(25 <= uint(cadence, 1000) and uint(burst) in (6, 12) and
          first_entry in ("serial", "prepared") and first_workload in WORLDS, "invalid entry condition")
    order = ["serial", "prepared"] if first_entry == "serial" else ["prepared", "serial"]
    return dict(startup="batch", cadence_ms=cadence, warmup_rounds=16, steady_rounds=5*rounds,
                entry_rounds=rounds, burst=burst, entry_order=order, first_workload=first_workload)


def validate_entry(schedule):
    fields(schedule, "startup cadence_ms warmup_rounds steady_rounds entry_rounds burst entry_order first_workload",
           "entry schedule")
    order = schedule["entry_order"]
    check(type(order) is list and len(order) == 2, "missing entry order")
    expected = entry_schedule(schedule["entry_rounds"], schedule["cadence_ms"], schedule["burst"],
                              order[0], schedule["first_workload"])
    check(all(type(schedule[k]) is type(v) and schedule[k] == v for k, v in expected.items()),
          "unrecognized entry schedule")
    return expected["warmup_rounds"] + expected["steady_rounds"]


def burst_schedule(rounds, cadence, burst, mib, first_entry, first_workload):
    check(16 <= uint(rounds, 64) and rounds % 16 == 0, "burst phases require 16..64 censuses in multiples of 16")
    check(25 <= uint(cadence, 125) and uint(burst) in (12, 24) and uint(mib) in (4, 32) and
          first_entry in ("with_image", "without_image") and first_workload in WORLDS, "invalid burst condition")
    order = ["with_image", "without_image"]
    if first_entry != order[0]:
        order.reverse()
    return dict(startup="batch", cadence_ms=cadence, warmup_rounds=16, steady_rounds=5*rounds,
                burst_rounds=rounds, burst=burst, image_mib=mib, entry_order=order, first_workload=first_workload)


def validate_burst(schedule):
    fields(schedule, "startup cadence_ms warmup_rounds steady_rounds burst_rounds burst image_mib entry_order first_workload",
           "burst schedule")
    order = schedule["entry_order"]
    check(type(order) is list and len(order) == 2, "missing burst order")
    expected = burst_schedule(schedule["burst_rounds"], schedule["cadence_ms"], schedule["burst"],
                              schedule["image_mib"], order[0], schedule["first_workload"])
    check(all(type(schedule[k]) is type(v) and schedule[k] == v for k, v in expected.items()),
          "unrecognized burst schedule")
    return expected["warmup_rounds"] + expected["steady_rounds"]


def pipeline_schedule(rounds, cadence, burst, mib, first_entry, first_workload):
    check(16 <= uint(rounds, 48) and rounds % 16 == 0, "pipeline phases require 16, 32 or 48 censuses")
    check(25 <= uint(cadence, 125) and uint(burst) in (12, 24) and uint(mib) in (4, 32) and
          first_entry in ("blocking", "concurrent") and first_workload in WORLDS, "invalid pipeline condition")
    order = ["blocking", "concurrent"]
    if first_entry != order[0]:
        order.reverse()
    return dict(startup="batch", cadence_ms=cadence, warmup_rounds=16, steady_rounds=5*rounds,
                pipeline_rounds=rounds, burst=burst, image_mib=mib, entry_order=order, first_workload=first_workload,
                max_preparation_censuses=256)


def validate_pipeline(schedule):
    fields(schedule, "startup cadence_ms warmup_rounds steady_rounds pipeline_rounds burst image_mib "
           "entry_order first_workload max_preparation_censuses", "pipeline schedule")
    order = schedule["entry_order"]
    check(type(order) is list and len(order) == 2, "missing pipeline order")
    expected = pipeline_schedule(schedule["pipeline_rounds"], schedule["cadence_ms"], schedule["burst"],
                                 schedule["image_mib"], order[0], schedule["first_workload"])
    check(all(type(schedule[k]) is type(v) and schedule[k] == v for k, v in expected.items()),
          "unrecognized pipeline schedule")
    return expected["warmup_rounds"] + expected["steady_rounds"]


def admission_schedule(rounds, cadence, burst, mib, first_entry, first_workload):
    check(16 <= uint(rounds, 48) and rounds % 16 == 0, "admission phases require 16, 32 or 48 censuses")
    check(25 <= uint(cadence, 125) and uint(burst) in (12, 24) and uint(mib) in (4, 32) and
          first_entry in ("whole", "incremental") and first_workload in WORLDS, "invalid admission condition")
    order = ["incremental", "whole"]
    if first_entry != order[0]:
        order.reverse()
    return dict(startup="batch", cadence_ms=cadence, warmup_rounds=16, steady_rounds=5*rounds,
                admission_rounds=rounds, burst=burst, image_mib=mib, entry_order=order, first_workload=first_workload,
                admission_batch_size=4, max_preparation_censuses=256)


def removal_schedule(rounds, cadence, burst, mib, first_exit, first_workload):
    check(first_exit in ("serial_exit", "batch_exit"), "unknown removal order")
    schedule = admission_schedule(rounds, cadence, burst, mib, "incremental", first_workload)
    schedule["removal_rounds"] = schedule.pop("admission_rounds")
    schedule["entry_order"] = [first_exit, "serial_exit" if first_exit == "batch_exit" else "batch_exit"]
    return schedule


def validate_admission(schedule):
    return validate_batched(schedule, "admission_rounds", admission_schedule)


def validate_removal(schedule):
    return validate_batched(schedule, "removal_rounds", removal_schedule)


def validate_batched(schedule, width, build):
    fields(schedule, f"startup cadence_ms warmup_rounds steady_rounds {width} burst image_mib "
           "entry_order first_workload admission_batch_size max_preparation_censuses", "admission schedule")
    order = schedule["entry_order"]
    check(type(order) is list and len(order) == 2, "missing admission order")
    expected = build(schedule[width], schedule["cadence_ms"], schedule["burst"],
                     schedule["image_mib"], order[0], schedule["first_workload"])
    check(all(type(schedule[k]) is type(v) and schedule[k] == v for k, v in expected.items()),
          "unrecognized admission schedule")
    return expected["warmup_rounds"] + expected["steady_rounds"]


def validate_batches(schedule, batches):
    fields(batches, " ".join(schedule["entry_order"]), "batch census offsets")
    limit = schedule["max_preparation_censuses"]
    for mode, offsets in batches.items():
        expected = 1 if mode == "whole" else schedule["burst"] // schedule["admission_batch_size"]
        check(type(offsets) is list and len(offsets) == expected, "wrong number of admissions")
        previous = -1
        for offset in offsets:
            check(previous < uint(offset, limit), "successive batches require distinct censuses")
            previous = offset
    check(sum(offsets[-1] for offsets in batches.values()) <= limit, "too many preparation censuses")


def world_rounds(manifest, name):
    if name != "changing":
        return manifest["rounds"]
    if "batch_censuses" in manifest:
        return manifest["rounds"] + sum(v[-1] for v in manifest["batch_censuses"].values())
    return manifest["rounds"] + manifest.get("preparation_censuses", 0)


def study_condition(manifest):
    if manifest["schema"] == REMOVAL_SCHEMA:
        return manifest["removal_schedule"]
    if manifest["schema"] == ADMISSION_SCHEMA:
        return manifest["admission_schedule"]
    if manifest["schema"] == PIPELINE_SCHEMA:
        return manifest["pipeline_schedule"]
    if manifest["schema"] == BURST_SCHEMA:
        return manifest["burst_schedule"]
    if manifest["schema"] == IMAGE_SCHEMA:
        return manifest["image_schedule"]
    if manifest["schema"] == ENTRY_SCHEMA:
        return manifest["entry_schedule"]
    if manifest["schema"] == RECOVERY_SCHEMA:
        return manifest["recovery_schedule"]
    if manifest["schema"] == STEADY_SCHEMA:
        return manifest["steady_schedule"]
    if manifest["schema"] == STUDY_SCHEMA:
        return dict(startup=manifest["startup"], cadence_ms=manifest["cadence_ms"])
    return None


def read_bundle(path, expected, decode):
    check(isinstance(expected, str) and re.fullmatch("[0-9a-f]{64}", expected), "expected a lowercase SHA-256 pin")
    with path.open("rb") as stream:
        raw = stream.read(MAX_PACKAGE + 1)
    if len(raw) > MAX_PACKAGE or sha(raw) != expected:
        raise PackagePinMismatch("package size or SHA-256 mismatch")
    check(len(raw) >= 22 and raw.startswith(b"PK\x03\x04") and raw[30:30 + len(MANIFEST)] == MANIFEST.encode(),
          "invalid package header")
    stream = io.BytesIO(raw)
    offset, _ = stored_directory(stream, len(LIMITS), len(LIMITS))
    try:
        with zipfile.ZipFile(stream) as archive:
            infos = archive.infolist()
            check([i.filename for i in infos] == list(LIMITS), "unexpected package membership or order")
            parts = {}
            cursor = 0
            for i in infos:
                check(i.compress_type == zipfile.ZIP_STORED and i.flag_bits == 0 and
                      0 < i.file_size == i.compress_size <= LIMITS[i.filename], "unsupported or oversized package member")
                cursor = stored_extent(stream, i, cursor, offset)
                parts[i.filename] = archive.read(i)
            check(cursor == offset, "unaccounted package contents")
    except (zipfile.BadZipFile, NotImplementedError) as exc:
        raise ValueError("invalid package member encoding or checksum") from exc
    manifest = decode(parts.pop(MANIFEST))
    paired = type(manifest) is dict and is_paired(manifest)
    study = type(manifest) is dict and manifest.get("schema") == STUDY_SCHEMA
    steady = type(manifest) is dict and manifest.get("schema") == STEADY_SCHEMA
    recovery = type(manifest) is dict and manifest.get("schema") == RECOVERY_SCHEMA
    entry = type(manifest) is dict and manifest.get("schema") == ENTRY_SCHEMA
    removal = type(manifest) is dict and manifest.get("schema") == REMOVAL_SCHEMA
    batches = removal or (type(manifest) is dict and manifest.get("schema") == ADMISSION_SCHEMA)
    pipeline = batches or (type(manifest) is dict and manifest.get("schema") == PIPELINE_SCHEMA)
    burst = pipeline or (type(manifest) is dict and manifest.get("schema") == BURST_SCHEMA)
    image = burst or (type(manifest) is dict and manifest.get("schema") == IMAGE_SCHEMA)
    fields(manifest, "schema run_id clock rounds cadence_ms environment collector_file_id target_file_id artifacts" +
           (" qpc_hz" if paired else "") + (" startup paired_costs" if study else "") +
           (" steady_schedule" if steady else "") + (" recovery_schedule" if recovery else "") +
           (" entry_schedule" if entry else "") +
           (" removal_schedule batch_censuses" if removal else
            " admission_schedule batch_censuses" if batches else
            " pipeline_schedule preparation_censuses" if pipeline else
            " burst_schedule" if burst else " image_schedule" if image else "") +
           (" qpc_hz sweep_fixture_sha256 sweep_file_id" if image else ""), "manifest")
    if study:
        check(manifest["startup"] in ("serial", "batch") and type(manifest["paired_costs"]) is bool,
              "invalid startup design")
    if paired or image:
        check(decimal(manifest["qpc_hz"]) > 0, "invalid supervisor performance frequency")
    rounds, cadences = 16, (25, 100) if study else (25,)
    if image:
        schedule = study_condition(manifest)
        if batches:
            rounds = validate_removal(schedule) if removal else validate_admission(schedule)
            validate_batches(schedule, manifest["batch_censuses"])
        elif pipeline:
            rounds = validate_pipeline(schedule)
            uint(manifest["preparation_censuses"], schedule["max_preparation_censuses"])
        else:
            rounds = validate_burst(schedule) if burst else validate_image(schedule)
        cadences = (schedule["cadence_ms"],)
        check(sha(image_fixture(schedule["image_mib"])) == manifest["sweep_fixture_sha256"],
              "different image fixture")
        file_id = manifest["sweep_file_id"]
        check(type(file_id) is str and re.fullmatch(r"[0-9a-f]{48}", file_id) and int(file_id[16:], 16) and
              file_id not in (manifest["collector_file_id"], manifest["target_file_id"]), "invalid sweep file identity")
    elif steady or recovery or entry:
        schedule = study_condition(manifest)
        validate = validate_entry if entry else validate_recovery if recovery else validate_steady
        rounds = validate(schedule)
        cadences = (schedule["cadence_ms"],)
    check(manifest["schema"] in ("kn.owned_module_benchmark.v1", PAIRED_SCHEMA, STUDY_SCHEMA, STEADY_SCHEMA,
                                 RECOVERY_SCHEMA, ENTRY_SCHEMA, IMAGE_SCHEMA, BURST_SCHEMA, PIPELINE_SCHEMA,
                                 ADMISSION_SCHEMA, REMOVAL_SCHEMA) and
          manifest["clock"] == "GetTickCount64_ms" and uint(manifest["rounds"]) == rounds and
          uint(manifest["cadence_ms"]) in cadences, "unknown acquisition contract")
    check(isinstance(manifest["run_id"], str) and re.fullmatch("[0-9a-f]{32}", manifest["run_id"]), "invalid run identity")
    for name in ("collector_file_id", "target_file_id"):
        check(isinstance(manifest[name], str) and re.fullmatch("[0-9a-f]{48}", manifest[name]) and
              int(manifest[name][16:], 16) != 0, "invalid file identity")
    check(manifest["collector_file_id"] != manifest["target_file_id"], "collector and target file identities alias")
    env = manifest["environment"]
    fields(env, "os_build architecture", "measured environment")
    check(type(env["os_build"]) is str and re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,6}){0,3}", env["os_build"]) and
          env["architecture"] in ("amd64", "arm64", "x86", "unknown"), "invalid measured environment")
    check(manifest["artifacts"] == {name: sha(data) for name, data in parts.items()}, "retained artifact hash mismatch")
    return manifest, parts


class Replies:
    def __init__(self, raw, decode, paired=False, rounds=16, *, image=False):
        limit = (4 if image else 2) + rounds * 9 * (2 if paired else 1)
        check(raw.endswith(b"\n") and raw.count(b"\n") <= limit, "incomplete or oversized observer transcript")
        self.lines = raw[:-1].split(b"\n")
        self.index = 0
        self.decode = decode

    def take(self, kind, measured=False):
        check(self.index < len(self.lines), "missing observer reply")
        wire = self.decode(self.lines[self.index])
        self.index += 1
        fields(wire, "schema payload qpc" if measured else "schema payload", "observer envelope")
        data = wire["payload"]
        check(wire["schema"] == "kn.owned_module_workload.v1" and type(data) is dict and data.get("kind") == kind,
              "observer reply does not match the controller request")
        return (data, wire["qpc"]) if measured else data


def bracket(event, previous, *names):
    times = [uint(event[k]) for k in names]
    check(previous <= times[0] and all(a <= b for a, b in zip(times, times[1:])), "nonmonotonic controller chronology")
    return times[-1]


def arm_order(run_id, kind, ordinal):
    # Counterbalance each operation independently. A registered run fixes its ticket before admission.
    idle_first = (int(run_id[-1], 16) + ordinal + (kind == "dispatch")) % 2 == 0
    return ("idle", "observe") if idle_first else ("observe", "idle")


class PairedCosts:
    def __init__(self, run_id, collector, frequency):
        self.run_id, self.collector, self.frequency = run_id, collector, frequency
        self.last_qpc = 0
        self.last_counters = {}
        self.groups = {kind: dict(pairs=0, observe_first=0,
                                  totals={metric: Counter() for metric in COST_METRICS})
                       for kind in ("inventory", "dispatch")}
        self.links = []

    def sample(self, row, previous_ms):
        fields(row, "process begin_ms end_ms begin_qpc end_qpc kernel_100ns user_100ns io_error io memory_error working_set_bytes",
               "collector cost sample")
        check(identity(row["process"]) == self.collector, "collector cost sample belongs to a different generation")
        end_ms = bracket(row, previous_ms, "begin_ms", "end_ms")
        first, last = decimal(row["begin_qpc"]), decimal(row["end_qpc"])
        check(self.last_qpc <= first <= last, "nonmonotonic performance counter")
        self.last_qpc = last
        values = {k: decimal(row[k]) for k in ("user_100ns", "kernel_100ns")}
        if row["io_error"] is not None:
            uint(row["io_error"], 0xffffffff)
            check(row["io"] is None, "failed I/O query supplied counters")
        else:
            fields(row["io"], " ".join(IO_FIELDS), "process I/O counters")
            values.update({k: decimal(row["io"][k]) for k in IO_FIELDS})
        for k, value in values.items():
            check(value >= self.last_counters.get(k, 0), "process cumulative counter regressed")
            self.last_counters[k] = value
        if row["memory_error"] is not None:
            uint(row["memory_error"], 0xffffffff)
            check(row["working_set_bytes"] is None, "failed memory query supplied a working set")
        else:
            values["working_set_change_bytes"] = decimal(row["working_set_bytes"])
        return end_ms, first, last, values

    def request(self, event, replies, previous, truth_index):
        kind = event["kind"]
        fields(event, "kind start end arms", "paired controller request")
        arms = event["arms"]
        check(type(arms) is list and len(arms) == 2, "incomplete pair")
        group = self.groups[kind]
        order = arm_order(self.run_id, kind, group["pairs"])
        values, lines = {}, {}
        for mode, arm in zip(order, arms):
            fields(arm, "mode before start end after", "measured arm")
            check(arm["mode"] == mode, "arm differs from registered order")
            previous, _, sample_end, before = self.sample(arm["before"], previous)
            end = bracket(arm, previous, "start", "end")
            reply, native = replies.take(kind if mode == "observe" else "idle", measured=True)
            lines[mode] = replies.index
            if mode == "idle":
                fields(reply, "kind tick", "idle receipt")
                check(arm["start"] <= uint(reply["tick"]) <= end, "idle receipt outside its request")
            else:
                check(uint(event["start"]) == arm["start"] and uint(event["end"]) == end,
                      "observation request differs from measured interval")
                source = reply
            previous, sample_begin, _, after = self.sample(arm["after"], end)
            values[mode] = {k: after[k] - before[k] for k in before.keys() & after.keys()}
            fields(native, "process hz begin end", "native performance counter")
            check(identity(native["process"]) == self.collector, "native measurement belongs to a different collector")
            start_qpc, end_qpc = decimal(native["begin"]), decimal(native["end"])
            check(decimal(native["hz"]) == self.frequency, "native and supervisor performance frequencies differ")
            # Across threads Windows treats ordering within one performance-counter tick as ambiguous.
            check(start_qpc <= end_qpc and sample_end <= start_qpc + 1 and end_qpc <= sample_begin + 1,
                  "native service outside supervisor performance interval")
            values[mode]["roundtrip_ns"] = (sample_begin - sample_end) * 1_000_000_000 // self.frequency
            values[mode]["native_service_ns"] = (end_qpc - start_qpc) * 1_000_000_000 // self.frequency
        for k, total in group["totals"].items():
            if k in values["observe"] and k in values["idle"]:
                total["paired"] += 1
                total["observed"] += values["observe"][k]
                total["idle"] += values["idle"][k]
        group["pairs"] += 1
        group["observe_first"] += order[0] == "observe"
        self.links.append(dict(kind=kind, truth_event=truth_index, source_reply=lines["observe"], idle_reply=lines["idle"]))
        return source, lines["observe"], previous

    def report(self):
        result = {}
        for kind, group in self.groups.items():
            metrics = {}
            for metric, total in group["totals"].items():
                pairs, observed, idle = total["paired"], total["observed"], total["idle"]
                metrics[metric] = dict(paired=pairs, unavailable_pairs=group["pairs"] - pairs,
                                       observed_total=str(observed) if pairs else None,
                                       idle_total=str(idle) if pairs else None,
                                       observed_minus_idle=str(observed - idle) if pairs else None)
            result[kind] = dict(pairs=group["pairs"], observe_first=group["observe_first"],
                                idle_first=group["pairs"] - group["observe_first"], metrics=metrics)
        return dict(basis="same_collector_fixed_owned_job", collector=list(self.collector),
                    interval_clock="windows_query_performance_counter", frequency_hz=str(self.frequency),
                    operations=result, receipts=self.links)


def read_visit(data, row, key, live, start, end):
    fields(data, "kind key start end before after rows base terminal complete win32_error result last_success", "dispatch")
    check(identity(data["key"]) == key and start <= uint(data["start"]) <= uint(data["end"]) <= end,
          "dispatch identity or timing mismatch")
    before, after = decimal(data["before"]), decimal(data["after"])
    count, base, terminal = uint(data["rows"], 1024), uint(data["base"]), uint(data["terminal"], 0xffffffff)
    error = uint(data["win32_error"], 0xffffffff)
    result = data["result"]
    check(type(result) is str and result in SOURCE_RESULTS and type(data["complete"]) is bool, "unknown source result")
    check((count > 0 or base == 0) and (not base or 0x10000 <= base <= 0x00007ffffffeffff) and
          (not data["complete"] or (count > 0 and terminal == 18)), "inconsistent module enumeration")
    stable = before == after == int(key[1])
    qualified = (live and stable and 0 < count and data["complete"] and terminal == 18 and base == row["base"]
                 and result not in {"invalid_clock", "cancelled"})
    check((result == "observed") == qualified, "source result contradicts the child image or enumeration fences")
    if not live:
        check(not count and not base and not data["complete"] and after == 0 and
              result in {"identity_unavailable", "generation_changed", "access_denied"}, "source read after confirmed exit")
    if result == "access_denied":
        check(error == 5 and (not before or terminal == 5), "access denial without its Win32 result")
    elif result == "identity_unavailable":
        check(not before or not after, "identity unavailable despite both generation fences")
    elif result == "generation_changed":
        check((before and before != int(key[1])) or (after and after != int(key[1])), "generation change without a conflicting fence")
    elif result in {"incomplete", "unsupported"}:
        check(stable and not data["complete"] and error == terminal and
              (result == "unsupported") == (error in {50, 120}) and error != 5, "source failure contradicts enumeration status")
    if qualified:
        success = uint(data["last_success"])
        check(error == 0 and data["start"] <= success <= data["end"], "invalid successful observation time or status")
        row["last_success"] = success
        if row["first_success"] is None:
            row["first_success"] = success
    else:
        last = data["last_success"]
        check((last is None or type(last) is int) and last == row["last_success"], "failed visit changed the last success")
    row["attempts"] += 1
    row["last_end"] = data["end"]
    row.update(last_start=data["start"], last_result=result, last_error=error)
    return result


def verify_owner_loss(value, manifest):
    fields(value, "controller_exit peers", "interruption")
    check(uint(value["controller_exit"], 0xffffffff) != 0, "controller did not exit abruptly")
    fields(value["peers"], "target collector", "interruption peers")
    keys = set()
    for label, peer in value["peers"].items():
        fields(peer, "announced pinned before after image_file_id", "interruption witness")
        key = identity(peer["pinned"])
        check(identity(peer["announced"]) == key and peer["image_file_id"] == manifest[label + "_file_id"] and
              uint(peer["before"]) == 258 and uint(peer["after"]) == 0,
              "pinned interruption witness did not transition from live to terminated")
        keys.add(key)
    check(len({key[0] for key in keys}) == 2, "interruption witnesses alias")
    return keys


def verify_retained_scopes(ledger, members, population, admission):
    scopes = ledger.get("scopes")
    check(type(scopes) is list and len(scopes) == len(members) == decimal(ledger.get("retained")) == decimal(ledger.get("current"))
          and decimal(ledger.get("scopes_omitted")) == decimal(ledger.get("untracked_outcomes")) == 0,
          "incomplete retained generation ledger")
    remaining = set(members)
    for scope in scopes:
        check(type(scope) is dict, "invalid retained generation")
        address = scope.get("key")
        fields(address, "pid generation", "retained process identity")
        key = identity([decimal(address["pid"]), address["generation"]])
        check(key in remaining, "duplicate or foreign retained generation")
        remaining.remove(key)
        row = population[key]
        expected = dict(in_latest_inventory=True, first_seen_ms=str(row["source_first_seen"]), last_seen_ms=str(admission),
                        last_attempt_ms=None if row["last_start"] is None else str(row["last_start"]),
                        last_success_ms=None if row["last_success"] is None else str(row["last_success"]),
                        win32_error=str(row["last_error"]) if row["last_error"] else None,
                        failure_class="none" if row["last_result"] == "observed" else row["last_result"])
        check(scope.get("in_latest_inventory") is True and all(k in scope and scope[k] == v for k, v in expected.items()),
              "retained generation contradicts its census or last dispatch")


def replay_world(name, truth, replies, manifest, seen, previous, *, intervals=False):
    if intervals:
        from owned_module_intervals import Timings, window
        timings = Timings()
    fields(truth, "name collector collector_file_id events job_total job_active_after_cleanup", "truth world")
    collector = identity(truth["collector"])
    check(truth["name"] == name and truth["collector_file_id"] == manifest["collector_file_id"] and
          collector not in seen, "observer binding mismatch")
    seen.add(collector)
    costs = None
    if name == "fixed" and is_paired(manifest):
        costs = PairedCosts(manifest["run_id"], collector, decimal(manifest["qpc_hz"]))
    ready = replies.take("ready")
    removal = manifest.get("removal_schedule")
    pipeline = removal or manifest.get("admission_schedule") or manifest.get("pipeline_schedule")
    burst = pipeline or manifest.get("burst_schedule")
    image = burst or manifest.get("image_schedule")
    if not image:
        fields(ready, "kind", "ready acknowledgement")
    events = truth["events"]
    entry = burst or manifest.get("entry_schedule")
    recovery = entry or manifest.get("recovery_schedule")
    steady = image or recovery or manifest.get("steady_schedule")
    expected_rounds = world_rounds(manifest, name)
    event_limit = 256 + 10*expected_rounds if steady else 256
    check(type(events) is list and 1 <= len(events) <= event_limit, "invalid controller journal size")
    study = None
    if removal:
        from owned_module_removal import Removal
        study = Removal(events, name, manifest, collector, ready)
    elif pipeline:
        from owned_module_pipeline import Pipeline
        study = Pipeline(events, name, manifest, collector, ready)
    elif burst:
        from owned_module_burst import Burst
        study = Burst(events, name, manifest, collector, ready)
    elif image:
        from owned_module_image import ImageStudy
        study = ImageStudy(events, name, manifest, collector, ready)
    elif entry:
        from owned_module_entry import Entry
        study = Entry(events, name, entry)
    elif recovery:
        from owned_module_recovery import Recovery
        study = Recovery(events, name, recovery)
    elif steady:
        from owned_module_steady import Sustained
        study = Sustained(events, name, steady)
    elif manifest["schema"] == STUDY_SCHEMA:
        from owned_module_study import Study
        study = Study(events, name, manifest["startup"], manifest["cadence_ms"])
    population, live, selected = {}, set(), deque()
    counts, births, departures = Counter(), Counter(), Counter()
    rounds = 0
    last_admission = None
    loans = first_observations = 0
    latest_members = set()
    cutoff = None
    selected_exit = None
    for index, event in enumerate(events, 1):
        check(type(event) is dict, "invalid controller event")
        kind = event.get("kind")
        check(cutoff is None or kind == "exit", "acquisition after cutoff")
        if study and study.pace is not None:
            check(kind == "inventory", "pacing must immediately precede the census")
        if kind in ("inventory", "dispatch"):
            if image:
                data, source_reply, previous = study.request(event, replies, previous, index)
            elif costs:
                data, source_reply, previous = costs.request(event, replies, previous, index)
            else:
                fields(event, "kind start end", "source request")
                previous = bracket(event, previous, "start", "end")
                data = replies.take(kind)
                source_reply = replies.index
        if burst and (kind == "attach" or (kind == "ready" and event.get("role") in burst["entry_order"])):
            event = study.arrival(event)
        if removal and kind == "stop_request":
            check(not selected, "exit request with pending dispatches")
            previous = study.request_exit(event, previous, index, population, live)
        elif pipeline and kind == "handoff":
            check(not selected, "handoff with pending dispatches")
            previous = study.handoff(event, previous, index, rounds, replies.index)
        elif image and kind in ("image_begin", "image_end", "cooldown"):
            check(not selected, "image transition with pending dispatches")
            previous = study.marker(event, replies, previous, index, rounds)
        elif entry and kind == "attach":
            check(not selected, "assignment with pending dispatches")
            previous = study.attach(event, previous, index, rounds, population, live)
        elif recovery and kind in ("pressure", "drain", "recovered"):
            check(not selected, "phase change with pending dispatches")
            previous = study.transition(event, previous, index, rounds, replies.index, population, live)
        elif steady and kind == "steady":
            check(not selected, "steady phase with pending dispatches")
            previous = study.boundary(event, previous, index, rounds, replies.index)
        elif study and kind == "spawn":
            previous = study.spawn(event, previous, index)
        elif study and kind == "pace":
            check(not selected, "pacing with pending dispatches")
            previous = study.release(event, previous, index, last_admission)
        elif kind == "ready":
            fields(event, "kind child parent image_file_id role member base launch ready confirmed", "child readiness")
            key = identity(event["child"])
            check(identity(event["parent"]) == key and key not in seen and key[0] != collector[0] and
                  key[0] not in {v[0] for v in live} and event["image_file_id"] == manifest["target_file_id"],
                  "child image, handle or generation mismatch")
            role = event["role"]
            deferred = bool(entry) and role in entry["entry_order"]
            check(type(role) is str and (deferred or role in {"initial", "growth", "replacement", "exit_before_census", "out_of_scope"}) and
                  type(event["member"]) is bool and event["member"] == (role != "out_of_scope" and not deferred) and
                  not selected, "invalid workload admission")
            births[rounds, role] += 1
            if role == "replacement" and not steady:
                check(departures[rounds, "observed_then_replaced"] == 1, "replacement preceded the controlled exit")
            if study and role == "initial":
                previous = study.confirm(event, previous, index, key)
            elif pipeline and deferred:
                # Buffered readiness uses the launcher's timeline inside
                # the handoff. Do not rewind the foreground controller.
                study.check_ready(event)
            else:
                previous = bracket(event, previous, "launch", "ready", "confirmed")
            base = uint(event["base"], 0x00007ffffffeffff)
            check(base >= 0x10000, "invalid child executable base")
            seen.add(key)
            live.add(key)
            population[key] = dict(id=f"{name}.{index}", truth_event=index, member=event["member"], role=role,
                                   base=base, ready=event["ready"], first_success=None,
                                   last_end=None, attempts=0, admitted=False, first_qualified_reply=None,
                                   first_error_reply=None, last_reply=None, exit_boundary=None)
        elif kind == "exit":
            key = identity(event.get("key"))
            check(key in live and uint(event.get("code")) == 0, "missing or repeated child exit")
            row = population[key]
            if removal and row["role"] in removal["entry_order"]:
                previous = study.confirm_exit(event, previous, index, key)
            else:
                fields(event, "kind key request ack confirmed code", "child exit")
                previous = bracket(event, previous, "request", "ack", "confirmed")
            if cutoff is not None:
                row["exit_boundary"] = "workload_cutoff"
            elif rounds == 0 and row["role"] == "exit_before_census":
                row["exit_boundary"] = "before_first_census"
            elif steady:
                check(not selected, "steady retirement with pending dispatches")
                study.retire(key, population, live)
                row["exit_boundary"] = study.exit_reason(rounds) if recovery else "scheduled_replacement"
            elif selected_exit is not None and selected and selected[0] == selected_exit == key:
                selected_exit = None
                row["exit_boundary"] = "after_selection_before_dispatch"
            else:
                eligible = [k for k in live if population[k]["member"] and population[k]["first_success"] is not None]
                check(name == "changing" and rounds in (5, 8, 11) and not selected and eligible and
                      min(eligible, key=lambda k: (population[k]["ready"], k)) == key, "unexpected controlled replacement")
                row["exit_boundary"] = "observed_then_replaced"
            if cutoff is None:
                departures[rounds, row["exit_boundary"]] += 1
                row.update(window_end=event["ack"], window_end_event=index)
            live.remove(key)
        elif kind == "inventory":
            check(not selected, "new inventory with pending dispatches")
            fields(data, "kind start admission members selected loan", "inventory reply")
            admission = uint(data["admission"])
            check(event["start"] <= uint(data["start"]) <= admission <= event["end"] and
                  (last_admission is None or data["start"] >= last_admission + manifest["cadence_ms"]), "invalid census timing")
            members = set(identities(data["members"], 64))
            expected = {k for k in live if population[k]["member"]}
            check(members <= expected, "census crossed a generation or job boundary")
            if study:
                check(members == expected, "incomplete study census")
                study.census(event, index, last_admission, admission, source_reply)
            last_admission = admission
            for key in members - latest_members:
                population[key].update(source_first_seen=admission, last_start=None, last_success=None,
                                       last_error=0, last_result="unattempted")
            latest_members = members
            for key in members:
                if not population[key]["admitted"]:
                    population[key].update(admitted=True, admission=admission, admission_reply=source_reply)
            picked = identities(data["selected"], 8)
            loan = identity(data["loan"], nullable=True)
            check(set(picked) <= members and (not loan[0] or loan in picked), "selection outside its census")
            if steady:
                study.selection(population, members, picked, loan, admission, rounds+1)
            loans += bool(loan[0])
            selected.extend(picked)
            rounds += 1
            if not steady and name == "changing" and rounds == 1:
                check(picked, "missing controlled selection")
                selected_exit = picked[0]
        elif kind == "dispatch":
            check(selected and selected_exit is None, "dispatch contradicts selection or controlled exit")
            key = selected.popleft()
            row = population[key]
            prior_success = row["last_success"]
            result = read_visit(data, row, key, key in live, event["start"], event["end"])
            if steady:
                row.setdefault("dispatches", []).append((source_reply, result))
            first_observations += result == "observed" and prior_success is None
            if intervals:
                timings.dispatch(row, data, prior_success, source_reply)
            row["last_reply"] = source_reply
            if result == "observed" and row["first_qualified_reply"] is None:
                row["first_qualified_reply"] = source_reply
            if result in ERRORS and row["first_error_reply"] is None:
                row["first_error_reply"] = source_reply
            counts[result] += 1
        elif kind == "finish":
            fields(event, "kind start end cutoff code", "finish request")
            previous = bracket(event, previous, "start", "end", "cutoff")
            check(not selected and rounds == expected_rounds and uint(event["code"]) == 0, "unfinished observer run")
            response = replies.take(kind)
            fields(response, "kind ledger", "finish reply")
            ledger = response["ledger"]
            check(type(ledger) is dict and ledger.get("schema") == "kn.user_module_observation_debt.v1", "missing terminal ledger")
            check(ledger.get("source") == "toolhelp_process_modules" and ledger.get("clock_domain") == manifest["clock"] and
                  ledger.get("whole_target_success_reported") is False, "unexpected terminal measurement scope")
            outcomes = ledger.get("outcomes")
            check(type(outcomes) is dict and outcomes.keys() == SOURCE_RESULTS and
                  all(decimal(n) == counts[k] for k, n in outcomes.items()) and
                  decimal(ledger.get("attempts")) == sum(counts.values()) and
                  decimal(ledger.get("complete_censuses")) == rounds, "terminal source counts disagree with receipts")
            sample_counts = {"observed_service": counts["observed"], "cancelled_service": counts["cancelled"],
                             "failed_service": sum(counts.values()) - counts["observed"] - counts["cancelled"] - counts["invalid_clock"],
                             "first_observation_wait": first_observations, "successful_revisit": counts["observed"] - first_observations}
            check(all(type(ledger.get(k)) is dict and decimal(ledger[k].get("samples")) == n for k, n in sample_counts.items()) and
                  decimal(ledger.get("loan_offers")) == decimal(ledger.get("loan_entries")) == loans,
                  "terminal service or reservation counts disagree with receipts")
            verify_retained_scopes(ledger, latest_members, population, last_admission)
            if steady:
                check(decimal(ledger.get("retired_absent")) == sum(r["admitted"] and k not in live
                      for k, r in population.items()), "wrong steady retirement count")
            cutoff = previous
            if intervals:
                timings.verify(ledger)
                for key in live:
                    population[key].update(window_end=cutoff, window_end_event=index)
        else:
            raise ValueError("unknown controller event")
    expected_births = Counter({(0, "initial"): 12, (0, "out_of_scope"): 1})
    expected_departures = Counter()
    if steady:
        study.expected_changes(expected_births, expected_departures)
    elif name == "changing":
        expected_births[0, "exit_before_census"] = 1
        expected_births.update({(n, "growth"): 2 for n in (1, 2, 3)})
        expected_births.update({(n, "replacement"): 1 for n in (5, 8, 11)})
        expected_departures.update({(0, "before_first_census"): 1, (1, "after_selection_before_dispatch"): 1})
        expected_departures.update({(n, "observed_then_replaced"): 1 for n in (5, 8, 11)})
    members = [row for row in population.values() if row["member"]]
    check(cutoff is not None and replies.index == len(replies.lines) and not live and
          births == expected_births and departures == expected_departures and
          uint(truth["job_total"]) == len(members) and uint(truth["job_active_after_cleanup"]) == 0,
          "incomplete workload, source transcript or final job accounting")
    cases = []
    for row in members:
        end = row["first_success"]
        if end is not None:
            outcome = "positive"
        elif row["first_error_reply"] is not None:
            outcome = "error"
        else:
            outcome = "unavailable" if row["attempts"] else "missing"
        if end is None:
            end = row["last_end"]
        cases.append(dict(id=row["id"], truth_event=row["truth_event"], outcome=outcome, admitted=row["admitted"],
                          exit_boundary=row["exit_boundary"],
                          attempts=row["attempts"], first_qualified_reply=row["first_qualified_reply"],
                          outcome_reply=row["first_qualified_reply"] or row["first_error_reply"] or row["last_reply"],
                          elapsed_reply=row["first_qualified_reply"] or row["last_reply"],
                          elapsed_us=None if end is None else str(uint((end - row["ready"]) * 1000))))
        if intervals:
            cases[-1]["observation_window"] = window(row)
    scope = dict(workload=name, censuses=rounds, attempts=sum(counts.values()), source_results=dict(sorted(counts.items())),
                 out_of_scope_controls=births[0, "out_of_scope"], job_active_after_cleanup=truth["job_active_after_cleanup"], cases=cases)
    if costs:
        scope["paired_costs"] = costs.report()
    if intervals:
        scope["observation_intervals"] = timings.report(cases)
    if study:
        scope["startup_measurement"] = study.report(cases)
    if steady:
        scope["phase_measurements"] = study.phases(members, cutoff)
    return scope, previous


def verified_run(path, pin, decode, *, intervals=False, bounds=None):
    manifest, parts = read_bundle(path, pin, decode)
    truth = decode(parts["truth.json"])
    fields(truth, "schema run_id worlds owner_loss", "controller truth")
    paired = is_paired(manifest)
    study = study_condition(manifest) is not None
    removal = manifest.get("removal_schedule")
    pipeline = removal or manifest.get("admission_schedule") or manifest.get("pipeline_schedule")
    burst = pipeline or manifest.get("burst_schedule")
    image = burst or manifest.get("image_schedule")
    entry = burst or manifest.get("entry_schedule")
    recovery = entry or manifest.get("recovery_schedule")
    version = (11 if removal else 10 if "admission_schedule" in manifest else
               9 if pipeline else 8 if burst else 7 if image else
               6 if entry else 5 if recovery else 4 if manifest["schema"] == STEADY_SCHEMA else
               3 if study else 2 if paired else 1)
    check(truth["schema"] == f"kn.owned_module_truth.v{version}" and truth["run_id"] == manifest["run_id"] and
          type(truth["worlds"]) is list and len(truth["worlds"]) == 2, "truth belongs to a different or incomplete run")
    seen = verify_owner_loss(truth["owner_loss"], manifest)
    worlds = []
    previous = bounds[0] if bounds and study else 0
    ordered = image or recovery
    reverse = ordered and ordered["first_workload"] == "changing"
    for name, world in zip(WORLDS[::-1] if reverse else WORLDS, truth["worlds"]):
        replies = Replies(parts[name + ".jsonl"], decode, paired=paired and name == "fixed",
                          rounds=world_rounds(manifest, name), image=bool(image))
        scope, previous = replay_world(name, world, replies, manifest, seen, previous, intervals=intervals or study)
        if image and worlds:
            check(worlds[0]["phase_measurements"]["last_qpc"] <= scope["phase_measurements"]["first_qpc"],
                  "reversed image worker chronology")
        worlds.append(scope)
    if bounds and study:
        check(previous <= bounds[1], "study evidence outside the assigned worker lifetime")
    return manifest, worlds[::-1] if reverse else worlds
