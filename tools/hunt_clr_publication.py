"""Bind a native publication to one open observation in a private paired CLR study."""
from contextlib import ExitStack

from hunt_clr_progress import correlate
from hunt_observation_journal import native_record
from hunt_observation_latency import observations
from hunt_workload_process import BURDEN, read_original, store
from owned_module_benchmark import check, decimal, encoded, fields, identity, sha
from saved_etl_comparison import digest, local_path


DESCRIPTOR = "hunt.json.publication.json"
START = "kn.hunt_clr_reader_start.v1"
REPORT = "kn.hunt_clr_publication_replay.v1"


def prepare(path, log, directory, files, stack):
    check(log is not None, "native CLR witnesses require --checkpoint-log")
    external = local_path(path)
    files.parents(stack, external, set())
    check(not directory.is_relative_to(external) and not external.is_relative_to(directory)
          and not local_path(log).is_relative_to(external) and not any(external.iterdir()),
          "choose a separate empty CLR witness directory")
    return external


def record_start(external, admission, live, before, launched):
    path = external / (admission + ".clr-start.json")
    record = dict(schema=START, clr_checkpoint_sha256=admission, reader_pid=live["pid"],
                  reader_creation_filetime=live["process_created"], clr_launch_100ns=str(before), clr_launch_qpc=str(launched))
    return path, store(path, encoded(record))


def publisher(record):
    return identity([record["reader_pid"], record["reader_creation_filetime"]])


def confirm(files, folder, external, admission, start, live, result):
    """Require agreement with both independent records before sealing the ordinary arm."""
    raw = read_original(files, folder / DESCRIPTOR, 32768)
    pin = sha(raw)
    notice = read_original(files, external / (admission + ".hunt-witness"), 256)
    check(notice == f"hunt-native-publication {admission} {pin}\n".encode("ascii"), "different CLR native witness")
    record, receipt = native_record(raw, pin, admission, BURDEN["decode"], 16384)
    check(receipt == result and publisher(record) == (live["pid"], live["process_created"]),
          "native CLR publication differs from collected reader")
    path, expected = start
    read_original(files, path, 2048, expected)


def check_clocks(source, publication, native, plan, qpc, awake):
    # A zero boundary marks a missing reading. Its surviving neighbor still has to follow earlier readings.
    bounds = [native["begin"]] + [row[k] for row in native["rounds"] for k in ("begin", "end")]
    check(awake <= decimal(source["begin_100ns"]) <= decimal(source["end_100ns"])
          and native["frequency"] in ("0", plan["qpc_frequency"])
          and all(not tick or qpc <= tick for pair in bounds for tick in map(decimal, pair)),
          "native CLR clocks conflict with registration or launch")
    precise = [source["begin_100ns"]]
    ticks = []
    for row in source["rounds"]:
        window = row["observation_window"]
        precise.extend((window["begin_100ns"], row["before_fence_100ns"]))
        ticks.extend((window["begin_tick_100ns"], window["end_tick_100ns"]))
    precise.extend((source["end_100ns"], publication["begin_100ns"], publication["end_100ns"]))
    ticks.extend((publication["begin_tick_100ns"], publication["end_tick_100ns"]))
    for series in (precise, ticks):
        known = [t for t in map(decimal, series) if t]
        check(known == sorted(known), "reversed CLR publication clock")


def recover(files, folder, plan, ready, admission, pin, start, boot, prior, prior_awake, distinct, progress=None):
    """Reopen only pinned evidence for the active arm. No terminal samples or closed ETL are implied."""
    with ExitStack() as held:
        held.enter_context(files.hold(folder, directory=True))
        raw = read_original(files, folder / DESCRIPTOR, 32768)
        record, receipt = native_record(raw, pin, admission, BURDEN["decode"], 16384)
        pid, created = publisher(record)
        distinct((pid, created))
        check(pid != ready["pid"], "CLR publisher is the active worker")
        ack = BURDEN["decode"](receipt)
        check(ack["schema"] == "kn.hunt_process_burden_capture.v1", "missing native CLR receipt")
        source_pin = digest(ack["source_sha256"])
        distinct(source_pin)
        source = BURDEN["decode"](read_original(files, folder / "hunt.json", 8 << 20, source_pin))
        if start is not None:
            path, start_pin = local_path(start[0]), digest(start[1])
            files.parents(held, path.parent, set())
            launch = BURDEN["decode"](read_original(files, path, 2048, start_pin))
            fields(launch, "schema clr_checkpoint_sha256 reader_pid reader_creation_filetime clr_launch_100ns clr_launch_qpc",
                   "CLR reader start")
            check(launch["schema"] == START and launch["clr_checkpoint_sha256"] == admission
                  and publisher(launch) == (pid, created), "CLR publisher differs from observed start")
            qpc, awake = decimal(launch["clr_launch_qpc"]), decimal(launch["clr_launch_100ns"])
            check(prior < qpc < (1 << 63) and prior_awake < awake, "CLR launch overlaps sealed arm")
        else:
            start_pin, qpc, awake = None, prior + 1, prior_awake + 1

    check(source["scope"] == "hunt_image_path" and "process_burden" not in source and source["boot_id"] == boot
          and source["planned_rounds"] == len(source["rounds"]) == plan["rounds"] and source["pause_ms"] == plan["pause_ms"]
          and [(t["pid"], t["creation_filetime"]) for t in source["targets"]] == [(ready["pid"], ready["created"])],
          "native CLR source differs from registered observation")
    timing = observations(source, BURDEN["replay"](source), source_pin, ack)
    check_clocks(source, ack["publication"], timing["qpc_clock"], plan, qpc, awake)
    if progress is not None:
        correlate(progress, (pid, created), ack, source, launch if start is not None else None)
    return dict(clr_checkpoint_sha256=admission, native_publication_sha256=pin, clr_reader_start_sha256=start_pin,
                reader_pid=pid, reader_creation_filetime=created, publisher_generation_confirmed=start is not None,
                receipt_sha256=sha(receipt), publication=ack["publication"], clr_native_observation=timing)
