"""Run one or two KnLiveDbg builds and Windows tracerpt on the same pinned saved ETL."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile

from etl_reader_process import WindowsFiles, file_hash, run_reader
from saved_etl_comparison import (DIAGNOSTIC, MAX_ETL, MIB, ROLES, InputPinMismatch, check, config, digest, encoded,
                                  local_path, outputs_safe, record_bytes, registration, sha, stream_bytes, write_package, write_result)


def acquire(args, registered=None):
    check(os.name == "nt", "acquisition requires Windows")
    pin, exe_pin = digest(args.sha256), digest(args.exe_sha256)
    external_pin = digest(args.tracerpt_sha256) if args.tracerpt_sha256 is not None else None
    cfg = config(pin, args.timeout_ms, args.include_disk_io)
    if registered is not None:
        registration(registered)
    files = WindowsFiles()
    source, exe, output = map(local_path, (args.etl, args.exe, args.output))
    check(exe.suffix.lower() == ".exe", "expected a Windows executable image")
    programs = dict(native=exe, tracerpt=files.tracerpt)
    expected = dict(native=exe_pin, tracerpt=external_pin)
    baseline = getattr(args, "baseline_exe", None)
    pair_count = getattr(args, "build_pairs", None)
    if baseline is None:
        check(pair_count is None, "--build-pairs requires --baseline-exe")
    else:
        import saved_etl_builds as builds
        check(registered is None or external_pin is not None, "registered build comparison requires the Windows reader pin")
        pair_count = 2 if pair_count is None else pair_count
        roles = builds.order(pair_count)
        path, baseline_pin = local_path(baseline[0]), digest(baseline[1])
        check(path.suffix.lower() == ".exe" and baseline_pin != exe_pin, "use two different pinned Windows builds")
        programs = dict(baseline=path, candidate=exe, tracerpt=files.tracerpt)
        expected = dict(baseline=baseline_pin, candidate=exe_pin, tracerpt=external_pin)
    with ExitStack() as stack:
        parents = set()
        for path in (source, *programs.values(), output):
            files.parents(stack, path.parent, parents)
        check(not os.path.lexists(output), "choose a new comparison package path")
        original = stack.enter_context(files.hold(source))
        size = os.fstat(original.fileno()).st_size
        check(0 < size <= MAX_ETL, "saved ETL must be 1 byte..512 MiB")
        binaries = {role: stack.enter_context(files.hold(path)) for role, path in programs.items()}
        # Windows can report the spelling used at launch. Use the normalized
        # paths after locking every directory component and the executable files.
        programs = {role: path.resolve(strict=True) for role, path in programs.items()}
        identities = [os.fstat(f.fileno()) for f in (original, *binaries.values())]
        check(len({(s.st_dev, s.st_ino) for s in identities}) == len(identities), "use distinct source and reader files")
        before = {role: file_hash(stream) for role, stream in binaries.items()}
        for role in programs:
            if expected[role] is not None and expected[role] != before[role]:
                raise InputPinMismatch(role, expected[role], before[role])
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=output.parent, prefix=".knbench-etl-")))
        files.parents(stack, directory, parents)
        snapshot = directory / "source.etl"
        with snapshot.open("xb") as out:
            stream_bytes(original, size, out.write)
        retained = stack.enter_context(files.hold(snapshot))
        source_hash = file_hash(retained)
        if source_hash != pin:
            raise InputPinMismatch("etl", pin, source_hash)
        if baseline is None:
            attempts = {role: run_reader(programs[role], cfg[role], directory, cfg["timeout_ms"],
                                         MIB if role == "native" else DIAGNOSTIC, files, binaries[role]) for role in ROLES}
        else:
            build_plan = builds.plan(pin, sha(encoded(cfg)), pair_count, before)
            attempts = []
            for role in roles:
                command = "tracerpt" if role == "tracerpt" else "native"
                row = run_reader(programs[role], cfg[command], directory, cfg["timeout_ms"],
                                 DIAGNOSTIC if role == "tracerpt" else MIB, files, binaries[role], measure_process=True)
                times = row.pop("process_times")
                attempts.append(dict(role=role, binary_sha256=before[role], reader=row, process_times=times))
        try:
            with files.hold(directory / "summary.txt") as report:
                summary = record_bytes(report, MIB)
        except FileNotFoundError:
            summary = None
        tools = {r: dict(before_sha256=before[r], after_sha256=file_hash(binaries[r]), expected_sha256=expected[r]) for r in programs}
        version = sys.getwindowsversion()
        schema = "kn.etl_reader_comparison.v2" if args.include_disk_io else "kn.etl_reader_comparison.v1"
        manifest = dict(schema=schema, source_sha256=pin, source_bytes=size,
                        config=cfg, config_sha256=sha(encoded(cfg)), os_build=f"{version.major}.{version.minor}.{version.build}",
                        tools=tools, attempts=attempts, summary=summary)
        if baseline is not None:
            manifest.update(schema=builds.REGISTERED if registered is not None else builds.SCHEMA,
                            plan=build_plan, plan_sha256=sha(encoded(build_plan)))
        elif registered is not None:
            manifest["schema"] = "kn.etl_reader_comparison.v3"
        if registered is not None:
            manifest["registration"] = registered
        package = write_package(output, manifest, retained, build_comparison=baseline is not None)
    if baseline is not None:
        return dict(schema="kn.etl_reader_build_archive.v1", package_sha256=package, source_sha256=pin,
                    plan_sha256=manifest["plan_sha256"], planned_pairs=pair_count,
                    attempts=[dict(role=r["role"], state=r["reader"]["state"]) for r in attempts])
    return dict(schema="kn.etl_reader_archive.v1", package_sha256=package, source_sha256=pin,
                attempts={role: attempts[role]["state"] for role in ROLES})


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for opt in ("--etl", "--sha256", "--exe", "--exe-sha256", "--output"):
        parser.add_argument(opt, required=True)
    parser.add_argument("--tracerpt-sha256", help="optional expected hash of the installed system reader")
    parser.add_argument("--baseline-exe", nargs=2, metavar=("EXE", "SHA256"),
                        help="compare a pinned baseline to --exe on the same ETL, alternating the launch order")
    parser.add_argument("--build-pairs", type=int, metavar="N", help="1..8 pairs with --baseline-exe (default 2)")
    parser.add_argument("--include-disk-io", action="store_true", help="register classic DiskIo reads, writes and flushes as a third family")
    parser.add_argument("--timeout-ms", type=int, default=240000, help="deadline per reader, 1..600000 ms")
    args = parser.parse_args()
    try:
        receipt = acquire(args)
    except (OSError, ValueError) as exc:
        if outputs_safe(sys.argv[1:]):
            print(f"ETL acquisition failed: {exc}", file=sys.stderr)
        return 2
    if not outputs_safe(sys.argv[1:]):
        return 2
    return write_result(encoded(receipt))


if __name__ == "__main__":
    raise SystemExit(main())
