"""Exercise the local CPUID capability contract on a native x64 Windows host."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import json
from pathlib import Path
from runpy import run_path
import subprocess
import sys


FEATURES = ("intel_pt_memory", "amd_ibs_fetch", "amd_ibs_op")
ARGS = ("--capabilities", "--probe-trace-cpu")


def invoke(exe, *args):
    return subprocess.run([exe, *args], capture_output=True, timeout=45)


def expected(cpu):
    # Derive each flag independently from the reported raw words.
    vendor = cpu["vendor"]
    assert cpu["signature"] is not None
    if vendor == "GenuineIntel":
        assert cpu["max_extended"] is cpu["leaf_80000001_ecx"] is cpu["leaf_8000001b_eax"] is None
        assert (cpu["leaf_7_ebx"] is not None) == (cpu["max_basic"] >= 7)
        present = bool((cpu["leaf_7_ebx"] or 0) & 0x02000000)
        mode = cpu["leaf_14_ecx"]
        assert (mode is not None) == (present and cpu["max_basic"] >= 20)
        return (None if present and mode is None else bool((mode or 0) & 5), False, False)
    if vendor == "AuthenticAMD":
        assert cpu["leaf_7_ebx"] is cpu["leaf_14_ecx"] is None
        features, modes = cpu["leaf_80000001_ecx"], cpu["leaf_8000001b_eax"]
        assert (features is not None) == (0x80000001 <= cpu["max_extended"] < 0x90000000)
        present = bool((features or 0) & 1024)
        assert (modes is not None) == (present and cpu["max_extended"] >= 0x8000001b)
        if features is None or present and not ((modes or 0) & 1):
            return False, None, None
        return False, bool((modes or 0) & 2), bool((modes or 0) & 4)
    return None, None, None


def inspect(report, required):
    assert report["target_probed"] is True and report["scope"] == "trace_cpu_probe"
    assert report["target"]["validation"] == "not_performed" and "probe_contracts" not in report
    probe = report["probe"]
    assert probe["schema"] == "kn.trace_cpu_probe.v1" and probe["required_on_all"] == required
    assert probe["capture_attempted"] is probe["execution_observed"] is False
    assert probe["trace_activation"] == "not_probed" and probe["started_ms"] <= probe["finished_ms"]
    assert probe["status"] == "observed" and probe["win32_error"] == 0
    masks = [int(mask) for mask in probe["cpu_masks_before"]]
    assert masks and masks == list(map(int, probe["cpu_masks_after"]))
    system = ctypes.WinDLL("kernel32")
    assert len(masks) == system.GetActiveProcessorGroupCount()
    for group, mask in enumerate(masks):
        assert 0 < mask < 2**64 and mask.bit_count() == system.GetActiveProcessorCount(group)
    rows = probe["trace_processors"]
    assert [(r["group"], r["number"]) for r in rows] == [
        (g, i) for g, mask in enumerate(masks) for i in range(64) if mask & (1 << i)]
    for row in rows:
        assert row["status"] == "read" and not row["win32_error"]
        raw = row["trace_cpuid"]
        assert all(raw[key] is value for key, value in zip(FEATURES, expected(raw), strict=True))

    summaries = {}
    for row in report["capabilities"]:
        assert row["validation"] == "not_performed_for_target_environment"
        if row["backend"] != "cpuid":
            assert row["availability"] == row["availability_scope"] == "not_probed"
            assert "cpuid_evidence" not in row
            continue
        feature = row["operation"]
        flags = [r["trace_cpuid"][feature] for r in rows]
        assert row["availability_scope"] == "local_cpu_advertisement_only"
        assert row["cpuid_evidence"] == dict(advertised=flags.count(True), not_advertised=flags.count(False),
                                            unknown=flags.count(None))
        summary = ("partial" if None in flags else "advertised_all" if all(flags)
                   else "advertised_subset" if any(flags) else "not_advertised")
        assert row["availability"] == summary
        assert row["probe_stages"] == dict(source_opened="not_probed", sample_read="passed",
                                           layout_qualified="not_probed", semantic_validation="not_probed",
                                           environment_regression="not_performed")
        summaries[feature] = summary
    assert set(summaries) == set(FEATURES)
    passed = summaries[required] == "advertised_all" if required else "partial" not in summaries.values()
    assert probe["cpuid_check_passed"] is passed
    return passed, len(rows), summaries


def first_byte(child):
    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            return pool.submit(child.stdout.read, 1).result(timeout=45)
        except BaseException:
            child.kill()
            child.wait(timeout=10)
            raise


def restricted_child(exe):
    # This process exits after the test. Only narrow its own affinity.
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.GetCurrentProcess.restype = ctypes.c_void_p
    api.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    api.GetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                                           ctypes.POINTER(ctypes.c_size_t)]

    def masks(handle):
        allowed, system = ctypes.c_size_t(), ctypes.c_size_t()
        assert api.GetProcessAffinityMask(handle, ctypes.byref(allowed), ctypes.byref(system))
        return allowed.value, system.value

    current = api.GetCurrentProcess()
    allowed, system = masks(current)
    if api.GetActiveProcessorGroupCount() != 1 or allowed != system or system.bit_count() < 2:
        print("Inherited affinity control needs one unrestricted group with at least two CPUs")
        return
    for cpu in (system & -system, 1 << (system.bit_length() - 1)):
        assert api.SetProcessAffinityMask(current, cpu)
        assert masks(current) == (cpu, system)
        for extra in ([], ["--require-all", "intel_pt_memory"]):
            with subprocess.Popen([exe, *ARGS, *extra], stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as child:
                try:
                    # The report exceeds the pipe buffer. Inspect the child after
                    # sampling, before its blocked write can finish.
                    first = first_byte(child)
                    assert first == b"{" and child.poll() is None
                    observed = masks(int(child._handle))
                    tail, err = child.communicate(timeout=30)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=10)
            assert observed == (cpu, system), "worker widened inherited process affinity"
            assert child.returncode == 1 and not err
            data = json.loads(first + tail)
            probe = data["probe"]
            assert probe["status"] == "incomplete" and probe["cpuid_check_passed"] is False
            assert probe["cpu_masks_before"] == probe["cpu_masks_after"] == [str(system)]
            rows = probe["trace_processors"]
            assert len(rows) == system.bit_count()
            assert {1 << row["number"] for row in rows if row["group"] == 0} == {
                1 << index for index in range(64) if system & (1 << index)}
            for row in rows:
                if cpu & (1 << row["number"]):
                    assert row["status"] == "read" and row["trace_cpuid"] is not None
                else:
                    assert row["status"] == "outside_affinity" and row["trace_cpuid"] is None
            caps = [r for r in data["capabilities"] if r["backend"] == "cpuid"]
            assert len(caps) == 3
            for cap in caps:
                assert cap["availability"] == "partial" and cap["probe_stages"]["sample_read"] == "failed"
                assert cap["cpuid_evidence"]["unknown"] >= len(rows) - 1
            assert masks(current) == (cpu, system)
    print("Four inherited-affinity checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    exe = parser.parse_args().exe.resolve(strict=True)
    audit = run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]
    for required in (None, *FEATURES):
        result = invoke(exe, *ARGS, *(["--require-all", required] if required else []))
        assert not result.stderr and result.stdout
        report = json.loads(result.stdout)
        passed, processors, summaries = inspect(report, required)
        assert result.returncode == int(not passed)
        for raw in (result.stdout, json.dumps(report["probe"]["trace_processors"]).encode()):
            assert "private-runtime-probe" in {hit["rule"] for hit in audit("log.txt", raw)}
        print(required or "inventory", processors, summaries, "exit", result.returncode)

    invalid = (["--require-all"], ["--require-all", "other"], ["--require-all", ""],
               ["--require-all", FEATURES[0], "extra"], ["--probe"], ["--probe-etl"], ["--probe-dump"],
               ["--probe-trace-cpu"], ["--allow-residency"])
    for extra in invalid:
        result = invoke(exe, *ARGS, *extra)
        assert result.returncode == 1 and not result.stdout and b"usage" in result.stderr
    for mode in ("offline", "observe", "collect", "lab"):
        result = invoke(exe, "--mode", mode, *ARGS)
        assert result.returncode and b"trace_processors" not in result.stdout
    with subprocess.Popen([exe, *ARGS], stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as proc:
        try:
            assert first_byte(proc) == b"{"
            proc.stdout.close()
            assert proc.wait(timeout=30) == 2
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
    subprocess.run([sys.executable, "-I", "-B", "-c",
                    "import runpy,sys; runpy.run_path(sys.argv[1])['restricted_child'](sys.argv[2])",
                    str(Path(__file__).resolve()), exe], check=True, timeout=240)
    print("Trace CPU CLI passed: four reports, nine invalid forms, four restricted modes and a closed pipe")


if __name__ == "__main__":
    main()
