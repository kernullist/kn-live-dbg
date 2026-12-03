"""Compare saved Code Integrity evaluations with Windows Event Log and an owned resource-only DLL."""
import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
CI = runpy.run_path(str(HERE / "test-etl-ci-policy.py"))
BOOT, pin, read = CI["BOOT"], CI["pin"], CI["read"]


def check_resource(data):
    assert 512 <= len(data) <= 65536 and data[:2] == b"MZ"
    nt, = struct.unpack_from("<I", data, 60)
    machine, sections, _, _, _, opt_size, flags = struct.unpack_from("<HHIIIHH", data, nt + 4)
    opt = nt + 24
    assert data[nt:nt+4] == b"PE\0\0" and machine == 0x8664 and 1 <= sections <= 3 and flags & 0x2000
    assert opt_size == 240 and struct.unpack_from("<H", data, opt)[0] == 0x20b
    assert struct.unpack_from("<I", data, opt + 16)[0] == 0 and struct.unpack_from("<I", data, opt + 108)[0] == 16
    for i in range(16):
        address, size = struct.unpack_from("<II", data, opt+112+8*i)
        if i == 2:
            assert address and size
        elif i != 6:
            assert (address, size) == (0, 0)
    for i in range(sections):
        start = opt + opt_size + 40*i
        assert data[start:start+8].rstrip(b"\0") in (b".rsrc", b".rdata")
        assert not struct.unpack_from("<I", data, start+36)[0] & 0xa0000020  # code, executable or writable
    assert b"KnLiveDbg CI evaluation resource" in data


def attempt_owned_fixture(path, expected, mode):
    # Only a resource-only image with no entry point, executable section, imports or TLS can reach the loader.
    assert mode in (0, 1) and path.name.startswith("kn-ci-") and path.suffix == ".dll"
    win = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    def api(name, result, *args):
        f = getattr(win, name)
        f.argtypes, f.restype = args, result
        return f
    handle = wintypes.HANDLE
    open_file = api("CreateFileW",handle,wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,handle,wintypes.DWORD,wintypes.DWORD,handle)
    close = api("CloseHandle",wintypes.BOOL,handle)
    load = api("LoadLibraryExW",handle,wintypes.LPCWSTR,handle,wintypes.DWORD)
    free = api("FreeLibrary",wintypes.BOOL,handle)
    get_process = api("GetCurrentProcess",handle)
    get_policy = api("GetProcessMitigationPolicy",wintypes.BOOL,handle,ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t)
    set_policy = api("SetProcessMitigationPolicy",wintypes.BOOL,ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t)
    lease = open_file(str(path),0x80000000,1,None,3,0x00200000,None)
    assert lease and lease != ctypes.c_void_p(-1).value
    try:
        data = path.read_bytes()
        check_resource(data)
        assert hashlib.sha256(data).hexdigest() == expected
        current = wintypes.DWORD()
        assert get_policy(get_process(),8,ctypes.byref(current),4)
        original = current.value
        if mode:
            flags = wintypes.DWORD(original | mode)
            assert set_policy(8,ctypes.byref(flags),4) and get_policy(get_process(),8,ctypes.byref(current),4)
            assert current.value & mode and current.value & original == original
        module = load(str(path),None,0x800)
        err = 0 if module else ctypes.get_last_error()
        if module:
            assert free(module)
        print(json.dumps(dict(original=original, policy=current.value, loaded=bool(module), error=err)))
    finally:
        assert close(lease)


def selection(archive, record):
    return ["--ci-evaluation-evtx", archive, "--ci-evaluation-sha256",pin(archive),"--ci-evaluation-record-id",str(record)]


def oracle(archive, leaf=None, only=None):
    cmd = ["pwsh","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File", HERE/"test-ci-evaluation-oracle.ps1",
           "-Archive",archive]
    if leaf:
        assert not archive.exists()
        cmd += ["-ExportLeaf",leaf]
    if only:
        cmd += ["-WitnessOnly",str(only)]
    return json.loads(subprocess.check_output(cmd,timeout=90,encoding="utf-8-sig"))


def compare_archive(exe, etl, archive, saved, tdh, baseline=None, in_trace=False):
    rows, hosts = saved["rows"], saved["computers"]
    windows = {host: CI["original_window"](tdh, etl, host) for host in set(hosts.values())}
    base = CI["request"](exe,etl)
    old = read(base)
    if baseline:
        assert CI["run"](base,(0,1)) == CI["run"]([baseline,*base[1:]],(0,1))
    groups = {}
    for row in rows:
        groups.setdefault((hosts[row["event_record_id"]].casefold(), row["activity_id"]), []).append(row)
    matched = missing_anchor = missing_signatures = 0
    for selected in rows:
        args = base+selection(archive,selected["event_record_id"])
        result = read(args)
        source = dict(result["source"])
        ev = source.pop("ci_evaluation")
        assert result["schema"] == "kn.etl_platform.v10" and ev["schema"] == "kn.etl_ci_evaluation.v1"
        assert ev["event_status"] == "read" and ev["recorded_event"] == selected, (selected["event_id"],ev["event_status"])
        assert ev["evtx_pin_revalidated"] and ev["evtx_sha256"] == ev["expected_evtx_sha256"] == pin(archive)
        assert ev["evtx_bytes"] == archive.stat().st_size and ev["signer_at_load"] is ev["successful_driver_load"] is None
        group = ev["recorded_activity"]
        host = hosts[selected["event_record_id"]]
        members = groups[(host.casefold(), selected["activity_id"])]
        (ordinal, boot, start, end), computers = windows[host]
        assert ev["boot_header_record"]["record"] == ordinal
        assert ev["recorded_time_bounds"] == dict(boot_filetime=str(boot), start_filetime=str(start), end_filetime=str(end))
        when = int(selected["time_created_filetime"])
        relation = ("before_recorded_boot" if when < boot else "between_boot_and_trace_start" if when < start else
                    "within_trace" if when <= end else "after_trace_end")
        assert ev["recorded_time_relation"] == relation
        assert ev["retained_activity_in_boot_window"] is all(boot <= int(row["time_created_filetime"]) <= end for row in members)
        if computers:
            assert len({same for _, same in computers}) == 1
            assert ev["computer_record"]["record"] == computers[0][0] and ev["same_recorded_computer"] is bool(computers[0][1])
        else:
            assert ev["same_recorded_computer"] is ev["computer_record"] is None
        assert group["query_exhausted"] and group["selected_record_revisited"] and group["records"] == members
        sigs = [r["manifest_fields"] for r in members if r["event_id"] == 3089]
        anchors = [r for r in members if r["event_id"] != 3089]
        assert group["decision_records"] == len(anchors) and group["signature_records"] == len(sigs)
        assert group["unresolved_records"] == 0 and group["requested_driver_leaf_matches"] is group["supplied_driver_flat_sha256_matches"] is None
        if not sigs:
            assert group["status"] == ev["status"] == "missing_signature_records"
            missing_signatures += 1
        elif not anchors:
            assert group["status"] == ev["status"] == "missing_evaluation_record"
            missing_anchor += 1
        else:
            n = sigs[0]["TotalSignatureCount"]
            assert all(s["TotalSignatureCount"] == n for s in sigs)
            assert sorted(s["Signature"] for s in sigs) == list(range(n or 1)) and group["reported_unsigned"] is (n == 0)
            assert group["status"] == "complete_recorded_activity"
            if ev["same_recorded_computer"] is False:
                assert ev["status"] == "recorded_computer_mismatch"
            if in_trace:
                assert ev["status"] == "matched_recorded_activity_computer_and_time" and ev["same_recorded_computer"]
                assert ev["recorded_time_relation"] == "within_trace" and ev["retained_activity_in_boot_window"]
                assert source["status"] == old["source"]["status"]
            matched += 1
        source["status"] = old["source"]["status"]
        assert source == old["source"]
        digest = result["source_evidence_sha256"]
        assert digest and read(args+["--check-platform",digest])["verification"] == "matched"
        assert read(args+["--check-platform",old["source_evidence_sha256"]], (1,))["verification"] == "mismatch"
    return matched,missing_anchor,missing_signatures


def load_control(root, fixture, mode):
    path = root/("kn-ci-"+uuid.uuid4().hex+".dll")
    shutil.copyfile(fixture,path)
    result = json.loads(subprocess.check_output([sys.executable,"-I","-B",__file__,"--attempt-fixture",path,pin(path),str(mode)],timeout=60))
    assert result["loaded"] is (mode == 0) and result["error"] == (0 if not mode else 577), result
    assert result["policy"] & mode == mode
    return path


def guards(exe, etl, archive, record, image, root):
    base = CI["request"](exe,etl)
    args = base+selection(archive,record)
    digest = read(args)["source_evidence_sha256"]
    with archive.open("r+b"):
        held = read(args+["--check-platform",digest],(1,))
        assert held["source_evidence_sha256"] is None and held["verification"] == "unavailable"
    assert read(args+["--check-platform",digest])["verification"] == "matched"
    missing = read(base+selection(archive,"18446744073709551615"),(1,))
    assert missing["source"]["ci_evaluation"]["event_status"] == "record_not_found" and missing["source_evidence_sha256"]
    for bad in (args[:-1], args+args[-6:], args[:-1]+["0"], args[:-1]+["18446744073709551616"]):
        CI["run"](bad,(2,))
    driver = base+["--driver-name","different.sys","--driver-record","1","--driver-file",image,"--driver-sha256",pin(image)]
    other = read(driver+selection(archive,record),(1,))
    ev = other["source"]["ci_evaluation"]
    assert ev["status"] == "recorded_driver_name_mismatch" and ev["recorded_activity"]["requested_driver_leaf_matches"] is False
    boot,policy,whql = [root/(n+".evtx") for n in ("boot","policy","whql")]
    for target in (boot,policy,whql):
        shutil.copyfile(archive,target)
    kernel,pdb,cat = root/"kernel.pe",root/"reference.pdb",root/"reference.cat"
    shutil.copyfile(image,kernel)
    pdb.write_bytes(b"pinned non-PDB control")
    cat.write_bytes(bytes.fromhex("3000"))
    full = base+["--boot-evtx",boot,"--event-sha256",pin(boot),"--record-id",record,
        "--kernel-build","--kernel-image",kernel,"--image-sha256",pin(kernel),"--kernel-pdb",pdb,"--pdb-sha256",pin(pdb),"--cpu-vendor",
        "--ci-policy-evtx",policy,"--policy-sha256",pin(policy),"--policy-record-id",record,
        "--whql-evtx",whql,"--whql-sha256",pin(whql),"--whql-record-id",record,*driver[len(base):],
        "--driver-signature","--driver-catalog",cat,"--catalog-sha256",pin(cat),*selection(archive,record)]
    partial = read(full,(1,))["source_evidence_sha256"]
    assert partial and read(full+["--check-platform",partial],(1,))["verification"] == "matched"
    for option in ("--sha256","--event-sha256","--image-sha256","--pdb-sha256","--policy-sha256","--whql-sha256",
                   "--driver-sha256","--catalog-sha256","--ci-evaluation-sha256"):
        changed = full.copy()
        changed[changed.index(option)+1] = "0"*64
        result = read(changed+["--check-platform",partial],(1,))
        assert result["source_evidence_sha256"] is None and result["verification"] == "unavailable",option
    CI["guard_outputs"](full,root,(etl,boot,kernel,pdb,policy,whql,image,cat,archive))
    print("Nine independent pin failures, 36 output aliases and writer recovery passed.",flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe",required=True,type=Path)
    p.add_argument("--resource",required=True,type=Path)
    p.add_argument("--oracle",required=True,type=Path,help="independent Windows TDH platform reader")
    for key in ("etl","archive","baseline-exe"):
        p.add_argument("--"+key,type=Path)
    p.add_argument("--with-kernel",action="store_true")
    a = p.parse_args()
    assert a.etl or a.with_kernel
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        load_control(root,a.resource,0)
        owned = []
        def evaluate():
            owned.append(load_control(root,a.resource,1))
        if a.with_kernel:
            etl = BOOT["kernel_trace"](root,workload=evaluate)
        else:
            evaluate()
            etl = a.etl
        archive = root/"owned.evtx"
        saved = oracle(archive,owned[0].name)
        rows = saved["rows"]
        anchors = [r for r in rows if r["event_id"] == 3033]
        sigs = [r for r in rows if r["event_id"] == 3089]
        assert len(anchors) == len(sigs) == 1 and len(rows) == 2
        assert anchors[0]["recorded_file_kind"] == "dll_extension" and sigs[0]["manifest_fields"]["TotalSignatureCount"] == 0
        assert compare_archive(a.exe,etl,archive,saved,a.oracle,a.baseline_exe,a.with_kernel) == (2,0,0)
        print("The resource-only DLL loaded in the control process. MicrosoftSignedOnly returned 577 and Windows recorded 3033 plus unsigned 3089.",
              "Host and capture window matched." if a.with_kernel else "Replayed against the supplied ETL.",flush=True)
        for label,row,want in (("decision",anchors[0],(0,0,1)),("signature",sigs[0],(0,1,0))):
            subset=root/(label+".evtx")
            one=oracle(subset,owned[0].name,row["event_record_id"])
            assert one["rows"] == [row] and compare_archive(a.exe,etl,subset,one,a.oracle) == want
        print("Selecting either record replayed both originals. Each one-record archive withheld the activity conclusion.",flush=True)
        guards(a.exe,etl,archive,anchors[0]["event_record_id"],owned[0],root)
        if a.archive:
            originals=oracle(a.archive)
            measured=compare_archive(a.exe,etl,a.archive,originals,a.oracle,a.baseline_exe)
            print("Saved records",len(originals["rows"]),"complete / missing decision / missing signatures",*measured,flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("This validation requires enabled Python assertions")
    if len(sys.argv) == 5 and sys.argv[1] == "--attempt-fixture":
        attempt_owned_fixture(Path(sys.argv[2]).resolve(),sys.argv[3],int(sys.argv[4]))
    else:
        main()
