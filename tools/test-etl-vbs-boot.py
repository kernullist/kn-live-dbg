"""Check saved VBS boot decisions against Windows System records, native maps and TDH trace evidence."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
from urllib.request import urlopen
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
WININIT = runpy.run_path(str(HERE / "test-etl-wininit.py"))
CI = WININIT["CI"]
run, read, pin = CI["run"], CI["read"], CI["pin"]
FLAGS = {1: "vbs_enabled", 2: "vsm_required", 4: "secure_boot", 8: "iommu_protection", 16: "mmio_nx", 32: "strong_msr_filtering",
         64: "mandatory", 128: "hvci", 256: "hvci_strict", 512: "boot_chain_signer_soft_enforced",
         1024: "boot_chain_signer_hard_enforced", 8192: "measured_launch"}
DISABLED = ["disabled", "hyperv_opt_out", "uefi_opt_out", "secure_boot_disabled", "dma_protection_unavailable", "hypervisor_unavailable",
            "vbs_initialization_failed", "hardware_constraints", "anti_rollback_policy_missing"]
ENABLED = ["vbs_registry_configuration", "hyperv", "locked_vbs_configuration", "code_integrity_policy", "velocity", "hardware_constraints"]
MANIFESTS = {17134: "7645260fd445d93cdaa3364ad39b8b26aa16e1a9fc38fe23ae7e9ee864677de0",
             18990: "4211e8abc1f1c5c89d92a1947e1004b53ace05e369e52568e068d586eb8614d7"}
PUBLIC_RECEIPTS = {"museum": "6d8a5d9a71db1ae51fbe0ffbec14dcc8e1567cb1c514363fcc67a721adea822a",
                   "rdp": "32058cf03e89b2242db504e07cd37592dd82e2dc95792e8750a2ce223a9507a6",
                   "system": "4fabce1e9770e6e10970c61421a1571d6a7927a470a4b1c369a4956d6c7fe649"}


def originals(archive, export=False):
    args = ["pwsh", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", HERE / "test-vbs-boot-oracle.ps1", "-Archive", archive]
    if export:
        args.append("-Export")
    return json.loads(subprocess.check_output(args, encoding="utf-8-sig", timeout=120))


def selection(archive, anchor, policy):
    return ["--boot-evtx", archive, "--event-sha256", pin(archive), "--record-id", str(anchor), "--vbs-boot-record-id", str(policy)]


def projected(r):
    reason, bits = r["reason"], r["policy"]
    enabled = reason in range(100, 100 + len(ENABLED))
    disabled = reason in range(len(DISABLED))
    return dict(provider_guid="15ca44ff-4d7a-4baa-bba5-0998955e531e", channel="System", event_id=r["event"], version=0,
                time_created_filetime=r["ticks"], rendered_xml_utf16le_sha256=r["xml_sha256"], boot_status_value=r["status"],
                enable_disable_reason_value=reason, enable_disable_reason=ENABLED[reason-100] if enabled else DISABLED[reason] if disabled else None,
                reason_indicates_enabled=True if enabled else False if disabled else None, vsm_policy_value=bits,
                vsm_policy_flags=[v for k,v in FLAGS.items() if bits & k], unknown_vsm_policy_bits=bits & ~sum(FLAGS))


def maps(tdh):
    fields, observed = {}, {}
    for line in run([tdh, "--vbs-boot-maps"]).decode().splitlines():
        event, field, *value = line.split("\t")
        key = (int(event), field)
        if value == ["uint32"]:
            fields.setdefault(int(event), []).append(field)
        else:
            observed.setdefault(key, {})[int(value[0])] = value[1].strip()
    assert fields == {i: ["Status", "EnableDisableReason", "VsmPolicy"] for i in (153,156)}
    for i in fields:
        reasons = observed[i,"EnableDisableReason"]
        assert set(range(7)) | set(range(100,105)) <= reasons.keys()
        assert {0,*FLAGS} <= observed[i,"VsmPolicy"].keys()
        for code, label in reasons.items():
            if label.startswith(("enabled", "disabled")) and (code in range(len(DISABLED)) or code in range(100,100+len(ENABLED))):
                assert label.startswith("enabled") == (code >= 100)
    print("Installed TDH fields and maps", {i: [len(observed[i,k]) for k in ("EnableDisableReason","VsmPolicy")] for i in fields}, flush=True)


def historic(folder, download):
    revision = "d5f68e8acda5da154ab44e405b610dd8c2ba1164"
    if download:
        folder.mkdir(parents=True, exist_ok=True)
    for build, sha in MANIFESTS.items():
        path = folder / f"kernelboot-{build}.xml"
        if download and not path.exists():
            url = f"https://raw.githubusercontent.com/repnz/etw-providers-docs/{revision}/Manifests-Win10-{build}/Microsoft-Windows-Kernel-Boot.xml"
            with urlopen(url, timeout=45) as res:
                data = res.read(262145)
            assert len(data) <= 262144 and hashlib.sha256(data).hexdigest() == sha
            with path.open("xb") as out:
                out.write(data)
        assert path.stat().st_size <= 262144 and pin(path) == sha
        doc = ElementTree.parse(path)
        provider = doc.find(".//{*}provider")
        assert provider.get("guid").lower() == "{15ca44ff-4d7a-4baa-bba5-0998955e531e}"
        templates = {t.get("tid"): [f.get("name") for f in t.findall("{*}data") if f.get("inType") == "win:UInt32"]
                     for t in provider.findall("{*}templates/{*}template")}
        selected = {int(e.get("value")): templates[e.get("template")] for e in provider.findall("{*}events/{*}event")
                    if e.get("value") in ("153","156") and e.get("version") == "0"}
        assert selected == {i: ["Status","EnableDisableReason","VsmPolicy"] for i in (153,156)}
        bitmap = provider.find(".//{*}bitMap[@name='VsmPolicyMap']")
        strings = {s.get("id"): s.get("value") for s in doc.findall(".//{*}string")}
        labels = {int(k.get("value"), 0): strings[k.get("message")[9:-1]].casefold().replace(" ", "_") for k in bitmap}
        assert labels == {0: "none", **FLAGS}
    print("Both pinned Windows 10 manifests agreed on the two layouts and twelve policy bits.", flush=True)


def controls(tdh):
    cases = {k: json.loads(v)["vbs_boot_policy"] for k,v in (s.split(" ",1) for s in run([tdh,"--vbs-boot-cases"]).decode().splitlines())}
    count = len(cases)
    for code, label in [*enumerate(DISABLED), *enumerate(ENABLED, 100)]:
        case = cases.pop(f"reason_{code}")
        fields = case["recorded_event"]
        assert fields["enable_disable_reason_value"] == code and fields["enable_disable_reason"] == label
        assert fields["reason_indicates_enabled"] is (code >= 100) and case["vbs_enabled_as_reported_at_boot"] is (code >= 100)
    for bit in (0, *FLAGS):
        case = cases.pop(f"flag_{bit}")
        fields = case["recorded_event"]
        assert fields["vsm_policy_value"] == bit and fields["vsm_policy_flags"] == ([FLAGS[bit]] if bit else [])
        assert fields["unknown_vsm_policy_bits"] == 0 and case["vbs_enabled_as_reported_at_boot"] is True
    base = {"match","at_boot","at_start","at_end","case","private_header","width32"}
    special = {"warning":"recorded_vbs_boot_warning","unknown_reason":"unrecognized_enable_disable_reason",
               "unknown_bits":"unrecognized_vsm_policy_bits","nonzero":"nonzero_boot_status","gap":"record_not_found",
               "interrupted":"record_read_incomplete","no_anchor":"record_not_found","no_policy":"record_not_found"}
    excluded = set("before_boot after_end end_disagrees reversed other_host short_host mixed_hosts other_logger loss duplicate api_time unterminated skipped rotation mixed_width cpu_width wrong_build wrong_minor one_tick policy_other_host".split())
    assert cases.keys() == base | excluded | special.keys() | {"disabled"}
    for k,r in cases.items():
        linked = k in base | {"disabled","unknown_bits","unknown_reason","nonzero","warning"}
        assert r["linked_to_etl_boot"] is linked and r["vbs_running_at_trace_end"] is r["vtl_visibility"] is None, k
        assert r["vbs_enabled_as_reported_at_boot"] is (True if k in base | {"unknown_bits"} else False if k=="disabled" else None), k
        if k in base | {"disabled"}:
            assert r["status"] == "matched_recorded_vbs_boot_policy"
        if k in special:
            assert r["status"] == special[k], k
    assert cases["unknown_bits"]["recorded_event"]["unknown_vsm_policy_bits"] == 0x80000000
    for k in ("end_disagrees", "reversed", "mixed_width", "cpu_width"):
        assert cases[k]["boot_anchor_qualified"] is False, k
    assert cases["disabled"]["recorded_event"]["vsm_policy_flags"] == ["vbs_enabled","vsm_required","hvci","boot_chain_signer_soft_enforced","measured_launch"]
    print("VBS boot binding, native reason and policy bit cases", count, flush=True)


def compare(exe, tdh, etl, archive, rows, baseline=None):
    base = CI["request"](exe, etl)
    digests, modes, decisions = [], Counter(), Counter()
    windows = {host: CI["original_window"](tdh,etl,host) for host in {r["computer"] for r in rows}}
    for r in rows:
        a = r["anchor"]
        assert a and 0 < int(r["id"])-int(a["id"]) <= 64
        assert [int(i["id"]) for i in r["interior"]] == list(range(int(a["id"])+1,int(r["id"])))
        assert all(i["same_host"] and i["system"] for i in r["interior"])
        boundaries = {("Microsoft-Windows-Kernel-General", j) for j in (1, 12, 13)}
        boundaries.update({("Microsoft-Windows-Kernel-Power", 41), ("Microsoft-Windows-Kernel-Boot", 153), ("Microsoft-Windows-Kernel-Boot", 156)})
        assert all((i["provider"], i["event"]) not in boundaries for i in r["interior"])
        cmd = base + selection(archive,a["id"],r["id"])
        old = read(cmd[:-2])
        if baseline:
            assert run([baseline,*cmd[1:-2]],(0,1)) == run(cmd[:-2],(0,1))
        p = read(cmd)
        assert p["schema"] == "kn.etl_platform.v12" and p["source_evidence_sha256"]
        other = dict(p["source"])
        boot = other["boot_revision"]
        v = other.pop("vbs_boot_policy")
        assert boot["evtx_pin_revalidated"] and boot["evtx_sha256"] == pin(archive)
        assert v["schema"] == "kn.etl_vbs_boot.v1" and v["boot_record_id"] == a["id"] and v["policy_record_id"] == r["id"]
        assert v["event_status"] == "read" and v["record_reads_complete"] and v["recorded_event"] == projected(r)
        assert v["system_record_interval"] == dict(status="continuous_saved_system_records", checked_intermediate_records=len(r["interior"]),
                                                  first_issue_record_id=None, issue_event_id=None, win32_status=None)
        (ordinal,start,capture,end), computers = windows[r["computer"]]
        t = int(r["ticks"])
        assert v["boot_header_record"]["record"] == ordinal
        assert v["recorded_time_bounds"] == dict(boot_filetime=str(start), start_filetime=str(capture), end_filetime=str(end))
        relation = ("before_recorded_boot" if t < start else "between_boot_and_trace_start" if t < capture else
                    "within_trace" if t <= end else "after_trace_end")
        assert v["recorded_time_relation"] == relation
        same = bool(computers[0][1]) if computers else None
        assert all(bool(value)==same for _,value in computers) and v["same_recorded_computer"] is same
        bound = bool(same and start==int(a["start"]) and boot["same_recorded_build"])
        assert v["boot_anchor_qualified"] is bound
        linked = bound and start<=t<=end
        assert v["linked_to_etl_boot"] is linked
        expected = projected(r)["reason_indicates_enabled"] if linked and r["event"] == 153 and r["status"] == 0 else None
        assert v["vbs_enabled_as_reported_at_boot"] is expected
        if expected is not None:
            decisions["enabled" if expected else "disabled"] += 1
        assert v["vbs_running_at_trace_end"] is v["vtl_visibility"] is None
        other["status"] = old["source"]["status"]
        assert other == old["source"]
        receipt=p["source_evidence_sha256"]
        assert read(cmd+["--check-platform",receipt])["verification"]=="matched"
        assert read(cmd+["--check-platform",old["source_evidence_sha256"]],(1,))["verification"]=="mismatch"
        digests.append(receipt)
        modes[v["status"]]+=1
    return hashlib.sha256(("\n".join(digests)+"\n").encode("ascii")).hexdigest(), modes, decisions


def failure_cases(exe, etl, archive, row, root):
    base = CI["request"](exe,etl)
    a,r = row["anchor"]["id"],row["id"]
    cmd = base+selection(archive,a,r)
    receipt=read(cmd)["source_evidence_sha256"]
    for args in (cmd[:-1], cmd[:-1]+["0"], cmd[:-1]+[a], cmd+cmd[-2:], base+cmd[-2:], cmd[:-1]+["18446744073709551616"]):
        run(args,(2,))
    high="18446744073709551615"
    no_policy=read(base+selection(archive,a,high),(1,))
    assert no_policy["source"]["vbs_boot_policy"]["recorded_event"] is None and no_policy["source_evidence_sha256"]
    no_anchor=read(base+selection(archive,high,r),(1,))
    assert no_anchor["source"]["vbs_boot_policy"]["recorded_event"]==projected(row) and no_anchor["source_evidence_sha256"]
    if row["interior"]:
        wrong_source = read(base + selection(archive, a, row["interior"][0]["id"]), (1,))
        unexpected = wrong_source["source"]["vbs_boot_policy"]
        assert unexpected["event_status"] in ("different_event_source", "unsupported_event_template") and unexpected["recorded_event"] is None
        cropped=root/"endpoints.evtx"
        run(["wevtutil","epl",archive,cropped,"/lf:true",f"/q:*[System[EventRecordID='{a}' or EventRecordID='{r}']]"])
        cut=base+selection(cropped,a,r)
        p = read(cut, (1,))
        v = p["source"]["vbs_boot_policy"]
        assert v["recorded_event"]==projected(row) and v["system_record_interval"]["status"]=="record_not_found"
        assert v["system_record_interval"]["first_issue_record_id"]==str(int(a)+1) and v["record_reads_complete"] and not v["linked_to_etl_boot"]
        assert read(cut+["--check-platform",p["source_evidence_sha256"]],(1,))["verification"]=="matched"
    for option in ("--sha256","--event-sha256"):
        wrong = cmd.copy()
        wrong[wrong.index(option)+1] = "0"*64
        p=read(wrong+["--check-platform",receipt],(1,))
        assert p["verification"]=="unavailable" and p["source_evidence_sha256"] is None
    copy = root / "guarded.evtx"
    shutil.copyfile(archive, copy)
    verify=base+selection(copy,a,r)+["--check-platform",receipt]
    with copy.open("r+b"):
        assert read(verify,(1,))["verification"]=="unavailable"
    assert read(verify)["verification"]=="matched"
    broken = root / "damaged.evtx"
    broken.write_bytes(b"ElfFile"+bytes(65536))
    p=read(base+selection(broken,a,r)+["--check-platform",receipt],(1,))
    assert p["verification"]=="unavailable" and not p["source"]["vbs_boot_policy"]["record_reads_complete"]
    CI["guard_outputs"](cmd,root,(etl,archive))
    print("Both pins, eight output aliases, missing endpoints, archive access and syntax controls passed.", flush=True)


def museum_wininit(exe, etl, archive, policies):
    guard = WININIT["original"](archive)["rows"]
    base = CI["request"](exe, etl)
    starts = [int(r["anchor"]["id"]) for r in policies]
    shapes = Counter()
    for r, end in zip(policies, [*starts[1:], 2**64], strict=True):
        anchor = r["anchor"]["id"]
        original = [w for w in guard if int(anchor) < int(w["record"]) < end]
        assert all(w["computer"] == r["computer"] and int(w["ticks"]) >= int(r["anchor"]["start"]) for w in original)
        shapes[tuple((w["event"], w["fields"].get("Config")) for w in original)] += 1
        opts = selection(archive, anchor, r["id"])
        wininit = WININIT["selection"](archive, [w["record"] for w in original])
        before = read(base + opts[:-2] + wininit)
        after = read(base + opts + wininit)
        source = dict(after["source"])
        vbs = source.pop("vbs_boot_policy")
        assert vbs["recorded_event"] == projected(r) and vbs["recorded_event"]["reason_indicates_enabled"] is True
        assert before["schema"] == "kn.etl_platform.v11" and source == before["source"]
        got = source["credential_guard"]["records"]
        assert [w["recorded_event"] for w in got] == [WININIT["projected"](w) for w in original]
        assert read(base + opts + wininit + ["--check-platform", after["source_evidence_sha256"]])["verification"] == "matched"
    assert shapes == {((14,0),): 5, ((14,2),(13,None)): 1}
    for a, r, expected in ((policies[1]["anchor"], policies[0], "endpoint_record_order_conflict"),
                           (policies[0]["anchor"], policies[1], "record_distance_limit"),
                           (policies[0]["anchor"], policies[-1], "endpoint_computer_mismatch")):
        cmd = base + selection(archive, a["id"], r["id"])
        p = read(cmd, (1,))
        assert p["source"]["vbs_boot_policy"]["status"] == expected and p["source"]["vbs_boot_policy"]["recorded_event"] == projected(r)
        assert read(cmd + ["--check-platform", p["source_evidence_sha256"]], (1,))["verification"] == "matched"
    print("Six enabled VBS policy records coexisted with five disabled Credential Guard configurations and one configuration followed by startup.", flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("exe","oracle"):
        p.add_argument("--"+k,required=True,type=Path)
    for k in ("etl","archive","baseline-exe","public-corpus","manifest-dir"):
        p.add_argument("--"+k,type=Path)
    p.add_argument("--download",action="store_true")
    p.add_argument("--with-kernel",action="store_true")
    args=p.parse_args()
    assert args.etl or args.with_kernel
    maps(args.oracle)
    controls(args.oracle)
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        if args.manifest_dir or args.download:
            historic(args.manifest_dir or root,args.download)
        if args.public_corpus or args.download:
            for trace,name,archive in WININIT["public_inputs"](args.public_corpus or root,args.download):
                rows=originals(archive)["policies"]
                assert len(rows)=={"museum":6,"rdp":1,"system":3}[name]
                expected=(0,100,8835) if name=="museum" else (0,0,0)
                assert all(r["event"]==153 and (r["status"],r["reason"],r["policy"])==expected for r in rows)
                digest, modes, decisions = compare(args.exe, args.oracle, trace, archive, rows)
                assert modes == {"selected_boot_not_matched_to_etl": len(rows)} and digest == PUBLIC_RECEIPTS[name] and not decisions
                print("Public VBS boot archive",name,"records",len(rows),"receipt set SHA-256",digest,flush=True)
                if name == "museum":
                    museum_wininit(args.exe, trace, archive, rows)
        etl=CI["BOOT"]["kernel_trace"](root) if args.with_kernel else args.etl
        archive=args.archive.resolve() if args.archive else root/"system.evtx"
        rows=originals(archive,not args.archive)["policies"]
        assert rows
        _, modes, decisions = compare(args.exe, args.oracle, etl, archive, rows, args.baseline_exe)
        print("Original boot records", len(rows), "outcomes", dict(modes), "linked decisions", dict(decisions), flush=True)
        if args.with_kernel:
            assert modes["matched_recorded_vbs_boot_policy"]>0
        failure_cases(args.exe,etl,archive,next((r for r in rows if r["interior"]),rows[-1]),root)


if __name__=="__main__":
    main()
