"""Export records from the enrolled local Windows channel and retain the signed original."""
from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import sys
import tempfile
import time

import event_source_provenance as source
from etl_reader_process import WindowsFiles
from file_read_scope import canonical, signing_key
from owned_module_benchmark import check, sha
import retained_corpus as archive
from saved_etl_comparison import local_path, outputs_safe


def export_channel(channel, query, path, *, library=None):
    from ctypes import wintypes as w
    fn = (library if library is not None else ctypes.WinDLL("wevtapi", use_last_error=True)).EvtExportLog
    fn.argtypes, fn.restype = [w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.DWORD], w.BOOL
    if not fn(None, channel, query, str(path), 1):  # EvtExportLogChannelPath, local session
        error = ctypes.get_last_error()
        check(error != 0, "Windows export failed without an error code")
        return error
    return None


def capture(args, plan_raw, plan):
    check(os.name == "nt", "local event channel acquisition requires Windows")
    name = args.event_source_slot
    check(name in plan["exports"], "unregistered channel export slot")
    slot = plan["exports"][name]
    dns = source.local_dns_name(plan["capture_nonce"])
    instance_plan = plan["schema"] == source.PLAN
    host = source.local_instance(plan["capture_nonce"]) if instance_plan else dns
    check(host == slot["host_sha256"], "current computer differs from the enrolled exporter host")
    target, key_path = map(local_path, (args.export_event_source, args.native_signing_key))
    files = WindowsFiles()
    with ExitStack() as stack:
        parents = set()
        for path in (target.parent, key_path.parent):
            files.parents(stack, path, parents)
        check(not os.path.lexists(target), "choose a new export package path")
        held_key = stack.enter_context(files.hold(key_path))
        if not outputs_safe((), held_key):
            raise archive.OutputCollision("output aliases the exporter key")
        key = signing_key(held_key)
        public = key.public_key().public_bytes_raw()
        check(sha(public) == slot["key_sha256"], "signing key differs from the enrolled exporter")
        stage = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=target.parent, prefix=".kn-evtx-")))
        files.parents(stack, stage, parents)
        evtx = stage / "channel.evtx"
        query = source.export_query(slot)
        started = time.time_ns()
        tick = time.monotonic_ns()
        error = export_channel(slot["channel"], query, evtx)
        elapsed = time.monotonic_ns() - tick
        ended = time.time_ns()
        members = {}
        artifact, length, count, status = None, 0, None, "export_failed"
        if error is None:
            held = stack.enter_context(files.hold(evtx))
            length = os.fstat(held.fileno()).st_size
            check(0 < length <= source.MAX_EXPORT, "channel export exceeds the size limit")
            raw = held.read(length)
            check(len(raw) == length, "incomplete local channel export")
            artifact = sha(raw)
            status, count, _, _ = source.inspect_range(raw, slot, plan["capture_nonce"], dns)
            del raw
            members[artifact] = evtx
        body = dict(acquisition_plan_sha256=sha(plan_raw), slot=name, capture_nonce=plan["capture_nonce"], host_sha256=host,
                    os_build=sys.getwindowsversion().build, method="EvtExportLogLocalChannel", query=query,
                    started_unix_ns=str(started), ended_unix_ns=str(ended), elapsed_ns=str(elapsed),
                    artifact_sha256=artifact, artifact_bytes=length, win32_error=error)
        schema = source.EXPORT if instance_plan else source.DNS_EXPORT
        if instance_plan:
            body["dns_name_sha256"] = dns
        signed = canonical(dict(schema=schema, public_key=public.hex(), body=body,
                                signature=key.sign(schema.encode() + b"\0" + canonical(body)).hex()))
        result = archive.seal(target, plan_raw, signed, list(members.values()), members.keys(), require_all=True)
    return dict(schema="kn.windows_event_export_capture.v1", package_sha256=result["package_sha256"],
                host_plan_sha256=args.event_host_plan[1], acquisition_plan_sha256=body["acquisition_plan_sha256"],
                slot=name, artifact_sha256=artifact, status=status,
                allocated_records=count, win32_error=error), int(status != "complete")
