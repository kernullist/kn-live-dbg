"""Compare saved kernel code and return positions with pinned, signer-verified AMD64 images."""
import argparse
from contextlib import ExitStack
import json
import os
import struct
import subprocess
import sys
import tempfile

from crash_image_reference import ReferenceImage, Unavailable, require
from crash_unwind import unwind
from etl_reader_process import WindowsFiles, file_hash, own_reader_lifetime
from owned_module_benchmark import encoded, sha
from retained_corpus import OutputCollision
from saved_etl_comparison import digest, local_path, outputs_safe, write_result
from windows_pe_trust import CATALOG_LIMIT, pinned_file, verify_image


MODES = {"fault": ("--fault-site", 7, "reported_fault_ip"),
         "exception": ("--exception-context", 8, "exception_ip"),
         "top": ("--whea-driver", 11, "saved_stack_top")}


def read_at(source, offset, length):
    source.seek(offset)
    data = source.read(length)
    require(len(data) == length, "short_saved_input")
    return data


def diagnosis(files, program, controller, dump, pin, mode, report):
    flag, version, role = MODES[mode]
    dump.seek(0)
    args = [str(program), "--mode", "offline", "--crash-diagnose", "-", "--sha256", pin, flag]
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen(args, executable=program, cwd=files.system_directory, stdin=dump, stdout=output,
                              stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW) as child:
            try:
                binding = files.image_binding(child.pid, controller, process_handle=int(child._handle))
                report["crash_reader_binding"] = binding
                require(binding["status"] == "matched", "reader_binding_unavailable")
                code = child.wait(timeout=90)
            except subprocess.TimeoutExpired:
                raise Unavailable("crash_reader_timeout") from None
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
        report["crash_reader_exit"] = code
        size = os.fstat(output.fileno()).st_size
        require(0 < size <= 2 << 20, "crash_reader_output_unavailable")
        data = read_at(output, 0, size)
    report["crash_report_sha256"] = sha(data)
    doc = json.loads(data)
    require(doc["schema"] == f"kn.crash_diagnosis.v{version}" and doc["dump_sha256"] == pin and
            doc["status"] == "matched_stop_data" and doc["dbgeng"]["calls"]["end_session"] == "0x0",
            "incompatible_diagnosis")
    window = doc["instruction_window"]
    report["crash_window_status"] = window["status"]
    require(code == 0 and window["status"] == "matched" and window["instruction_window_role"] == role,
            "saved_window_unavailable")
    return doc


def module_leaf(dump, entries, at, names, names_length):
    pointer, = struct.unpack_from("<I", entries, at)
    require(names <= pointer <= names+names_length-4 and not pointer % 2, "invalid_module_name")
    chars, = struct.unpack("<I", read_at(dump, pointer, 4))
    require(0 < chars <= 1024 and pointer+4+2*chars <= names+names_length, "invalid_module_name")
    name = read_at(dump, pointer+4, chars*2).decode("utf-16-le")
    leaf = name.replace("\\", "/").rsplit("/", 1)[-1]
    require("\0" not in name and leaf.isascii() and leaf, "invalid_module_name")
    return leaf.lower()


def saved_slices(dump, directory, blocks, ip, length):
    end, = struct.unpack("<I", read_at(dump, 0x2008, 4))
    raw = read_at(dump, directory, 16*blocks)
    values, offsets, conflict = [None]*length, [], False
    for index, (address, offset, n) in enumerate(struct.iter_unpack("<QII", raw)):
        lo, hi = max(ip, address), min(ip+length, address+n)
        if lo >= hi:
            continue
        require(offset >= directory+len(raw) and offset+n <= end and len(offsets) < 32, "invalid_saved_slice")
        pos = offset+lo-address
        data = read_at(dump, pos, hi-lo)
        offsets.append(dict(window_block_index=index, window_file_offset=pos, window_slice_start=lo-ip,
                            window_slice_size=hi-lo, window_slice_sha256=sha(data)))
        for i, value in enumerate(data, lo-ip):
            if values[i] not in (None, value):
                conflict = True
            values[i] = value
    return values, offsets, conflict


def saved_window(dump, doc, mode):
    """Re-read the module entry and the complete block set rather than trusting rendered offsets."""
    header = read_at(dump, 0, 0x2080)
    require(header[:8] == b"PAGEDU64" and struct.unpack_from("<I", header, 0x30)[0] == 0x8664 and
            struct.unpack_from("<I", header, 0xf98)[0] == 4, "unsupported_saved_layout")
    code, = struct.unpack_from("<I", header, 0x38)
    args = struct.unpack_from("<4Q", header, 0x40)
    if mode == "top":
        require(code == 0x124 and args[0] == 16 and doc["whea_driver"]["module_inventory"]["top_range_confirmed"] is True,
                "unconfirmed_saved_top")
        ip, = struct.unpack_from("<Q", header, 0x440)
        observed = doc["dbgeng"]["frames"][0]
        extent = observed["module"]["range"]
        require(observed["ip"] == hex(ip), "saved_top_conflict")
    else:
        if mode == "fault":
            require(code in (0xa, 0xd1, 0x50), "unexpected_fault_stop")
            ip, site = args[2 if code == 0x50 else 3], doc["fault_site"]
        else:
            require(code in (0x3b, 0x7e, 0x1000007e), "unexpected_exception_stop")
            ip, site = args[1], doc["exception_context"]
        ins = site["details"]["instruction"]
        require(site["complete"] is True and ins["address"] == hex(ip), "reported_location_conflict")
        extent = ins["module_query"]["range"]

    table, count, names, names_length = struct.unpack_from("<4I", header, 0x2030)
    end, = struct.unpack_from("<I", header, 0x2008)
    require(0 < count <= 4096 and 0x2080 <= table and table+144*count <= names and
            0 < names_length <= end-names and read_at(dump, end, 4) == b"TRGD", "invalid_module_directory")
    entries = read_at(dump, table, count*144)
    matches = []
    for at in range(0, len(entries), 144):
        base, _, size = struct.unpack_from("<QQI", entries, at+56)
        if base <= ip < base+size:
            matches.append((at, base, size))
    require(len(matches) == 1, "ambiguous_saved_module")
    at, base, size = matches[0]
    require(extent["base"] == hex(base) and extent["size"] == size, "saved_extent_conflict")
    leaf = module_leaf(dump, entries, at, names, names_length)
    checksum, = struct.unpack_from("<I", entries, at+0x80)
    stamp, = struct.unpack_from("<I", entries, at+0x88)
    require(checksum and stamp, "missing_build_fields")

    window = doc["instruction_window"]
    length = min(16, base+size-ip)
    directory, blocks = struct.unpack_from("<II", header, 0x2078)
    require(0 < blocks <= 1024 and names+names_length <= directory <= end-16*blocks, "invalid_saved_blocks")
    values, offsets, conflict = saved_slices(dump, directory, blocks, ip, length)
    require(not conflict, "inconsistent_saved_slices")
    require(window["window_table_offset"] == directory and window["window_block_count"] == blocks and
            None not in values and offsets == window["instruction_slices"] and
            length == window["window_requested_bytes"] == window["window_bytes_read"] and
            sha(bytes(values)) == window["saved_window_sha256"] == window["debugger_window_sha256"],
            "saved_window_conflict")
    return dict(triage_entry_offset=table+at, crash_image_base=base, crash_ip_rva=ip-base,
                window_table_offset=directory, window_block_count=blocks, window_slices=offsets,
                recorded_build=dict(leaf=leaf, image_size=size, checksum=checksum, timestamp=stamp)), bytes(values)


def checked_image(item, pin, catalog, policy, receipt):
    signature = verify_image(lambda *_: item, pin, catalog, policy)
    receipt["crash_reference_signature"] = signature
    require(signature["status"] == "verified", "unverified_reference")
    content = read_at(item[0], 0, item[2])
    require(sha(content) == pin, "image_changed")
    return ReferenceImage(content)


def build_fields(pe):
    return dict(leaf=pe.leaf, image_size=pe.size, checksum=pe.checksum, timestamp=pe.stamp)


def bind_modules(dump, location, pe, callers):
    table, count, names, names_length = struct.unpack("<4I", read_at(dump, 0x2030, 16))
    entries = read_at(dump, table, count*144)
    images = {location["triage_entry_offset"]: pe}
    for image, receipt in callers:
        matches = []
        require(image.checksum and image.stamp, "missing_caller_build")
        for at in range(0, len(entries), 144):
            size, = struct.unpack_from("<I", entries, at+0x48)
            checksum, = struct.unpack_from("<I", entries, at+0x80)
            stamp, = struct.unpack_from("<I", entries, at+0x88)
            if (size, checksum, stamp) != (image.size, image.checksum, image.stamp):
                continue
            if module_leaf(dump, entries, at, names, names_length) == image.leaf:
                matches.append(table+at)
        require(matches, "different_caller_build")
        require(len(matches) == 1 and matches[0] not in images, "ambiguous_caller_build")
        receipt["triage_entry_offset"] = matches[0]
        images[matches[0]] = image
    return images


def code_window(dump, location, image, base, rva):
    length = min(16, image.size-rva)
    values, parts, conflict = saved_slices(dump, location["window_table_offset"], location["window_block_count"],
                                           base+rva, length)
    covered = sum(v is not None for v in values)
    record = dict(unwind_ip_rva=rva, window_requested_bytes=length, window_covered_bytes=covered,
                  window_slices=parts, unwind_code_status="not_saved")
    if conflict:
        record["unwind_code_status"] = "conflicting_copies"
    elif covered:
        offset, _, expected, touched = image.normalized(base, rva, length)
        same = all(v is None or expected[i] == v for i, v in enumerate(values))
        record.update(reference_window_offset=offset, reference_normalized_sha256=sha(expected),
                      window_dir64_rvas=touched, unwind_code_status=(
                          "different" if not same else "matched" if covered == length else "partial"))
    return record


def compare(args, report, stack):
    files = WindowsFiles()
    pins = dict(reader=args.exe_sha256, dump=args.dump_sha256, image=args.image_sha256)
    paths = dict(reader=local_path(args.exe), dump=args.dump, image=args.image)
    limits = dict(reader=512 << 20, dump=16 << 30, image=128 << 20, catalog=CATALOG_LIMIT)
    require(paths["reader"].suffix.lower() == ".exe", "invalid_reader")
    policy = dict(kind="embedded", revocation="cached_chain", signer_certificate_sha256=args.signer_sha256)
    if args.catalog is not None:
        paths["catalog"], pins["catalog"] = args.catalog, args.catalog_sha256
        policy.update(kind="catalog", catalog_sha256=args.catalog_sha256)
    policies = []
    for i, item in enumerate(args.caller_image + args.caller_catalog_image):
        key = f"caller_{i}"
        path, image_pin, signer, *catalog = item
        paths[key], pins[key], limits[key] = path, image_pin, limits["image"]
        check = dict(kind="embedded", revocation="cached_chain", signer_certificate_sha256=signer)
        if catalog:
            name = key+"_catalog"
            paths[name], pins[name], limits[name] = catalog[0], catalog[1], CATALOG_LIMIT
            check.update(kind="catalog", catalog_sha256=catalog[1])
        policies.append((key, catalog[0] if catalog else None, check))

    report["crash_input_pins"] = pins
    held, identities = {}, {}
    total = 0
    for role, path in paths.items():
        item = pinned_file(stack, files, path, limits[role])
        key = files.file_key(item[0])
        if key in identities:
            # Several Windows drivers can belong to one catalog.
            require(role.endswith("catalog") and identities[key].endswith("catalog"), "aliased_inputs")
        identities[key] = role
        if role not in ("reader", "dump"):
            total += item[2]
            require(not args.unwind_modules or total <= 256 << 20, "reference_set_limit")
        require(file_hash(item[0]) == pins[role], role + "_pin_mismatch")
        held[role] = item

    pe = checked_image(held["image"], pins["image"], args.catalog, policy, report)
    callers = []
    if args.unwind_modules:
        report["unwind_references"] = []
    for key, catalog, check in policies:
        receipt = dict(unwind_input_role=key)
        report["unwind_references"].append(receipt)
        image = checked_image(held[key], pins[key], catalog, check, receipt)
        receipt["reference_build_fields"] = build_fields(image)
        callers.append((image, receipt))
    dump = held["dump"][0]
    doc = diagnosis(files, paths["reader"], held["reader"][0], dump, pins["dump"], args.mode, report)
    location, saved = saved_window(dump, doc, args.mode)
    report["crash_module_location"] = location
    reference = build_fields(pe)
    report["reference_build_fields"] = reference
    fields = {key: value == location["recorded_build"][key] for key, value in reference.items()}
    report["crash_build_agreement"] = fields
    require(all(fields.values()), "different_reference_build")
    offset, raw, expected, touched = pe.normalized(location["crash_image_base"], location["crash_ip_rva"], len(saved))
    proof = None
    if (args.unwind or args.unwind_modules) and saved == expected:
        modules = bind_modules(dump, location, pe, callers) if args.unwind_modules else None
        proof = unwind(pe, lambda start, size: read_at(dump, start, size), doc, args.mode, location,
                       modules=modules, window=lambda *a: code_window(dump, location, *a))
    require(all(file_hash(item[0]) == pins[k] for k, item in held.items()), "input_changed")
    report["crash_image_comparison"] = dict(reference_window_offset=offset, compared_ip_bytes=len(saved),
                                           reference_original_sha256=sha(raw), reference_normalized_sha256=sha(expected),
                                           saved_window_sha256=sha(saved), window_dir64_rvas=touched,
                                           raw_window_equal=raw == saved, normalized_window_equal=expected == saved)
    report["status"] = "reference_window_equal" if saved == expected else "reference_window_differs"
    if proof is None:
        return int(saved != expected)
    report["reference_unwind"] = proof
    steps = proof["unwind_steps"]
    if any(row["reader_transition_agrees"] is False for row in steps):
        report["status"] = "unwind_conflict"
    elif proof["unwind_stop"] == "different_loaded_module" and steps and proof["reader_agreement_prefix"] == len(steps):
        report["status"] = "unwind_prefix_agrees"
        return 0
    else:
        report["status"] = "unresolved"
        report["reason"] = ("incomplete_reader_trace" if proof["unwind_stop"] == "different_loaded_module"
                            else proof["unwind_stop"])
    return 1


def pin(value):
    return digest(value.lower())


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # Invalid arguments can include private paths or pin values.
        self.exit(2, "Invalid comparison options. See --help.\n")


def assess(report):
    if "reference_unwind" in report:
        proof = report["reference_unwind"]
        evidence = dict(candidate="calculated_return_positions_match_reader", support=[], contrary=[], missing=[],
                        next="Check the same positions against an independent symbolized trace and caller image.")
        for index, row in enumerate(proof["unwind_steps"]):
            match = row["reader_transition_agrees"]
            bucket = "missing" if match is None else "support" if match else "contrary"
            evidence[bucket].append(f"/reference_unwind/unwind_steps/{index}")
        if "unwind_terminal_slot" in proof:
            evidence["missing"].append("/reference_unwind/unwind_terminal_slot")
        if proof["unwind_stop"] != "different_loaded_module":
            evidence["missing"].append("/reference_unwind/unwind_stop")
        report["assessment"] = evidence
        if "unwind_code_windows" in proof:
            code = dict(candidate="projected_code_matches_saved_bytes", support=[], contrary=[], missing=[],
                        next="Obtain missing code bytes and verify live image identity separately.")
            for index, window in enumerate(proof["unwind_code_windows"]):
                status = window["unwind_code_status"]
                bucket = {"matched": "support", "different": "contrary",
                          "conflicting_copies": "contrary"}.get(status, "missing")
                code[bucket].append(f"/reference_unwind/unwind_code_windows/{index}")
            report["unwind_code_assessment"] = code
        return
    equal = report["status"] == "reference_window_equal"
    differs = report["status"] == "reference_window_differs"
    compared = ["/crash_reference_signature/status", "/crash_build_agreement",
                "/crash_image_comparison/normalized_window_equal"]
    report["assessment"] = dict(
        candidate="saved_window_matches_signed_reference",
        support=compared if equal else [], contrary=compared if differs else [],
        missing=[] if equal or differs else ["/reason"],
        next="Check independent load and runtime change records." if equal or differs else
             "Resolve the missing comparison prerequisite before comparing code.")


def main(argv):
    if not outputs_safe(argv):
        return 2
    parser = Parser(description=__doc__, allow_abbrev=False)
    repeatable = ("--caller-image", "--caller-catalog-image")
    keys = [word.partition("=")[0] for word in argv if word.startswith("--") and word not in repeatable]
    if len(keys) != len(set(keys)):
        parser.error("duplicate option")
    walk = parser.add_mutually_exclusive_group()
    walk.add_argument("--unwind", action="store_true", help="compare returns up to a module boundary")
    walk.add_argument("--unwind-modules", action="store_true", help="follow verified images and unwind chains")
    parser.add_argument("--caller-image", nargs=3, action="append", default=[], metavar=("PE", "SHA256", "SIGNER"))
    parser.add_argument("--caller-catalog-image", nargs=5, action="append", default=[],
                        metavar=("PE", "SHA256", "SIGNER", "CAT", "CAT_SHA256"))
    parser.add_argument("--mode", choices=tuple(MODES), required=True)
    for role in ("exe", "dump", "image", "catalog"):
        parser.add_argument("--"+role, required=role != "catalog")
        parser.add_argument("--"+role+"-sha256", type=pin, required=role != "catalog")
    parser.add_argument("--signer-sha256", type=pin, required=True, help="approved leaf signing certificate DER SHA-256")
    args = parser.parse_args(argv)
    if (args.catalog is None) != (args.catalog_sha256 is None):
        parser.error("supply a catalog and its SHA-256 together")
    callers = args.caller_image + args.caller_catalog_image
    if len(callers) > 7 or (callers and not args.unwind_modules):
        parser.error("caller references require the module walk")
    for item in callers:
        try:
            item[1], item[2] = pin(item[1]), pin(item[2])
            if len(item) == 5:
                item[4] = pin(item[4])
        except ValueError:
            parser.error("invalid caller pin")
    version = 3 if args.unwind_modules else 2 if args.unwind else 1
    report = dict(schema=f"kn.crash_image.v{version}", status="unresolved", crash_reference_mode=args.mode,
                  source_authenticated=False, loaded_image_identity_verified=False, instruction_execution_verified=False, attributed_cause=None)
    with ExitStack() as stack:
        try:
            own_reader_lifetime()
            result = compare(args, report, stack)
        except OutputCollision:
            return 2
        except Unavailable as exc:
            report["reason"], result = str(exc), 1
        except (OSError, KeyError, TypeError, ValueError, AttributeError, IndexError, struct.error, RecursionError):
            report["reason"], result = "invalid_or_unavailable_input", 1
        assess(report)
        return (write_result(encoded(report)) or result) if outputs_safe(argv) else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
