"""Generate the selected compiled address/backend contracts; never probe a target."""
import argparse
import html
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


UNPROBED_STAGES = dict(source_opened="not_probed", sample_read="not_probed", layout_qualified="not_probed",
                       semantic_validation="not_probed", environment_regression="not_performed")
CATALOG_ROW = frozenset(("domain", "operation", "backend", "implementation", "availability",
                         "availability_scope", "validation", "probe_stages", "probe_contract",
                         "address_contract", "consistency", "requirements", "limits"))
CATALOG_FIELDS = frozenset(("schema", "scope", "inventory_complete", "binary_version", "driver_abi",
                            "architecture", "target_probed", "target", "probe_contracts", "capabilities", "commands"))


def decode_inventory(text):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate inventory field")
        return result

    def reject_number(_value):
        raise ValueError("nonfinite inventory number")

    return json.loads(text, object_pairs_hook=unique, parse_constant=reject_number)


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch("[A-Za-z0-9][A-Za-z0-9_]*", value):
        raise ValueError("invalid public contract identifier")
    return value


def tokens(value):
    if not isinstance(value, str):
        raise ValueError("missing contract terms")
    parts = [identifier(part) for part in value.split(";")]
    if len(parts) != len(set(parts)):
        raise ValueError("duplicate contract term")
    return parts


def terms_cell(value):
    return ", ".join(f"`{part}`" for part in tokens(value))


def address_rows(item, keys):
    paths = item["address_paths"]
    if not isinstance(paths, list) or (paths and item["implementation"] != "implemented"):
        raise ValueError("invalid address paths")
    seen = set()
    for path in paths:
        if not isinstance(path, dict) or set(path) != {
                "reader", "decoder", "range", "basis", "virtual_bits", "descriptor_pointer_bytes",
                "decoded_field_bytes", "direct_probe"}:
            raise ValueError("incomplete address path")
        key = tuple(identifier(path[k]) for k in ("reader", "decoder", "range", "basis"))
        reader, decoder, space, basis = key
        if key in seen or space not in ("user", "kernel", "user_or_kernel"):
            raise ValueError("duplicate or unscoped reader")
        seen.add(key)
        bits, pointer, field = path["virtual_bits"], path["descriptor_pointer_bytes"], path["decoded_field_bytes"]
        legacy = basis in ("legacy_la48_os_user_ceiling", "legacy_la48_self_probe")
        widths = {"raw_bytes": None, "amd64_pe_highlow": 4, "amd64_pe_dir64": 8,
                  "amd64_list_link": 8, "amd64_paging_entry": 8}
        if (bits != ([48] if legacy else [48, 57]) or not all(type(b) is int for b in bits) or
                type(pointer) is not int or pointer != 8 or (field is not None and type(field) is not int) or
                decoder not in widths or field != widths[decoder]):
            raise ValueError("invalid address or decoder width")
        direct = path["direct_probe"]
        if direct is not None and (direct != item["probe_contract"] or direct not in ("owned_read", "saved_dump_range")):
            raise ValueError("probe does not sample this address path")
        cells = [*keys, f"`{reader}` / `{decoder}`", f"`{space}` / `{basis}`", ", ".join(map(str, bits)),
                 f"{pointer} / {field if field is not None else '—'}", f"`{direct}`" if direct else "—"]
        yield "| " + " | ".join(cells) + " |"


def public_text(value):
    if not isinstance(value, str) or not value or not value.isprintable():
        raise ValueError("invalid capability cell")
    escaped = html.escape(value, quote=False).replace("\\", "\\\\")
    for mark in ("|", "`", "[", "]", "*"):
        escaped = escaped.replace(mark, "\\" + mark)
    return escaped


def probe_catalog(data):
    if "probe_contracts" not in data:
        return None
    contracts = data["probe_contracts"]
    if not isinstance(contracts, list):
        raise ValueError("invalid compiled probe catalog")
    rows, selectors = {}, {}
    for contract in contracts:
        if not isinstance(contract, dict) or set(contract) != {"id", "invocation", "availability_scope", "observation"}:
            raise ValueError("unexpected compiled probe contract")
        name, command, scope = contract["id"], contract["invocation"], contract["availability_scope"]
        if (not all(isinstance(value, str) for value in (name, command, scope)) or name in rows or
                not all(re.fullmatch(r"[a-z][a-z0-9_]*", value) for value in (name, scope)) or
                not re.fullmatch(r"--capabilities --[a-z][a-z0-9-]*(?: [A-Za-z0-9_<>\[\].-]+)*", command)):
            raise ValueError("invalid probe identifier or invocation")
        selector = command.split()[1]
        if selectors.setdefault(selector, command) != command:
            raise ValueError("conflicting syntax for the same probe selector")
        observation = public_text(contract["observation"])
        rows[name] = f"| `{name}` | `{command}` | `{scope}` | {observation} |"
    return rows


def render(data):
    if (not isinstance(data, dict) or data.get("schema") != "kn.capabilities.v1" or
            data.get("target_probed") is not False or data.get("scope") != "compiled_contract" or "probe" in data or
            data.get("inventory_complete") is not False):
        raise ValueError("only the unprobed compiled contract can generate public documentation")
    target = data.get("target")
    if target is not None and target != dict(os_build=None, security_state="unknown", virtual_address_bits=None, validation="not_performed"):
        raise ValueError("target-specific metadata cannot generate a public matrix")
    catalog = probe_catalog(data)
    if not isinstance(data.get("capabilities"), list) or not data["capabilities"]:
        raise ValueError("missing compiled capability list")
    if catalog is not None:
        if set(data) != CATALOG_FIELDS or target is None:
            raise ValueError("unexpected cataloged inventory fields")
        if type(data["driver_abi"]) is not int or not 0 < data["driver_abi"] <= 0xffffffff:
            raise ValueError("invalid driver ABI")
        architecture = identifier(data["architecture"])
    # Earlier inventories can omit these terms for every row. A partial
    # declaration must never silently discard an operation's constraints.
    has_terms = catalog is not None or any(isinstance(row, dict) and ("requirements" in row or "limits" in row)
                                           for row in data["capabilities"])
    has_paths = any(isinstance(row, dict) and "address_paths" in row for row in data["capabilities"])
    if has_paths and catalog is None:
        raise ValueError("address paths require the probe catalog")
    row_fields = CATALOG_ROW | {"address_paths"} if has_paths else CATALOG_ROW
    lines = [
        "# Selected source support contracts", "",
        "Generated by `tools/generate-support-matrix.py` from `--capabilities`.",
        "Each row describes an operation compiled into the binary. Platform validation",
        "requires separate evidence about the target, source, layout and test run.", "",
    ]
    if catalog is not None:
        lines += [f"Controller architecture `{architecture}` and driver ABI `{data['driver_abi']}` "
                  "describe the build. Device negotiation requires an explicit probe.", ""]
    if has_terms:
        lines += ["See [requirements and limits](#requirements-and-limits) for each operation and backend.", ""]
    if has_paths:
        lines += ["[Selected address paths](#selected-address-paths) separate reader assumptions from field widths.", ""]
    if catalog is None:
        lines += ["This binary does not declare its probe catalog.", ""]
    elif catalog:
        lines += ["## Standalone probe contracts", "",
                  "The command syntax and scope come from the executable. Contracts can share",
                  "one invocation when it collects more than one observation.", "",
                  "| Contract | Invocation | Availability scope | Observation |",
                  "| --- | --- | --- | --- |", *catalog.values(), ""]
    else:
        lines += ["The binary declares an empty probe catalog.", ""]
    lines += [
        "## Address and backend contracts", "",
        "Address shape alone cannot establish mapping, effective permissions,",
        "decoder coverage or compatibility with a real LA57 target. `legacy_la48`",
        "identifies a recorded compatibility assumption. WOW64 pointer slots, VTL1",
        "and hardware execution backends require independent qualification.", "",
    ]
    title = "| Domain / operation | Backend | Implementation | Address contract | Consistency |"
    separator = "| --- | --- | --- | --- | --- |"
    if catalog is not None:
        lines += ["A dash means the binary declares no standalone probe for that operation.", ""]
    lines += [title + (" Probe contract |" if catalog is not None else ""),
              separator + (" --- |" if catalog is not None else "")]
    seen, used, conditions, paths = set(), set(), [], []
    for item in data["capabilities"]:
        if not isinstance(item, dict):
            raise ValueError("invalid capability row")
        if catalog is not None:
            if set(item) != row_fields:
                raise ValueError("unexpected cataloged capability fields")
            for field in ("domain", "operation", "backend", "implementation", "consistency"):
                identifier(item[field])
            tokens(item["address_contract"])
        key = (item["domain"], item["operation"], item["backend"])
        if (not all(isinstance(value, str) and value for value in key) or key in seen or
                item.get("availability") != "not_probed" or item.get("availability_scope", "none") != "none" or
                item.get("validation", "not_performed_for_target_environment") != "not_performed_for_target_environment" or
                item.get("probe_stages", UNPROBED_STAGES) != UNPROBED_STAGES or
                "range_evidence" in item or "record_evidence" in item or "cpuid_evidence" in item):
            raise ValueError("duplicate or probed capability")
        seen.add(key)
        cells = [public_text(cell) for cell in (f"{key[0]} / {key[1]}", key[2], item["implementation"],
                                                item["address_contract"], item["consistency"])]
        if has_terms:
            conditions.append("| " + " | ".join([*cells[:2], terms_cell(item.get("requirements")),
                                                  terms_cell(item.get("limits"))]) + " |")
        if catalog is not None:
            route = item["probe_contract"]
            if route is not None:
                if not isinstance(route, str) or route not in catalog or item["implementation"] == "unsupported":
                    raise ValueError("capability references an unavailable probe contract")
                used.add(route)
            cells.append(f"`{route}`" if route is not None else "—")
            if has_paths:
                paths.extend(address_rows(item, cells[:2]))
        elif "probe_contract" in item:
            raise ValueError("probe reference without a catalog")
        lines.append("| " + " | ".join(cells) + " |")
    if not seen or (catalog is not None and used != set(catalog)):
        raise ValueError("empty inventory or unreferenced probe contract")
    if has_paths:
        if not paths:
            raise ValueError("empty address path inventory")
        lines += ["", "## Selected address paths", "",
                  "These are compiled address shapes. Only the direct probe column identifies",
                  "a command that samples the path. Native connection checks read no sample.",
                  "A dash means no decoded field or direct probe is declared. Operations",
                  "without path entries retain only the address contract in the table above.", "",
                  "The pointer size belongs to the descriptor. Field size applies only to the",
                  "named decoder. HIGHLOW uses four bytes and DIR64 uses eight. Neither size",
                  "establishes a WOW64 slot width or the physical address width. The legacy",
                  "self probe and process image path assume LA48. They do not detect paging.", "",
                  "| Domain / operation | Backend | Reader / decoder | Range / width basis | VA bits | Pointer / field bytes | Direct probe |",
                  "| --- | --- | --- | --- | --- | --- | --- |", *paths]
    lines += ["", "## Requirements and limits", ""]
    if has_terms:
        lines += ["Match all three keys with the address table above. The terms follow the",
                  "executable's order and spelling. A probe covers only its declared scope.",
                  "A successful connection does not satisfy the remaining requirements.", "",
                  "| Domain / operation | Backend | Requirements | Limits |",
                  "| --- | --- | --- | --- |", *conditions, ""]
    else:
        lines += ["This legacy inventory omits operation requirements and limits.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parents[1] / "docs/SUPPORT_MATRIX.md")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        if args.exe.exists() and args.output.exists() and args.exe.samefile(args.output):
            raise ValueError("matrix output aliases the controller")
        run = subprocess.run([str(args.exe.resolve()), "--capabilities"], check=True,
                             capture_output=True, text=True, encoding="utf-8", timeout=30)
        if run.stderr:
            raise ValueError("unexpected controller diagnostics")
        content = render(decode_inventory(run.stdout))
        if args.check:
            if args.output.read_text(encoding="utf-8-sig") != content:
                raise ValueError("generated support matrix is stale")
        else:
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                                 dir=args.output.parent, prefix=".support-matrix-",
                                                 delete=False) as stream:
                    temporary = Path(stream.name)
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, args.output)
                temporary = None
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("Support matrix validation/generation failed; check the compiled contract and output.")
        return 1
    print("Support matrix matches compiled contracts" if args.check else "Support matrix generated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
