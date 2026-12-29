"""Compare generated probe contracts with actual CLI modes and saved artifacts."""
import argparse
from contextlib import redirect_stdout
from collections import Counter
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import re
from runpy import run_path
import subprocess
import sys
import tempfile
from unittest.mock import patch


def report(exe, *args):
    result = subprocess.run([exe, *args], capture_output=True, timeout=90, check=True)
    assert not result.stderr

    def unique(pairs):
        fields = dict(pairs)
        assert len(fields) == len(pairs)
        return fields

    data = json.loads(result.stdout, object_pairs_hook=unique)
    json.dumps(data, allow_nan=False)
    return data


def check_public_tables(data, text):
    """Read both Markdown tables independently and bind each cell to its compiled row."""
    def table(heading, columns):
        marker = "\n## " + heading + "\n"
        assert text.count(marker) == 1
        section = text.split(marker)[1].split("\n## ", 1)[0]
        rows = [line[2:-2].split(" | ") for line in section.splitlines()
                if line.startswith("| ") and line.endswith(" |")]
        assert rows[0] == columns and rows[1] == ["---"] * len(columns)
        return rows[2:]

    def parse_terms(cell):
        parts = cell.split(", ")
        assert all(re.fullmatch(r"`[A-Za-z0-9][A-Za-z0-9_]*`", entry) for entry in parts)
        return ";".join(entry[1:-1] for entry in parts)

    assert f"Controller architecture `{data['architecture']}` and driver ABI `{data['driver_abi']}`" in text
    keys = ["Domain / operation", "Backend"]
    main = table("Address and backend contracts", keys + [
        "Implementation", "Address contract", "Consistency", "Probe contract"])
    details = table("Requirements and limits", keys + ["Requirements", "Limits"])
    for row, fields, terms in zip(data["capabilities"], main, details, strict=True):
        name = [row["domain"] + " / " + row["operation"], row["backend"]]
        probe = row["probe_contract"]
        assert fields == name + [row["implementation"], row["address_contract"], row["consistency"],
                                 "`" + probe + "`" if probe else "—"]
        assert len(terms) == 4 and terms[:2] == name
        assert parse_terms(terms[2]) == row["requirements"]
        assert parse_terms(terms[3]) == row["limits"]


def test_drift(render, data, public):
    # Change one field at a time, including same-named operations on other backends.
    count = 0
    for i, row in enumerate(data["capabilities"]):
        for field in ("requirements", "limits", "address_contract", "consistency"):
            rows = data["capabilities"].copy()
            suffix = "_changed" if field == "consistency" else ";changed_term"
            rows[i] = dict(row, **{field: row[field] + suffix})
            assert render(dict(data, capabilities=rows)) != public, (i, field)
            count += 1
    assert render(dict(data, driver_abi=data["driver_abi"] + 1)) != public
    assert render(dict(data, architecture=data["architecture"] + "_changed")) != public
    return count + 2


def rejects(render, case):
    try:
        render(case)
    except (ValueError, KeyError, TypeError):
        return
    raise AssertionError("invalid inventory reached public matrix generation")


def malformed_inventories(data):
    def vary(edit):
        case = deepcopy(data)
        edit(case)
        return case

    first = lambda case: case["probe_contracts"][0]
    row = lambda case: case["capabilities"][0]
    yield vary(lambda c: c["probe_contracts"].append(first(c)))
    yield vary(lambda c: c["probe_contracts"].append(dict(first(c), id="unused")))
    yield vary(lambda c: c["probe_contracts"].append(dict(first(c), id="new", invocation="--capabilities --probe --other")))
    yield vary(lambda c: first(c).update(invocation="--capabilities --probe\nother"))
    yield vary(lambda c: first(c).update(invocation="--capabilities --probe & echo text"))
    yield vary(lambda c: first(c).update(id="foreign|column"))
    yield vary(lambda c: first(c).update(observation="first\u2028second"))
    yield vary(lambda c: first(c).update(extra="unscoped"))
    yield vary(lambda c: row(c).update(probe_contract="unknown"))
    yield vary(lambda c: row(c).pop("probe_contract"))
    yield vary(lambda c: row(c).update(probe_contract="owned_read", implementation="unsupported"))
    yield vary(lambda c: row(c).update(availability_scope="owned_control_range_only"))
    yield vary(lambda c: row(c).update(validation="validated"))
    yield vary(lambda c: row(c)["probe_stages"].update(source_opened="passed"))
    yield vary(lambda c: row(c).pop("probe_stages"))
    yield vary(lambda c: row(c).update(range_evidence=None))
    yield vary(lambda c: row(c).update(record_evidence={}))
    yield vary(lambda c: row(c).update(cpuid_evidence={}))
    yield vary(lambda c: c["target"].update(os_build=1))
    yield vary(lambda c: c.pop("target"))
    yield vary(lambda c: c.pop("probe_contracts"))
    yield vary(lambda c: c.update(probe={}))
    yield vary(lambda c: c.update(scope="saved_dump_probe"))
    yield vary(lambda c: c["capabilities"].append(row(c)))
    yield vary(lambda c: c.update(architecture="x64 | test"))
    yield vary(lambda c: c.update(driver_abi=True))
    yield vary(lambda c: c.update(driver_abi=0))
    yield vary(lambda c: c.update(driver_abi=1 << 32))
    yield vary(lambda c: c.update(native_connection=None))
    yield vary(lambda c: row(c).update(stop_evidence={}))
    yield vary(lambda c: row(c).update(backend="dump | local"))
    yield vary(lambda c: row(c).update(consistency="first;second"))
    for field in ("requirements", "limits", "address_contract"):
        yield vary(lambda c: row(c).pop(field))
        for value in (None, 1, True, [], {}, "", "a;;b", "a;a", ";prefix", "suffix;",
                      "first\nsecond", "a|b", "`quoted`", "<tag>", "[link](url)"):
            yield vary(lambda c: row(c).update({field: value}))


def test_publication(generator, data):
    valid = json.dumps(data)
    duplicate = valid.replace('"compiled_contract"', '"saved_dump_probe", "scope": "compiled_contract"', 1)
    assert valid != duplicate
    malformed = deepcopy(data)
    del malformed["capabilities"][-1]["limits"]
    invalid = (duplicate, valid[:-2], json.dumps(dict(data, probe={})), json.dumps(malformed),
               json.dumps(dict(data, binary_version=float("nan"))))
    with tempfile.TemporaryDirectory(prefix="kn-probe-matrix-") as folder:
        root = Path(folder)
        exe, output = root / "inventory.exe", root / "matrix.md"
        prior = generator["render"](data).encode()
        output.write_bytes(prior)
        count = 0
        argv = ["matrix", "--exe", str(exe), "--output", str(output)]
        for payload, diagnostic in [*((p, "") for p in invalid), (valid, "unexpected output")]:
            result = subprocess.CompletedProcess([], 0, stdout=payload, stderr=diagnostic)
            with (patch.object(sys, "argv", argv), patch.object(subprocess, "run", return_value=result) as launch,
                  redirect_stdout(io.StringIO())):
                assert generator["main"]() == 1
            assert launch.call_args.args[0] == [str(exe.resolve()), "--capabilities"]
            assert output.read_bytes() == prior and list(root.iterdir()) == [output]
            count += 1
        for field in ("requirements", "limits"):
            stale = deepcopy(data)
            stale["capabilities"][-1][field] += ";changed"
            result = subprocess.CompletedProcess([], 0, stdout=json.dumps(stale), stderr="")
            with (patch.object(sys, "argv", [*argv, "--check"]), patch.object(subprocess, "run", return_value=result),
                  redirect_stdout(io.StringIO())):
                assert generator["main"]() == 1
            assert output.read_bytes() == prior and list(root.iterdir()) == [output]
            count += 1
        with (patch.object(sys, "argv", ["matrix", "--exe", str(output), "--output", str(output)]),
              patch.object(subprocess, "run") as launch, redirect_stdout(io.StringIO())):
            assert generator["main"]() == 1
        assert not launch.called and output.read_bytes() == prior and list(root.iterdir()) == [output]
        count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    if not __debug__:
        raise SystemExit("This check requires Python assertions.")
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--compiled-only", action="store_true", help="compare the repository matrix without probing a target")
    parser.add_argument("--dump", type=Path, help="owned probed-4.dmp from the dump-source harness")
    parser.add_argument("--etl", type=Path, help="saved ETL with a stable, loss-free scan")
    args = parser.parse_args()
    if args.compiled_only and (args.dump or args.etl):
        parser.error("--compiled-only excludes saved artifacts")
    if not args.compiled_only and not (args.dump and args.etl):
        parser.error("supply --compiled-only or both --dump and --etl")
    exe = args.exe.resolve(strict=True)
    data = report(exe, "--capabilities")
    generator = run_path(str(Path(__file__).with_name("generate-support-matrix.py")))
    render = generator["render"]
    audit = run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]
    catalog = {contract["id"]: contract for contract in data["probe_contracts"]}
    public = render(data)
    assert not audit("inventory.json", json.dumps(data).encode()) and not audit("matrix.md", public.encode())
    for mode in ("offline", "observe"):
        assert report(exe, "--mode", mode, "--capabilities") == data
    for contract in catalog.values():
        assert contract["invocation"] in public and contract["availability_scope"] in public

    checked_in = (Path(__file__).resolve().parents[1] / "docs/SUPPORT_MATRIX.md").read_text(encoding="utf-8-sig")
    assert checked_in == public, "regenerate docs/SUPPORT_MATRIX.md from the matching controller"
    check_public_tables(data, checked_in)
    drift = test_drift(render, data, public)
    legacy = deepcopy(data)
    del legacy["probe_contracts"]
    for row in legacy["capabilities"]:
        del row["probe_contract"]
    old = render(legacy)
    assert "does not declare its probe catalog" in old and "| Probe contract |" not in old
    assert not any(c["invocation"] in old for c in catalog.values())
    cases = list(malformed_inventories(data))
    for case in cases:
        rejects(render, case)
    quoted = deepcopy(data)
    quoted["probe_contracts"][0]["observation"] = "<element> | [link](example)"
    escaped = render(quoted)
    assert r"&lt;element&gt; \| \[link\](example)" in escaped
    refused_writes = test_publication(generator, data)
    for row in legacy["capabilities"]:
        del row["requirements"], row["limits"]
    assert "omits operation requirements and limits" in render(legacy)
    legacy["capabilities"][-1]["limits"] = "missing_requirement"
    rejects(render, legacy)
    print(f"Compiled matrix passed: {len(data['capabilities'])} rows, {drift} detected changes, "
          f"{len(cases)} rejected inventories, {refused_writes} preserved outputs and legacy rendering")
    if args.compiled_only:
        return
    with tempfile.TemporaryDirectory(prefix="kn-matrix-crash-") as work:
        crash = Path(work).resolve() / "owned.dmp"
        crash.write_bytes(run_path(str(Path(__file__).with_name("test-crash-diagnosis.py")))["triage"]())
        check_matrix(exe, args.dump.resolve(strict=True), args.etl.resolve(strict=True), crash,
                     data, catalog, render, audit)


def check_matrix(exe, dump, etl, crash, data, catalog, render, audit):
    with dump.open("rb") as stream:
        header_pin = hashlib.sha256(stream.read(8192)).hexdigest()
    with etl.open("rb") as stream:
        etl_pin = hashlib.file_digest(stream, "sha256").hexdigest()
    calls = ((["--capabilities", "--probe"], {"owned_read", "native_connection"}, False),
             (["--capabilities", "--probe-trace-cpu"], {"trace_cpu"}, False),
             (["--mode", "observe", "--capabilities", "--probe", "--allow-residency"], {"owned_read", "native_connection"}, True),
             (["--capabilities", "--probe-dump", dump, "--header-sha256", header_pin], {"saved_dump_range"}, False),
             (["--capabilities", "--probe-crash", crash, "--sha256", hashlib.sha256(crash.read_bytes()).hexdigest()],
              {"saved_crash_stop"}, False),
             (["--capabilities", "--probe-etl", etl, "--sha256", etl_pin], {"saved_etl_family"}, False))
    counts = Counter(row["probe_contract"] for row in data["capabilities"])
    assert set().union(*(selected for _, selected, _ in calls)) == set(catalog)
    for argv, selected, restricted in calls:
        evidence = report(exe, *argv)
        assert "probe_contracts" not in evidence and len(evidence["capabilities"]) == len(data["capabilities"])
        assert audit("observed.json", json.dumps(evidence).encode())
        rejects(render, evidence)
        scoped = Counter()
        for static, observed in zip(data["capabilities"], evidence["capabilities"], strict=True):
            assert all(static[key] == observed[key] for key in (
                "domain", "backend", "operation", "implementation", "address_contract", "consistency", "requirements", "limits"))
            assert "probe_contract" not in observed
            route = static["probe_contract"]
            if route in selected:
                scope = catalog[route]["availability_scope"]
                if restricted and route == "native_connection":
                    assert observed["availability"] == "blocked_by_policy"
                    scope = "launch_policy"
                assert observed["availability_scope"] == scope and observed["availability"] != "not_probed"
                scoped[route] += 1
            else:
                scope = "launch_policy" if restricted and static["backend"] == "native" else "not_probed"
                assert observed["availability_scope"] == scope
                if scope == "launch_policy":
                    assert static["implementation"] == observed["availability"] == "unsupported"
                assert observed["probe_stages"] == static["probe_stages"]
        assert scoped == {route: counts[route] for route in selected}

    print(f"Probe catalog passed: {len(catalog)} contracts, {sum(counts[r] for r in catalog)} scoped rows, "
          f"{len(calls)} observed modes")


if __name__ == "__main__":
    main()
