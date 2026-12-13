"""Check common file coverage and conflicting requirements from the original fixture bytes."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import queue
import runpy
import subprocess
import tempfile
import threading

fixtures = runpy.run_path(str(Path(__file__).with_name("test-store-gaps.py")))
encoded, sha, run, snapshot, flags = [fixtures[k] for k in ("encoded", "sha", "run", "snapshot", "flags")]
need, agrees, put, approvals = [fixtures[k] for k in ("need", "agrees", "put", "approvals")]


def dimensions(dep):
    digest = dep["sha256"]
    payload = dep["digest_basis"] == "unwrapped_payload"
    return dict(file_sha256=None if payload else digest, payload_sha256=digest if payload else None,
                bytes=dep["bytes"], schema=dep["required_schema"])


def expected(roots, tables, declarations, active):
    # Derive the original constraints from fixture journal segments. A single
    # path can be a member of several transactions at the same store.
    files, needs, order = defaultdict(dict), defaultdict(list), {}
    for i, root in enumerate(roots):
        names = sorted(p for p in snapshot(root) if p != "store.knstorelock"
                       and not p.startswith(("collections/", "retention/")))
        records = tables[i]["artifacts"]
        assert names == [r["artifact"]["path"] for r in records]
        for n, name in enumerate(names):
            data = files[name][i] = (root / name).read_bytes()
            order[i, name] = str(n)
            item = records[n]["artifact"]
            assert item["sha256"] == sha(data) and int(item["bytes"]) == len(data)
        if root in active:
            pinned = {}
            for file in root.glob("collections/*/journal-segments/*.knjseg"):
                tx = json.loads(file.read_bytes())["payload"]["transaction"]
                for entry in tx["members"]:
                    name = entry["path"]
                    assert pinned.setdefault(name, entry) == entry
            for name, entry in pinned.items():
                original = need(name, entry["sha256"], entry["bytes"], entry["schema"])
                assert agrees(files[name][i], original)
                needs[name].append((i, name, True, original))

    unknown = [dep for _, _, _, dep in declarations if isinstance(dep, str)]
    unreadable, skipped = unknown.count("unreadable_catalog"), unknown.count("not_captured")
    assert unreadable + skipped == len(unknown)
    local_gaps = 0
    for root, parent, _, dep in declarations:
        if isinstance(dep, str):
            continue
        i, name = roots.index(root), dep["path"]
        needs[name].append((i, parent, False, dep))
        if i not in files[name] or not agrees(files[name][i], dep):
            local_gaps += 1

    def witness(source, field):
        i, name, pin, dep = source
        return dict(store_index=str(i), artifact_row=order[i, name], requirement_origin="journal" if pin else "declaration",
                    requirement_value=dimensions(dep)[field])

    rows = []
    for name in sorted(files.keys() | needs.keys()):
        inputs = sorted(needs[name], key=lambda x: x[:3])
        pins = sum(pin for _, _, pin, _ in inputs)
        matches, conflicts = [], []
        for field in ("file_sha256", "payload_sha256", "bytes", "schema"):
            # Select one provenance record per distinct, specified value.
            distinct = {}
            for source in inputs:
                value = dimensions(source[3])[field]
                if value is not None:
                    distinct.setdefault(value, witness(source, field))
            if len(distinct) > 1:
                one, two = list(distinct.values())[:2]
                conflicts.append(dict(path_conflict_field=field, first_requirement=one, other_requirement=two))

        providers = 0
        for i, data in files[name].items():
            count = sum(agrees(data, dep) for _, _, _, dep in inputs)
            covers = bool(inputs) and count == len(inputs)
            providers += covers
            matches.append(dict(store_index=str(i), artifact_row=order[i, name],
                                matched_path_requirements=str(count), covers_path_requirements=covers))
        unsupported = sum(not any(agrees(data, dep) for data in files[name].values()) for _, _, _, dep in inputs)
        state = "covered" if providers else "no_common_file" if inputs else "unconstrained"
        if conflicts:
            assert not providers
            state = "conflict"
        variants = len(set(files[name].values()))
        rows.append(dict(store_relative_path=name, path_requirement_state=state, path_input_count=str(len(inputs) - pins),
                         path_pin_count=str(pins), path_variant_count=str(variants), path_provider_count=str(providers),
                         unsupported_path_inputs=str(unsupported), path_file_matches=matches, path_conflicts=conflicts))
    states = [r["path_requirement_state"] for r in rows]
    totals = dict(store_path_count=len(rows), path_declarations=len(declarations) - len(unknown),
                  path_journal_pins=sum(int(r["path_pin_count"]) for r in rows), covered_input_paths=states.count("covered"),
                  conflicting_input_paths=states.count("conflict"), unmet_input_paths=states.count("no_common_file"),
                  variant_file_paths=sum(int(r["path_variant_count"]) > 1 for r in rows),
                  unsupported_path_inputs=sum(int(r["unsupported_path_inputs"]) for r in rows),
                  unreadable_catalogs=unreadable, uncaptured_references=skipped)
    covered = not (unknown or totals["conflicting_input_paths"] or totals["unmet_input_paths"])
    if totals["conflicting_input_paths"]:
        issue = "conflicting_path_requirements"
    elif not covered:
        issue = "unresolved_path_inputs"
    elif local_gaps:
        issue = "local_input_gaps"
    else:
        issue = "multiple_file_variants" if totals["variant_file_paths"] else ""
    return rows, dict({k: str(v) for k, v in totals.items()}, input_paths_covered=covered), issue


def reseal(obj, field):
    obj[field] = sha(encoded(obj["payload"]))
    return encoded(obj)


def change_wrapper(folder, name):
    # Give a second synthetic journal a distinct original with an identical
    # inner payload. All other members and constraints are unchanged.
    data = (folder / name).read_bytes() + b"\n"
    put(folder, name, data)
    previous = None
    for file in sorted(folder.glob("collections/7/journal-segments/*.knjseg")):
        obj = json.loads(file.read_bytes())
        if previous:
            obj["payload"]["previous_sha256"] = previous
        for member in obj["payload"]["transaction"]["members"]:
            if member["path"] == name:
                member.update(sha256=sha(data), bytes=str(len(data)))
        file.write_bytes(reseal(obj, "payload_sha256"))
        previous = sha(file.read_bytes())


def exercise(args, work):
    producer = args.producer or args.exe
    prefix = [args.exe, "--offline", "!kmon", "store"] if args.producer else [args.exe, "--store"]

    def query(roots, *extra, status="partial"):
        out = run(*prefix, roots[0], *flags(roots), "/paths", *extra, "/json", code=int(status != "verified"))
        doc = json.loads(out)
        assert doc["status"] == status and doc["schema"] == "kn.evidence_store_paths.v1", doc.get("issue")
        for field in ("deletion_authorized", "disk_allocation_established", "independent_replicas_established",
                      "cross_store_replay_established"):
            assert doc[field] is False
        if status == "unavailable":
            assert doc["issue"] and doc["store_path_rows"] == [] and not doc["next_store_path_cursor"]
            assert not set(doc).intersection(("store_path_totals", "store_path_rows_sha256", "comparison_sources", "gap_totals"))
        return doc

    def check(roots, declarations, active=()):
        tables = [json.loads(run(*prefix, r, "/artifacts", "/json")) for r in roots]
        comparison = json.loads(run(*prefix, roots[0], *flags(roots), "/json"))
        before = [snapshot(r) for r in roots]
        rows, totals, issue = expected(roots, tables, declarations, active)
        doc = query(roots, status="partial" if issue else "verified")
        assert before == [snapshot(r) for r in roots]
        assert doc["comparison_sources"] == comparison["comparison_sources"]
        assert doc["issue"] == issue, (doc["issue"], issue)
        assert doc["store_path_totals"] == totals, (doc["store_path_totals"], totals)
        assert len(doc["store_path_rows"]) == len(rows)
        for actual, wanted in zip(doc["store_path_rows"], rows):
            assert actual == wanted, (actual, wanted)
        assert doc["store_path_rows_sha256"] == sha(encoded(rows))
        return doc

    def by_name(doc, name):
        return next(r for r in doc["store_path_rows"] if r["store_relative_path"] == name)

    base, start, left, right, end = [work / name for name in ("closed", "input gaps", "first", "second", "leaf")]
    run(producer, "--produce-collection", base, "7")
    run(producer, "--produce-irp", base, "9", "-")
    roots = [start, left, right, end]
    for folder in roots:
        folder.mkdir()
    assert check(roots, [])["store_path_rows"] == []
    ref = next((base / "image-references").iterdir()).relative_to(base).as_posix()
    irp = next(base.glob("*.knirp")).name
    blob = next(base.glob("irp-reference-*.knblob")).name
    raw = (base / ref).read_bytes()
    assert raw == (base / blob).read_bytes() and len(raw) == 5
    sweep = "image-sweeps/sweep-7-1.knsweep"
    read, recipe = "image-reads/reads-7-1.knreads", "image-reads/reads-7-1.knslice"
    other, other_recipe = "image-reads/reads-7-2.knreads", "image-reads/reads-7-2.knslice"

    def declarations(folder):
        result = []
        if (folder / sweep).exists():
            manifest = json.loads((folder / sweep).read_bytes())["payload"]["slices"][0]
            for dep in (need(ref, sha(raw)), need(read, manifest["raw_payload_sha256"], payload=True),
                        need(recipe, manifest["recipe_sha256"], payload=True)):
                result.append((folder, sweep, "image", dep))
        if (folder / irp).exists():
            result.append((folder, irp, "irp", need(blob, sha(raw), len(raw), "raw.bytes")))
        for name in (read, recipe, other, other_recipe):
            if (folder / name).exists():
                result.append((folder, name, "image", need(ref, sha(raw), None if name.endswith("knslice") else len(raw))))
        return result

    def all_links():
        return [link for folder in roots for link in declarations(folder)]

    local = check([base, start], declarations(base), [base])
    assert local["store_path_totals"]["path_declarations"] == "8"
    assert local["store_path_totals"]["path_journal_pins"] == "11"
    assert by_name(local, ref)["path_pin_count"] == "1"

    # Two complete local sweeps can request distinct payloads at one name.
    # Each declaration independently has a provider, even with no local gaps.
    for folder in (left, right):
        for name in (sweep, read, recipe, ref):
            put(folder, name, (base / name).read_bytes())
    put(left, read, (base / read).read_bytes() + b"\n")
    wrappers = check(roots, all_links())
    assert wrappers["issue"] == "multiple_file_variants" and wrappers["store_path_totals"]["input_paths_covered"]
    assert by_name(wrappers, read)["path_provider_count"] == "2"
    pinned = check([left, base], declarations(left) + declarations(base), [base])
    assert by_name(pinned, read)["path_provider_count"] == "1"
    changed = json.loads((left / read).read_bytes())
    changed["payload"]["fixture_id"] = "different"
    put(left, read, reseal(changed, "payload_sha256"))
    variant = json.loads((left / sweep).read_bytes())
    variant["payload"]["slices"][0]["raw_payload_sha256"] = changed["payload_sha256"]
    put(left, sweep, reseal(variant, "manifest_sha256"))
    chains = json.loads(run(*prefix, start, *flags(roots), "/chains"))
    assert chains["status"] == "verified"
    split = check(roots, all_links())
    assert split["store_path_totals"]["unsupported_path_inputs"] == "0"
    assert by_name(split, read)["path_conflicts"][0]["path_conflict_field"] == "payload_sha256"
    assert by_name(split, sweep)["path_requirement_state"] == "unconstrained"

    # Active journals pin the full outer file, even with equal payloads.
    alt = work / "alternate"
    run(producer, "--produce-collection", alt, "7")
    change_wrapper(alt, read)
    active = [base, alt]
    inputs = declarations(base) + declarations(alt)
    assert json.loads(run(*prefix, base, "/compare", alt, "/chains"))["status"] == "verified"
    conflict = check(active, inputs, active)
    row = by_name(conflict, read)
    assert [c["path_conflict_field"] for c in row["path_conflicts"]] == ["file_sha256", "bytes"]
    token = query(active, "/limit", "1")["next_store_path_cursor"]
    policy = work / "retirement"
    impact = json.loads(run(*prefix, alt, "/impact", "7"))
    policy.write_bytes(encoded(dict(schema="kn.evidence_retirement_policy.v1", collection_id="7",
                                    session_sha256=impact["session_sha256"], head_sha256=impact["head_sha256"],
                                    reason="Synthetic path review", minimum_age_seconds="0", exclusive_byte_limit="134217728")))
    assert json.loads(run(producer, "--retire-collection", alt, policy, "apply"))["status"] == "retired"
    assert query(active, "/cursor", token, status="unavailable")["issue"] == "comparison_cursor_mismatch"
    retired = check(active, inputs, [base])
    assert retired["issue"] == "multiple_file_variants" and by_name(retired, read)["path_pin_count"] == "1"

    put(left, read, (base / read).read_bytes() + b"\n")
    put(left, sweep, (base / sweep).read_bytes())
    put(start, irp, (base / irp).read_bytes())
    missing = check(roots, all_links())
    assert by_name(missing, blob)["path_requirement_state"] == "no_common_file"
    put(end, blob, raw)
    peer = check(roots, all_links())
    assert peer["issue"] == "local_input_gaps" and peer["store_path_totals"]["input_paths_covered"]
    put(start, sweep, (base / sweep).read_bytes())
    put(start, read, (base / other).read_bytes())
    details = approvals(start, right, ref, (base / recipe).read_bytes())
    for key, amount, reason in (("11", "0", "not_captured"), ("12", "5", "unreadable_catalog")):
        data = encoded(dict(schema="kn.irp_capture.v2", reference_captured_bytes=amount))
        path = put(start, f"irp-{key}-{sha(data)}.knirp", data)
        details.append((start, path, "irp", reason))
    links = all_links() + details
    report = check(roots, links)
    assert report["issue"] == "conflicting_path_requirements"
    assert [c["path_conflict_field"] for r in report["store_path_rows"] for c in r["path_conflicts"]] == ["bytes", "schema"]
    assert not report["store_path_totals"]["input_paths_covered"]

    joined, cursors = [], []
    while True:
        more = ("/cursor", cursors[-1]) if cursors else ()
        page = query(roots, "/limit", "3", *more)
        for key in ("comparison_sources", "store_path_rows_sha256", "store_path_totals"):
            assert page[key] == report[key]
        assert int(page["store_path_offset"]) == len(joined) and 0 < len(page["store_path_rows"]) <= 3
        joined.extend(page["store_path_rows"])
        assert int(page["store_path_rows_remaining"]) == len(report["store_path_rows"]) - len(joined)
        token = page["next_store_path_cursor"]
        if not token:
            break
        seal = sha(b"kn.store_path_cursor.v1|" + encoded(page["comparison_sources"]) + b"|" +
                   page["store_path_rows_sha256"].encode() + b"|" + str(len(joined)).encode())
        assert token == "knp1." + str(len(joined)) + "." + seal
        cursors.append(token)
    assert joined == report["store_path_rows"]
    token = cursors[0]

    def stale(stores, cursor):
        assert query(stores, "/cursor", cursor, status="unavailable")["issue"] == "comparison_cursor_mismatch"

    stale(roots[::-1], token)
    stale(roots, token[:-1] + ("0" if token[-1] != "0" else "1"))
    stale(roots, token.replace(".3.", ".03."))
    for mode, field in (([], "next_comparison_cursor"), (["/gaps"], "next_gap_cursor"),
                        (["/chains"], "next_input_chain_cursor")):
        cursor = json.loads(run(*prefix, start, *flags(roots), *mode, "/limit", "1", code=int(bool(mode))))[field]
        stale(roots, cursor)
        assert json.loads(run(*prefix, start, *flags(roots), *mode, "/cursor", token, code=1))["status"] == "unavailable"

    # A changed outer file invalidates a cursor even if the declaration and
    # the variant counts, providers and ordinals stay the same.
    put(left, read, (base / read).read_bytes() + b"\n\n")
    stale(roots, token)
    assert check(roots, links)["store_path_rows_sha256"] == report["store_path_rows_sha256"]
    put(left, read, (base / read).read_bytes() + b"\n")

    for reply in (b"continue\n", b"interrupt\n"):
        cmd = [producer, "--hold-scan", start, *flags(roots), "/paths"]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            signal = queue.Queue()
            thread = threading.Thread(target=lambda: signal.put(child.stdout.readline()), daemon=True)
            thread.start()
            try:
                assert signal.get(timeout=60).strip() == b"[journal.stage] store_comparison_held"
                thread.join(timeout=10)
                for folder in roots:
                    assert json.loads(run(*prefix, folder, code=1))["issue"] == "store_busy"
                assert child.poll() is None
                out, errors = child.communicate(reply, timeout=30)
                assert not errors
                if reply.startswith(b"continue"):
                    assert child.returncode == 1 and json.loads(out) == report
                else:
                    assert child.returncode == 91 and not out
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=30)
                thread.join(timeout=10)
        assert query(roots) == report

    for opts in ([], ["/compare", left, "/gaps"], ["/compare", left, "/chains"], ["/compare", left, "/paths"],
                 ["/compare", left, "/artifacts"], ["/compare", left, "/retention"], ["/compare", left, "/impact", "7"],
                 ["/compare", left, "/scan-files"], ["/compare", left, "/limit", "4097"]):
        run(*prefix, start, "/paths", *opts, code=2)
    query([start, start], status="unavailable")
    query([start, work / "missing"], status="unavailable")
    (base / ref).unlink()
    query([start, base], status="unavailable")
    put(base, ref, raw)
    start_empty = work / "empty"
    start_empty.mkdir()
    assert check([base, start_empty], declarations(base), [base])["store_path_rows"] == local["store_path_rows"]
    print("[store.paths] stores=4 committed=8 pins=11 rows=%d pages=%d conflict_fields=4 mode=%s" %
          (len(joined), len(cursors) + 1, "cli" if args.producer else "harness"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--producer", type=Path, help="journal test binary when --exe is the offline CLI")
    parser.add_argument("--fixtures", type=Path, required=True)
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run the oracle with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="paths-", dir=options.fixtures) as temp:
        exercise(options, Path(temp))
