"""Compare chain witnesses with an independent walk of disposable evidence files."""
import argparse
from collections import defaultdict
from functools import lru_cache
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


def expected(roots, declarations):
    # The test supplies the original declarations, including the ones that
    # already resolve locally. Match the requested bytes at the exact path.
    names = {}
    for root in roots:
        paths = sorted(p for p in snapshot(root) if p != "store.knstorelock" and not p.startswith("collections/"))
        for index, name in enumerate(paths):
            names[root, name] = str(index)
    needs, gaps, links = defaultdict(list), [], []
    for root, name, family, declaration in declarations:
        owner = root, name
        local, providers = None, []
        if isinstance(declaration, str):
            reason = declaration
        else:
            path = declaration["path"]
            local = names.get((root, path))
            for store in roots:
                if (store, path) in names and agrees((store / path).read_bytes(), declaration):
                    providers.append((store, path))
            if (root, path) in providers:
                providers = [(root, path)]
                reason = None
            else:
                reason = "missing" if local is None else "mismatched"
        needs[owner].append(providers)
        key = (roots.index(root), int(names[owner]), declaration["path"] if isinstance(declaration, dict) else "")
        links.append((key, owner, family, local, reason, providers))
        if reason:
            gaps.append(key)
    offsets = {key: pos for pos, key in enumerate(sorted(gaps))}
    assert len(offsets) == len(gaps)

    def choose(owner, providers):
        ranks = []
        for pos, child in enumerate(providers):
            cost = rank(child)
            if cost is not None:
                ranks.append((cost[0] + int(owner[0] != child[0]), cost[1] + 1, pos))
        return min(ranks, default=None)

    @lru_cache(None)
    def rank(node):
        children = needs.get(node)
        if not children:
            return 0, 0
        choices = [choose(node, providers) for providers in children]
        if None in choices:
            return None
        return max(item[0] for item in choices), max(item[1] for item in choices)

    def cost(node):
        result = rank(node)
        return (None, None) if result is None else tuple(map(str, result))

    rows, chosen = [], []
    for key, owner, family, local, reason, providers in links:
        picked = choose(owner, providers)
        if picked:
            state = "via_peers" if picked[0] else "local"
            source = providers[picked[2]]
            if owner[0] != source[0]:
                chosen.append(source)
        elif providers:
            state = "blocked"
        elif reason in ("unreadable_catalog", "not_captured"):
            state = reason
        else:
            state = "no_match"
        candidates = []
        for source in providers:
            hops, depth = cost(source)
            candidates.append(dict(store_index=str(roots.index(source[0])), artifact_row=names[source],
                                   chain_input_count=str(len(needs.get(source, ()))), input_chain_hops=hops,
                                   input_chain_depth=depth))
        hops, depth = cost(owner)
        rows.append(dict(store_index=str(key[0]), publication_row=names[owner], catalog_family=family,
                         local_input_row=local, chain_gap_row=str(offsets[key]) if reason else None,
                         input_chain_state=state, chain_candidates=candidates, chain_choice=str(picked[2]) if picked else None,
                         publication_chain_hops=hops, publication_chain_depth=depth))
    rows.sort(key=lambda r: (int(r["store_index"]), int(r["publication_row"]), r["chain_gap_row"] is None,
                             int(r["local_input_row"] if r["chain_gap_row"] is None else r["chain_gap_row"])))
    complete = [rank(owner) for owner in needs if rank(owner) is not None]
    totals = dict(chain_links=len(links), local_input_links=len(links) - len(gaps), declaring_files=len(needs),
                  input_chain_local=sum(h == 0 for h, _ in complete), input_chain_via_peers=sum(h > 0 for h, _ in complete),
                  input_chain_blocked=len(needs) - len(complete), chain_peer_choices=len(chosen),
                  chain_peer_paths=len(set(chosen)), chain_peer_named_bytes=sum((r / p).stat().st_size for r, p in set(chosen)),
                  chain_max_depth=max((d for _, d in complete), default=0), chain_max_peer_hops=max((h for h, _ in complete), default=0))
    issue = "unresolved_input_chains" if totals["input_chain_blocked"] else "local_input_gaps" if gaps else ""
    return rows, {k: str(v) for k, v in totals.items()}, issue


def exercise(args, work):
    producer = args.producer or args.exe
    prefix = [args.exe, "--offline", "!kmon", "store"] if args.producer else [args.exe, "--store"]

    def query(roots, *extra, status="partial"):
        out = run(*prefix, roots[0], *flags(roots), "/chains", *extra, "/json", code=int(status != "verified"))
        doc = json.loads(out)
        assert doc["status"] == status and doc["schema"] == "kn.evidence_store_chains.v1", doc.get("issue")
        for field in ("deletion_authorized", "disk_allocation_established", "independent_replicas_established",
                      "cross_store_replay_established"):
            assert doc[field] is False
        if status == "unavailable":
            assert doc["issue"] and doc["input_chain_rows"] == [] and not doc["next_input_chain_cursor"]
            assert not set(doc).intersection(("input_chain_totals", "input_chain_rows_sha256", "comparison_sources", "gap_totals"))
        return doc

    def check(roots, declarations):
        rows, totals, issue = expected(roots, declarations)
        gap_report = json.loads(run(*prefix, roots[0], *flags(roots), "/gaps", "/json", code=int(bool(issue))))
        before = [snapshot(r) for r in roots]
        doc = query(roots, status="partial" if issue else "verified")
        assert before == [snapshot(r) for r in roots]
        assert doc["issue"] == issue and doc["comparison_sources"] == gap_report["comparison_sources"]
        assert doc["gap_totals"] == gap_report["gap_totals"]
        assert doc["input_chain_totals"] == totals, (doc["input_chain_totals"], totals)
        assert len(doc["input_chain_rows"]) == len(rows)
        for actual, wanted in zip(doc["input_chain_rows"], rows):
            assert actual == wanted, (actual, wanted)
            if actual["chain_gap_row"] is not None:
                gap = gap_report["gap_rows"][int(actual["chain_gap_row"])]
                for key in ("store_index", "publication_row", "catalog_family", "local_input_row"):
                    assert actual[key] == gap[key]
        assert doc["input_chain_rows_sha256"] == sha(encoded(rows))
        return doc

    base, start, left, right, end = [work / name for name in ("closed", "input gaps", "first", "second", "leaf")]
    run(producer, "--produce-collection", base, "7")
    run(producer, "--produce-irp", base, "9", "-")
    roots = [start, left, right, end]
    for folder in roots:
        folder.mkdir()
    assert check(roots, [])["input_chain_rows"] == []
    ref = next((base / "image-references").iterdir()).relative_to(base).as_posix()
    irp = next(base.glob("*.knirp")).name
    blob = next(base.glob("irp-reference-*.knblob")).name
    raw = (base / ref).read_bytes()
    assert raw == (base / blob).read_bytes() and len(raw) == 5
    sweep = "image-sweeps/sweep-7-1.knsweep"
    read, recipe = "image-reads/reads-7-1.knreads", "image-reads/reads-7-1.knslice"
    other, other_recipe = "image-reads/reads-7-2.knreads", "image-reads/reads-7-2.knslice"
    manifest = json.loads((base / sweep).read_bytes())["payload"]["slices"][0]

    def declarations(folder):
        result = []
        if (folder / sweep).exists():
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

    local = check([base, start], declarations(base))
    assert local["input_chain_totals"]["chain_links"] == "8"
    for name in (sweep, irp):
        put(start, name, (base / name).read_bytes())
    for folder in (left, right):
        put(folder, read, (base / read).read_bytes() + (b"\n" if folder == left else b""))
        put(folder, recipe, (base / recipe).read_bytes())

    blocked = check(roots, all_links())
    assert sum(r["input_chain_state"] == "blocked" for r in blocked["input_chain_rows"]) == 2
    put(end, ref, raw)
    almost = check(roots, all_links())
    assert almost["input_chain_totals"]["input_chain_blocked"] == "1"
    put(end, blob, raw)
    covered = check(roots, all_links())
    assert covered["issue"] == "local_input_gaps" and covered["input_chain_totals"]["chain_max_peer_hops"] == "2"
    assert covered["input_chain_totals"]["chain_peer_paths"] == "4"
    assert covered["input_chain_totals"]["chain_peer_choices"] == "8"

    # One candidate now has the reference locally. It wins over the first
    # matching file despite the different wrapper at the first store.
    put(right, ref, raw)
    shortest = check(roots, all_links())
    assert shortest["input_chain_totals"]["chain_max_peer_hops"] == "1"
    assert sum(r["chain_choice"] == "1" for r in shortest["input_chain_rows"]) == 2
    put(start, read, (base / read).read_bytes())
    same = check(roots, all_links())
    assert any(r["chain_gap_row"] is None and r["input_chain_state"] == "via_peers" for r in same["input_chain_rows"])
    put(start, read, (base / other).read_bytes())
    details = approvals(start, right, ref, (base / recipe).read_bytes())
    for key, amount, reason in (("11", "0", "not_captured"), ("12", "5", "unreadable_catalog")):
        data = encoded(dict(schema="kn.irp_capture.v2", reference_captured_bytes=amount))
        path = put(start, f"irp-{key}-{sha(data)}.knirp", data)
        details.append((start, path, "irp", reason))
    links = all_links() + details
    report = check(roots, links)
    assert report["gap_totals"]["mismatched_inputs"] == "1"

    joined, cursors = [], []
    while True:
        more = ("/cursor", cursors[-1]) if cursors else ()
        page = query(roots, "/limit", "3", *more)
        for key in ("comparison_sources", "gap_totals", "input_chain_rows_sha256", "input_chain_totals"):
            assert page[key] == report[key]
        assert int(page["input_chain_offset"]) == len(joined) and 0 < len(page["input_chain_rows"]) <= 3
        joined.extend(page["input_chain_rows"])
        assert int(page["input_chain_rows_remaining"]) == len(links) - len(joined)
        token = page["next_input_chain_cursor"]
        if not token:
            break
        seal = sha(b"kn.store_chain_cursor.v1|" + encoded(page["comparison_sources"]) + b"|" +
                   page["input_chain_rows_sha256"].encode() + b"|" + str(len(joined)).encode())
        assert token == "knh1." + str(len(joined)) + "." + seal
        cursors.append(token)
    assert joined == report["input_chain_rows"]
    token = cursors[0]

    def stale(stores, cursor):
        assert query(stores, "/cursor", cursor, status="unavailable")["issue"] == "comparison_cursor_mismatch"

    stale(roots[::-1], token)
    stale(roots, token[:-1] + ("0" if token[-1] != "0" else "1"))
    stale(roots, token.replace(".3.", ".03."))
    for mode, field in (([], "next_comparison_cursor"), (["/gaps"], "next_gap_cursor")):
        cursor = json.loads(run(*prefix, start, *flags(roots), *mode, "/limit", "1", code=int(bool(mode))))[field]
        stale(roots, cursor)
        assert json.loads(run(*prefix, start, *flags(roots), *mode, "/cursor", token, code=1))["status"] == "unavailable"

    # A changed outer file invalidates a cursor even if the declaration and
    # all ranked choices have exactly the same content and ordinals.
    put(left, read, (base / read).read_bytes())
    stale(roots, token)
    assert check(roots, links)["input_chain_rows_sha256"] == report["input_chain_rows_sha256"]
    put(left, read, (base / read).read_bytes() + b"\n")

    for reply in (b"continue\n", b"interrupt\n"):
        cmd = [producer, "--hold-scan", start, *flags(roots), "/chains"]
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

    for opts in ([], ["/compare", left, "/gaps"], ["/compare", left, "/chains"], ["/compare", left, "/artifacts"],
                 ["/compare", left, "/retention"], ["/compare", left, "/impact", "7"],
                 ["/compare", left, "/scan-files"], ["/compare", left, "/limit", "4097"]):
        run(*prefix, start, "/chains", *opts, code=2)
    query([start, start], status="unavailable")
    query([start, work / "missing"], status="unavailable")
    (base / ref).unlink()
    query([start, base], status="unavailable")
    put(base, ref, raw)
    assert check([base, end], declarations(base))["input_chain_rows"] == local["input_chain_rows"]
    print("[store.chains] stores=4 committed=8 links=%d pages=%d crossings=2 mode=%s" %
          (len(joined), len(cursors) + 1, "cli" if args.producer else "harness"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--producer", type=Path, help="journal test binary when --exe is the offline CLI")
    parser.add_argument("--fixtures", type=Path, required=True)
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run the oracle with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="chains-", dir=options.fixtures) as temp:
        exercise(options, Path(temp))
