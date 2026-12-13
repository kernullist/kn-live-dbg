"""Check declared input gaps against original files in disposable stopped stores."""
import argparse
from collections import Counter
import json
from pathlib import Path
import queue
import runpy
import shutil
import subprocess
import tempfile
import threading


common = runpy.run_path(str(Path(__file__).with_name("test-store-comparison.py")))
encoded, sha, run, snapshot, flags = [common[k] for k in ("encoded", "sha", "run", "snapshot", "flags")]


def put(root, path, data):
    dest = root / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return path


def need(path, digest, size=None, schema=None, payload=False):
    return dict(path=path, sha256=digest, digest_basis="unwrapped_payload" if payload else "file_bytes",
                bytes=str(size) if size is not None else None, required_schema=schema)


def agrees(data, declared):
    if declared["bytes"] is not None and int(declared["bytes"]) != len(data):
        return False
    if declared["required_schema"]:
        kind = "raw.bytes" if declared["path"].endswith(".knblob") else json.loads(data)["schema"]
        if kind != declared["required_schema"]:
            return False
    if declared["digest_basis"] == "unwrapped_payload":
        obj = json.loads(data)
        data = encoded(obj["payload"])
        assert sha(data) == obj.get("payload_sha256", obj.get("recipe_sha256"))
    return sha(data) == declared["sha256"]


def expected(roots, tables, problems):
    # Each test supplies its own list of declarations. Compute matches from the
    # named files. Use the local inventory for positions and retention labels.
    order, rows, unique = {}, [], {}
    for i, root in enumerate(roots):
        names = sorted(name for name in snapshot(root) if name != "store.knstorelock" and not name.startswith("collections/"))
        assert names == [item["artifact"]["path"] for item in tables[i]["artifacts"]]
        order[root] = {path: str(n) for n, path in enumerate(names)}
    counters = Counter()
    parents = {(root, path) for root, path, _, _ in problems}
    for root, path, family, declaration in problems:
        source = roots.index(root)
        local = None
        peers = []
        if isinstance(declaration, str):
            reason, declaration = declaration, None
        else:
            name = declaration["path"]
            local = order[root].get(name)
            reason = "missing" if local is None else "mismatched"
            if local is not None:
                assert not agrees((root / name).read_bytes(), declaration)
            matched = []
            for index, peer in enumerate(roots):
                if source == index:
                    continue
                number = order[peer].get(name)
                state = "absent"
                if number is not None:
                    state = "matched" if agrees((peer / name).read_bytes(), declaration) else "mismatched"
                item = dict(store_index=str(index), artifact_row=number, peer_input_state=state)
                if state == "matched":
                    label = tables[index]["artifacts"][int(number)]["retention"]
                    item.update(peer_retention=label, peer_has_input_gap=(peer, name) in parents)
                    policy = label in ("retired_requires_policy", "uncommitted_requires_policy")
                    matched.append(policy)
                    unique[peer, name] = ((peer / name).stat().st_size, policy)
                peers.append(item)
            counters["match"] += bool(matched)
            counters["none"] += not matched
            counters["policy"] += bool(matched) and all(matched)
        counters[reason] += 1
        rows.append(dict(store_index=str(source), publication_row=order[root][path], catalog_family=family,
                         input_gap=reason, declared_input=declaration, local_input_row=local, gap_peers=peers))
    rows.sort(key=lambda r: (int(r["store_index"]), int(r["publication_row"]), (r["declared_input"] or {}).get("path", "")))
    totals = dict(missing_inputs=counters["missing"], mismatched_inputs=counters["mismatched"],
                  unreadable_catalogs=counters["unreadable_catalog"], uncaptured_references=counters["not_captured"],
                  with_peer_match=counters["match"], without_peer_match=counters["none"], only_policy_matches=counters["policy"],
                  matched_peer_paths=len(unique), matched_peer_named_bytes=sum(n for n, _ in unique.values()),
                  policy_peer_paths=sum(flag for _, flag in unique.values()),
                  policy_peer_named_bytes=sum(n for n, flag in unique.values() if flag))
    return rows, {k: str(v) for k, v in totals.items()}


def approvals(root, peer, reference, recipe):
    policy = encoded(dict(schema="kn.image_approval_policy.v1"))
    manifest = encoded(dict(schema="kn.authorized_image_changes.v1"))
    ph, mh, rh = sha(policy), sha(manifest), sha(recipe)
    fp = put(peer, f"image-approvals/policy-{ph}.knapproval", policy)
    fm = put(peer, f"image-approvals/changes-{mh}.knchange", manifest)
    fr = put(peer, f"image-scope-inputs/{rh}.knscopeblob", recipe)
    ref_hash = Path(reference).stem
    common_hashes = dict(reference_sha256=ref_hash, policy_sha256=ph, manifest_sha256=mh)
    shared = [need(reference, ref_hash, schema="raw.bytes"), need(fp, ph, schema="kn.image_approval_policy.v1"),
              need(fm, mh, schema="kn.authorized_image_changes.v1")]
    declarations = []
    for key in ("77", "78", "79", "80"):
        if key == "77":
            path = f"image-approvals/assessment-{key}.knapprovalcase"
            schema = "kn.image_approval_publication.v1"
            assessment = dict(schema="kn.image_change_assessment.v1", policy_anchor_sha256=ph, **common_hashes)
            body = dict(collection_id=key, capture_sha256="c"*64, assessment=assessment, **common_hashes)
            extra = need("image-captures/capture-77-" + "c"*64 + ".kncapture", "c"*64)
        else:
            path = f"image-approvals/scope-assessment-{key}.knscopeapproval"
            schema = "kn.image_scope_approval_publication.v1"
            kind = json.loads(recipe)["schema"]
            if key == "79":
                kind = "kn.image_slice.v1" if kind != "kn.image_slice.v1" else "kn.image_slice.v2"
            size = len(recipe) + (key == "80")
            assessment = dict(schema="kn.image_scope_change_assessment.v1", policy_anchor_sha256=ph,
                              root_file_sha256=rh, **common_hashes)
            item = dict(logical_path="root.knslice", schema=kind, sha256=rh, bytes=str(size))
            body = dict(collection_id=key, scope_kind="slice", root_sha256=rh, assessment=assessment,
                        inputs=[item], **common_hashes)
            extra = need(fr, rh, size, kind)
        put(root, path, encoded(dict(schema=schema, publication_sha256=sha(encoded(body)), payload=body)))
        declarations.extend((root, path, "approval", dep) for dep in shared + [extra])
    return declarations


def overlap(producer, roots, query):
    with subprocess.Popen([producer, "--hold-scan", roots[0], *flags(roots), "/gaps", "/limit", "1"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        signal = queue.Queue()
        thread = threading.Thread(target=lambda: signal.put(proc.stdout.readline()), daemon=True)
        thread.start()
        try:
            assert signal.get(timeout=30).strip() == b"[journal.stage] store_comparison_held"
            thread.join(timeout=10)
            assert query(roots[::-1], status="unavailable")["issue"] == "store_busy"
            assert proc.poll() is None
            data, errors = proc.communicate(b"continue\n", timeout=30)
            assert proc.returncode == 1 and json.loads(data)["status"] == "partial", (data[:200], errors)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)
            thread.join(timeout=10)


def exercise(args, work):
    producer = args.producer or args.exe
    prefix = [args.exe, "--offline", "!kmon", "store"] if args.producer else [args.exe, "--store"]

    def query(roots, *options, status="partial"):
        data = run(*prefix, roots[0], *flags(roots), "/gaps", *options, "/json", code=int(status != "verified"))
        report = json.loads(data)
        assert report["schema"] == "kn.evidence_store_gaps.v1" and report["status"] == status, report.get("issue")
        for field in ("deletion_authorized", "disk_allocation_established", "independent_replicas_established",
                      "cross_store_replay_established"):
            assert report[field] is False
        if status == "unavailable":
            assert report["issue"] and report["gap_rows"] == [] and not report["next_gap_cursor"]
            assert not set(report).intersection(("gap_totals", "comparison_sources", "gap_rows_sha256"))
        else:
            assert report["issue"] == ("local_input_gaps" if status == "partial" else "")
        return report

    def check(roots, problems):
        tables = [json.loads(run(*prefix, r, "/artifacts", "/json")) for r in roots]
        comparison = json.loads(run(*prefix, roots[0], *flags(roots), "/json"))
        before = [snapshot(r) for r in roots]
        rows, totals = expected(roots, tables, problems)
        report = query(roots, status="partial" if problems else "verified")
        assert report["comparison_sources"] == comparison["comparison_sources"]
        for table, source in zip(tables, report["comparison_sources"]):
            assert table["artifacts_sha256"] == source["artifacts_sha256"] == sha(encoded(table["artifacts"]))
            assert table["catalog_sha256"] == source["catalog_sha256"] == sha(encoded(table["collections"]))
        assert report["gap_totals"] == totals, (report["gap_totals"], totals)
        assert len(rows) == len(report["gap_rows"])
        for actual, target in zip(report["gap_rows"], rows):
            assert actual == target, (actual, target)
        assert report["gap_rows_sha256"] == sha(encoded(rows))
        assert before == [snapshot(r) for r in roots]
        return report

    def stale(roots, token):
        assert query(roots, "/cursor", token, status="unavailable")["issue"] == "comparison_cursor_mismatch"

    seed, local, loose, altered = [work / x for x in ("closed", "with gaps", "candidate", "different")]
    run(producer, "--produce-collection", seed, "7")
    run(producer, "--produce-irp", seed, "9", "-")
    for r in local, loose, altered:
        r.mkdir()
    assert check([seed, local], [])["gap_rows"] == []
    ref = next((seed / "image-references").iterdir()).relative_to(seed).as_posix()
    irp = next(seed.glob("*.knirp")).name
    irp_ref = next(seed.glob("irp-reference-*.knblob")).name
    raw = (seed / ref).read_bytes()
    assert raw == (seed / irp_ref).read_bytes() and len(raw) == 5
    sweep, read, recipe, second = ("image-sweeps/sweep-7-1.knsweep", "image-reads/reads-7-1.knreads",
                                   "image-reads/reads-7-1.knslice", "image-reads/reads-7-2.knreads")
    for name in sweep, irp, second:
        put(local, name, (seed / name).read_bytes())
    manifest = json.loads((seed / sweep).read_bytes())["payload"]["slices"][0]
    image_need = need(ref, sha(raw), len(raw))
    problems = [(local, sweep, "image", need(read, manifest["raw_payload_sha256"], payload=True)),
                (local, sweep, "image", need(recipe, manifest["recipe_sha256"], payload=True)),
                (local, sweep, "image", need(ref, sha(raw))), (local, second, "image", image_need),
                (local, irp, "irp", need(irp_ref, sha(raw), len(raw), "raw.bytes"))]
    pair = check([local, seed], problems)
    assert pair["gap_totals"]["with_peer_match"] == "5" and pair["gap_totals"]["matched_peer_paths"] == "4"

    # One byte-identical reference in the wrong namespace cannot satisfy the IRP.
    put(loose, ref, raw)
    single = check([local, loose], problems)
    assert single["gap_totals"]["only_policy_matches"] == "2"
    assert single["gap_totals"]["policy_peer_named_bytes"] == "5"
    assert single["gap_totals"]["without_peer_match"] == "3"

    # The sweep requests a payload. Change the outer file bytes while retaining
    # that payload, then give it a separate missing dependency at the peer.
    (loose / ref).unlink()
    put(loose, read, (seed / read).read_bytes() + b"\n")
    put(local, read, (seed / second).read_bytes())
    put(altered, read, (seed / second).read_bytes())
    problems.extend((root, read, "image", image_need) for root in (loose, local, altered))
    roots = [local, loose, altered, seed]
    mixed = check(roots, problems)
    mismatch = next(r for r in mixed["gap_rows"] if r["input_gap"] == "mismatched")
    assert [p["peer_input_state"] for p in mismatch["gap_peers"]] == ["matched", "mismatched", "matched"]
    assert mismatch["gap_peers"][0]["peer_has_input_gap"] and not mismatch["gap_peers"][2]["peer_has_input_gap"]

    # Unreadable and explicitly uncaptured inputs have no target to look up.
    for key, amount, reason in (("10", "0", "not_captured"), ("11", "5", "unreadable_catalog"), ("12", "6", None)):
        document = json.loads((seed / irp).read_bytes()) if reason is None else {"schema": "kn.irp_capture.v2"}
        document["reference_captured_bytes"] = amount
        data = encoded(document)
        name = put(local, f"irp-{key}-{sha(data)}.knirp", data)
        problems.append((local, name, "irp", reason or need(irp_ref, sha(raw), 6, "raw.bytes")))
    for path, family, schema in (("image-sweeps/sweep-7-2.knsweep", "image", "kn.image_sweep.v1"),
                                 ("image-approvals/assessment-76.knapprovalcase", "approval", "kn.image_approval_publication.v1")):
        put(local, path, encoded(dict(schema=schema)))
        problems.append((local, path, family, "unreadable_catalog"))
    problems.extend(approvals(local, altered, ref, (seed / recipe).read_bytes()))
    report = check(roots, problems)
    assert report["gap_totals"]["unreadable_catalogs"] == "3"
    assert report["gap_totals"]["uncaptured_references"] == "1"
    assert report["gap_totals"]["without_peer_match"] == "4"

    joined, tokens = [], []
    while True:
        page = query(roots, "/limit", "3", *(("/cursor", tokens[-1]) if tokens else ()))
        for field in ("gap_totals", "gap_rows_sha256", "comparison_sources"):
            assert page[field] == report[field]
        assert int(page["gap_offset"]) == len(joined) and 0 < len(page["gap_rows"]) <= 3
        joined.extend(page["gap_rows"])
        assert int(page["gap_rows_remaining"]) == len(problems) - len(joined)
        token = page["next_gap_cursor"]
        if not token:
            break
        seal = sha(b"kn.store_gap_cursor.v1|" + encoded(report["comparison_sources"]) + b"|" +
                   report["gap_rows_sha256"].encode() + b"|" + str(len(joined)).encode())
        assert token == "kng1." + str(len(joined)) + "." + seal
        tokens.append(token)
    assert joined == report["gap_rows"]
    token = tokens[0]
    other = json.loads(run(*prefix, local, *flags(roots), "/limit", "1", "/json"))["next_comparison_cursor"]
    for invalid in (other, token.replace(".3.", ".03."), token[:-1] + ("1" if token[-1] == "0" else "0")):
        stale(roots, invalid)
    assert json.loads(run(*prefix, local, *flags(roots), "/cursor", token, "/json", code=1))["status"] == "unavailable"
    stale(roots[::-1], token)
    overlap(producer, roots, query)
    assert check(roots, problems) == report
    for opts in ([], ["/compare", seed, "/gaps"], ["/compare", seed, "/retention"],
                 ["/compare", seed, "/artifacts"], ["/compare", seed, "/scan-files"], ["/compare", seed, "/limit", "4097"]):
        run(*prefix, local, "/gaps", *opts, code=2)
    query([local, local], status="unavailable")
    query([local, work / "absent"], status="unavailable")
    put(loose, read, (seed / read).read_bytes())
    stale(roots, token)
    # The outer-file change affects the binding even though the peer match stays true.
    assert check(roots, problems)["gap_rows_sha256"] == report["gap_rows_sha256"]
    (seed / ref).unlink()
    query(roots, status="unavailable")
    put(seed, ref, raw)
    assert check(roots, problems)["gap_rows"] == joined
    print("[store.gaps] stores=4 rows=%d pages=%d unreadable=3 uncaptured=1 mode=%s" %
          (len(joined), len(tokens) + 1, "cli" if args.producer else "harness"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--producer", type=Path, help="journal test binary when --exe is the offline CLI")
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run the oracle with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="gaps-", dir=options.fixtures) as temp:
        exercise(options, Path(temp))
