"""Check endpoint byte runs and provenance against the original retained Windows pages."""

import argparse
from functools import lru_cache
import hashlib
import itertools
import json
import os
from pathlib import Path
import subprocess
import tempfile


def run(command, expected=0):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=60)
    assert result.returncode == expected, (command[1:3], result.returncode, result.stderr[:200])
    return result.stdout


@lru_cache(maxsize=64)
def differences(a, b):
    assert len(a) == len(b) == 4096
    offsets = [i for i, (left, right) in enumerate(zip(a, b)) if left != right]
    runs = []
    for _, group in itertools.groupby(enumerate(offsets), lambda entry: entry[1] - entry[0]):
        members = [offset for _, offset in group]
        runs.append({"offset": str(members[0]), "length": str(len(members))})
    return len(offsets), runs


def check(cli, fixture, previous, root):
    truth = {}
    for line in run([fixture, "--write-page-content", root]).decode().splitlines():
        i, allocation, address, catalog, generation, _ = line.split()
        truth[int(i)] = (int(allocation), int(address), catalog, int(generation))
    assert set(truth) == set(range(1, 44))
    records = list(range(12, 44))
    assert len({truth[i] for i in records}) == 1
    files = {i: root / "cases" / f"{i}.kncase" for i in truth}
    originals = {i: json.loads(path.read_bytes())["payload"] for i, path in files.items()}
    receipts = root / "case-mapping-generations"

    def command(labels):
        return [cli, "--offline", "!kmon", "relate", *(files[i] for i in labels)]

    def query(labels, *options, content=True, expected=0):
        args = [*command(labels), "/mapping-generations", receipts]
        if content:
            args.append("/page-content")
        return json.loads(run([*args, *options, "/json"], expected))

    def verify(report):
        observations = {row["id"]: row for row in report["observations"]}
        seen = set()
        for edge in report["decisions"]:
            labels = tuple(int(Path(observations[edge[side]]["source_path"]).stem) for side in ("left", "right"))
            seen.add(tuple(sorted(labels)))
            assert not any(edge[field] for field in ("mapping_lifetime_bound", "changed_between_established",
                                                     "execution_established", "write_established", "causality_established",
                                                     "continuous_observation_established", "exact_wall_clock_gap_established"))
            data = edge["page_content"]
            if all(label in records for label in labels):
                assert edge["mapping_comparison"] == "same_observed_generation" and data is not None, labels
            if edge["mapping_comparison"] not in ("same_observed_generation", "different_observed_generations"):
                assert data is None, labels
                continue
            pages = []
            for side, label in zip(("left", "right"), labels):
                row = observations[edge[side]]
                spans = originals[label]["spans"]
                index, = (index for index, span in enumerate(spans) if span["role"] == "target_page")
                assert data[side + "_span_pointer"] == f"/payload/spans/{index}" and spans[index]["state"] == "valid"
                pages.append(bytes.fromhex(spans[index]["bytes_hex"]))
                assert data["range_base"] == spans[index]["address"] == str(truth[label][1])
                assert row["catalog_assignment"]["assignment"]["page_sha256"] == hashlib.sha256(pages[-1]).hexdigest()
                assert row["catalog_assignment"]["original_bytes_sha256"] == hashlib.sha256(files[label].read_bytes()).hexdigest()
            count, ranges = differences(*pages)
            assert data["compared_bytes"] == "4096" and data["observed_bytes_equal"] == (count == 0)
            assert data["differing_byte_count"] == str(count) and data["differing_ranges"] == ranges, labels
        return seen

    controls = [1, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17]
    report = query(controls, "/limit", "128")
    assert len(verify(report)) == len(controls) * (len(controls) - 1) // 2
    for a, b, count, runs in ((12, 13, 3, 2), (13, 14, 0, 0), (12, 15, 3, 2), (12, 16, 4096, 1),
                              (12, 17, 2048, 2048), (1, 3, 0, 0)):
        edge = query([a, b])["decisions"][0]
        assert edge["page_content"]["differing_byte_count"] == str(count) and len(edge["page_content"]["differing_ranges"]) == runs
        assert edge["mapping_comparison"] == ("different_observed_generations" if a == 1 else "same_observed_generation")
    late = query([12, 16], "/gap-ms", "0")["decisions"][0]
    assert late["status"] == "contradicted" and late["page_content"]["differing_byte_count"] == "4096"
    ambiguous = query([1, 2, 3, 9], "/limit", "1")
    assert ambiguous["decisions"][0]["page_content"] is None and ambiguous["next_cursor"]
    assert all(edge["page_content"] is None for edge in query([1, 2, 3, 9])["decisions"])

    seen = set()
    cursor = ""
    while True:
        flags = ["/cursor", cursor] if cursor else []
        page = query(records[::-1] if cursor else records, "/limit", "128", "/budget-ms", "5000", *flags)
        pairs = verify(page)
        assert not (seen & pairs) and len(pairs) == int(page["returned_pairs"])
        seen |= pairs
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert seen == set(itertools.combinations(records, 2))

    few = [12, 13, 16]
    expected = query(few)
    for action in ("--read-page-content", "--read-locked-page-content"):
        assert json.loads(run([fixture, action, receipts, *(files[i] for i in few)])) == expected
    assert json.loads(run([fixture, "--read-page-content", "", *(files[i] for i in few)], 1))["status"] == "invalid_query"
    with_ranges = query(few, "/limit", "1")
    basic = query(few, "/limit", "1", content=False)
    assert with_ranges["store_digest"] == basic["store_digest"] and with_ranges["query_digest"] != basic["query_digest"]
    assert "page_content" not in basic["decisions"][0]
    for enabled, token in ((False, with_ranges["next_cursor"]), (True, basic["next_cursor"])):
        stale = query(few, "/limit", "1", "/cursor", token, content=enabled, expected=1)
        assert stale["status"] == "stale_or_invalid_cursor" and not stale["decisions"]
    deferred = query(few, "/budget-ms", "0", expected=1)
    assert deferred["status"] == "query_budget_deferred" and not deferred["decisions"] and not deferred["next_cursor"]
    if previous:
        for options in ([], ["/mapping-generations", receipts], ["/mapping-generations", receipts, "/arrival-times", receipts]):
            cmd = [*command(few), *options, "/limit", "1", "/json"]
            assert run([previous, *cmd[1:]]) == run(cmd)
    for options in (["/page-content"], ["/page-content", "/page-content", "/mapping-generations", receipts]):
        run([*command(few), *options], 2)

    for name, target in (("original", files[12]), ("receipt", receipts / (files[12].name + ".knmapping"))):
        alias = root / (name + "-alias")
        os.link(target, alias)
        prior = target.read_bytes()
        for stream, extra in (("stdout", []), ("stderr", ["/invalid"])):
            with alias.open("r+b") as sink:
                result = subprocess.run([*command(few), *extra, "/page-content", "/mapping-generations", receipts], timeout=30,
                                        **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink})
            assert result.returncode == 2 and not result.stdout and not result.stderr and target.read_bytes() == prior
    print("496 owned page pairs matched original span pointers, raw hashes and every contiguous differing run; "
          "split generations, conflicting inputs, query modes, cursors, budgets and output handles passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--previous-cli", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kmon-content-") as folder:
        check(args.cli.resolve(), args.fixture.resolve(), args.previous_cli, Path(folder))
