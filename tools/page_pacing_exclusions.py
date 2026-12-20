"""Index private page-pacing development recordings for exclusion from later evaluations."""
import argparse
import json
from pathlib import Path
import runpy
import sys


HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE / "analyze-page-pacing.py"))
C, R = P["C"], P["R"]
check, sha, pin = C["check"], C["sha"], C["pin"]
SCHEMA = "kn.page_ceiling_exclusions.v1"
SOURCES = (Path(__file__).name, "analyze-page-pacing.py", "pipeline_delay_peaks.py",
           "analyze-pressure-wakes.py", "analyze-pressure-shutdown.py",
           "analyze-pressure-repeats.py", "analyze-page-backlog.py")


def readers():
    # The paired controller already pins Python, the capture and publication
    # helpers and the transitive idle-load readers.
    return dict(R["P"]["controller"](), pacing_readers={f: sha((HERE / f).read_bytes()) for f in SOURCES})


def identity(raw):
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=P["B"]["LOAD"]["unique_object"])
    controls, mixed = data["runs"][:2]
    check((controls["name"], mixed["name"]) == ("pages", "mixed"), "missing page trials")

    def timeline(trial):
        fingerprints = set()
        R["register_page_times"](trial, fingerprints)
        return fingerprints.pop()

    return dict(receipt_sha256=sha(raw), control_timeline_sha256=timeline(controls),
                mixed_timeline_sha256=timeline(mixed))


def reserve(item, seen):
    C["fields"](item, "receipt_sha256 control_timeline_sha256 mixed_timeline_sha256", "page identity")
    keys = {pin(digest) for digest in item.values()}
    check(len(keys) == 3 and seen.isdisjoint(keys), "reused page recording or timeline")
    seen.update(keys)


def index(inputs, output):
    check(0 < len(inputs) <= 36, "expected one to 36 development recordings")
    sources = readers()
    items, seen = [], set()
    for filename, digest in inputs:
        raw = C["read_bytes"](Path(filename), C["MAX_BYTES"])
        check(sha(raw) == pin(digest), "wrong development digest")
        # Validate the original before extracting either timeline. Older
        # pacing versions did not register their page-only controls.
        P["analyze"](raw, set())
        item = identity(raw)
        reserve(item, seen)
        items.append(item)
    check(readers() == sources, "reader changed during replay")
    return C["publish"](output, dict(schema=SCHEMA, controller=sources, excluded_page_recordings=items))


def exclusions(groups):
    """Bind complete indexes, including roles and original byte digests."""
    seen, indexes = set(), []
    sources = readers()
    for path, digest in groups:
        record = C["document"](Path(path), pin(digest))
        C["fields"](record, "schema controller excluded_page_recordings", "development index")
        items = record["excluded_page_recordings"]
        check(record["schema"] == SCHEMA and record["controller"] == sources and
              type(items) is list and 0 < len(items) <= 36, "invalid development index")
        for item in items:
            reserve(item, seen)
        indexes.append(digest)
    check(indexes, "missing development indexes")
    return dict(exclusion_indexes=sorted(indexes), excluded_runs=len(seen) // 3), seen


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", required=True, nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--output", action="append", type=Path, required=True)
    options = parser.parse_args(args)
    check(len(options.output) == 1, "expected a single index destination")
    digest = index(options.input, options.output[0])
    print(json.dumps(dict(exclusion_sha256=digest, excluded_runs=len(options.input))))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, ArithmeticError, AttributeError, LookupError, OSError, RecursionError,
            StopIteration, TypeError, ValueError) as error:
        print(f"page exclusion failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
