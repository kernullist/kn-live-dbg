"""Common claim registration, canonical review and scoring for both evidence paths."""
import base64
from collections import Counter
import json
import os
import re
import runpy
from pathlib import Path

import io_claim_review as directory
import reviewed_claim_model as model
import wait_claim_review as wait
import wct_claim_review as wct
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import digest, local_path

FAMILY = "kn.claim_cohort"
POLICIES = {"wait": wait, "io": directory, "wct": wct}
SELECTION = {"wait": "slot max_lines", "io": "generation completion_port max_lines",
             "wct": "policy mutex_slot max_views"}
LIMITS = {"wait": wait.READER["LIMIT"], "io": directory.READER["CHANGE_JOURNAL_LIMIT"],
          "wct": wct.READER["OWNER_CAPTURE_LIMIT"]}
PLAN_LIMIT = 128 << 10
DATA_LIMIT = 12 << 20
PACKAGE_LIMIT = 17 << 20
INVALID = (ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError)
DECISIONS = {"A": "supported", "B": "refuted"}
ASSESSED = ("verified", "not_verified", "incomplete", "abstained")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=model.unique)


def validate_plan(raw, pin):
    check(0 < len(raw) <= PLAN_LIMIT and sha(raw) == digest(pin), "plan mismatch")
    plan = decode(raw)
    fields(plan, "schema arms cases", "plan")
    arms, cases = plan["arms"], plan["cases"]
    check(plan["schema"] == FAMILY + "_plan.v1" and type(arms) is list and 1 <= len(arms) <= 2 and
          type(cases) is list and 1 <= len(cases) <= 64, "invalid plan")
    for arm in arms:
        fields(arm, "exe_sha256 worker_sha256 model_sha256", "arm")
        for value in arm.values():
            digest(value)
    check(len(arms) == 1 or arms[0] != arms[1], "duplicate arm")
    questions, families = set(), {}
    for case in cases:
        family, claim = case["family"], case["claim"]
        fields(case, "family source_sha256 claim reference basis " + SELECTION[family], "question")
        original_pin = digest(case["source_sha256"])
        check(families.setdefault(original_pin, family) == family, "conflicting original types")
        check(claim in POLICIES[family].QUESTIONS and case["reference"] in ("supported", "refuted", "unknown"),
              "invalid question")
        basis = case["basis"]
        check(type(basis) is str and basis.strip() and len(basis.encode("utf-8")) <= 1024, "missing reference basis")
        if family == "wait":
            selection = uint(case["slot"], 15)
            uint(case["max_lines"], 32)
        elif family == "io":
            selection = uint(case["generation"], 8)
            check(selection and type(case["completion_port"]) is bool, "invalid request")
            uint(case["max_lines"], 128)
        else:
            selection = case["mutex_slot"]
            if selection is not None:
                uint(selection, 15)
            check(case["policy"] in wct.POLICIES and
                  (case["policy"] == wct.READER["MUTEX_POLICY"]) == (selection is not None), "invalid WCT scope")
            uint(case["max_views"], 16)
        key = (original_pin, family, selection, claim)
        check(key not in questions, "duplicate question")
        questions.add(key)
    return plan


def add_development_options(parser):
    parser.add_argument("--development-plan", action="append", nargs=2, metavar=("PATH", "SHA256"),
                        help="private v1 development plan and independent digest, repeat for 1-64 plans")
    parser.add_argument("--split-corpus", action="append", nargs=2, metavar=("PATH", "SHA256"),
                        help="also exclude shared sample families and independence groups using a pinned v1 corpus")


def read_split_corpus(inputs, path, pin):
    """Use the benchmark reader's partition rules for a roster of whole claim sources."""
    reader = runpy.run_path(str(Path(__file__).with_name("evaluate-corpus.py")))
    raw = read_file(inputs, local_path(path), reader["MAX_BYTES"])
    check(sha(raw) == digest(pin), "wrong split corpus")
    corpus = reader["decode_document"](raw)
    rows = reader["validate_corpus"](corpus)
    check(corpus["schema"] == "kn.benchmark_corpus.v1", "expected v1 split corpus")
    by_source = {}
    for row in rows.values():
        source = row["artifact_sha256"]
        check(source not in by_source and row["unit"] == "case" and row["holes_sha256"] == sha(b"[]")
              and row["truth"] == "unknown" and row["truth_ref_sha256"] is None, "invalid claim source case")
        by_source[source] = row
    return pin, by_source


def development_sources(inputs, paths, corpus=None):
    """Collect only distinct plan digests, registered source types and optional corpus metadata."""
    if not paths:
        check(corpus is None, "split corpus requires development plans")
        return None
    check(len(paths) <= 64, "invalid development roster")
    pins, sources = set(), {}
    for path, pin in paths:
        check(digest(pin) not in pins, "duplicate development plan")
        plan = validate_plan(read_file(inputs, local_path(path), PLAN_LIMIT), pin)
        pins.add(pin)
        for case in plan["cases"]:
            family = sources.setdefault(case["source_sha256"], case["family"])
            check(corpus is None or family == case["family"], "conflicting development source types")
    return sorted(pins), sources, read_split_corpus(inputs, *corpus) if corpus else None


def corpus_scope(corpus, excluded, originals):
    pin, rows = corpus
    check(rows.keys() == excluded.keys() | originals.keys(), "split corpus must cover exactly the registered sources")
    for partition, sources in (("development", excluded), ("heldout", originals)):
        for source, task in sources.items():
            row = rows[source]
            check(row["partition"] == partition and row["task"] == task, "wrong claim source partition or task")
    layers = {rows[source]["layer"] for source in originals}
    check(len(layers) == 1, "cannot pool evaluation layers")

    def distinct(sources, key):
        return len({rows[source][key] for source in sources})

    return dict(schema=FAMILY + "_split.v2", claim_corpus_sha256=pin, claim_evaluation_layer=layers.pop(),
                development_sample_families=distinct(excluded, "family"),
                evaluation_sample_families=distinct(originals, "family"),
                development_independence_groups=distinct(excluded, "independence_group"),
                evaluation_independence_groups=distinct(originals, "independence_group"))


def split_registration(plan, pin, development, records=None):
    pins, excluded, corpus = development
    originals = {case["source_sha256"]: case["family"] for case in plan["cases"]}
    check(originals.keys().isdisjoint(excluded), "development original in evaluation plan")
    if records is not None:
        # An absent original still counts above. A mislabeled file must also
        # pass the exclusion check on its actual bytes before any scoring.
        for name, data in records.items():
            if name.endswith(".source") and data is not None:
                check(sha(data) not in excluded, "development original in records")
    body = dict(schema=FAMILY + "_split.v1", plan_sha256=pin, development_plans_sha256=pins,
                development_originals=len(excluded), evaluation_originals=len(originals))
    if corpus is not None:
        body.update(corpus_scope(corpus, excluded, originals))
    return dict(body, split_sha256=sha(encoded(body)))


def layout(plan):
    slots = {}
    for i, case in enumerate(plan["cases"], 1):
        slots[case["source_sha256"] + ".source"] = LIMITS[case["family"]]
        for j in range(1, len(plan["arms"]) + 1):
            slots[f"{i}-{j}.preview"] = 64 << 10
            slots[f"{i}-{j}.result"] = 2 << 20
    return slots


def pack(plan_raw, records, split_pin=None):
    def b64(data):
        return None if data is None else base64.b64encode(data).decode("ascii")

    package = dict(schema=FAMILY + "_package.v1", plan_base64=b64(plan_raw),
                   records_base64={name: b64(raw) for name, raw in records.items()})
    if split_pin is not None:
        package.update(schema=FAMILY + "_package.v2", split_sha256=digest(split_pin))
    return encoded(package)


def unpack(data, pin, split_pin=None):
    # The canonical envelope has only two objects and no arrays. Bound
    # structural work before decoding a potentially large base64 payload.
    screened = split_pin is not None
    check(len(data) <= PACKAGE_LIMIT and data.count(b"{") == 2 and b"[" not in data
          and data.count(b":") <= 3 + int(screened) + 64 * 5, "invalid envelope")
    package = decode(data)
    fields(package, "schema plan_base64 records_base64" + (" split_sha256" if screened else ""), "package")
    if screened:
        check(package["schema"] == FAMILY + "_package.v2" and package["split_sha256"] == digest(split_pin),
              "wrong split")
    else:
        check(package["schema"] == FAMILY + "_package.v1", "wrong package")
    raw = base64.b64decode(package["plan_base64"], validate=True)
    plan = validate_plan(raw, pin)
    expected = layout(plan)
    slots = package["records_base64"]
    check(type(slots) is dict and slots.keys() == expected.keys(), "wrong roster")
    records = {}
    total = 0
    for name, limit in expected.items():
        value = slots[name]
        record = None if value is None else base64.b64decode(value, validate=True)
        if record is not None:
            total += len(record)
            check(len(record) <= limit and total <= DATA_LIMIT, "oversized record")
        records[name] = record
    check(pack(raw, records, split_pin) == data, "noncanonical package")
    return plan, records


def read_file(inputs, path, limit):
    inputs.files.parents(inputs.stack, path.parent, inputs.held, share_directory_writes=False)
    stream = inputs.stack.enter_context(inputs.files.hold(path))
    size = os.fstat(stream.fileno()).st_size
    check(size <= limit, "record outside budget")
    raw = stream.read(limit + 1)
    check(len(raw) == size, "short record")
    return raw


def publish_file(inputs, path, protection, raw):
    """Publish once and hold the checked file through publication of the roster."""
    from windows_private_archive import publish_archive, verify_pending_file

    def write(stream):
        check(stream.write(raw) == len(raw), "short archive write")
        return dict(archive_sha256=sha(raw))

    publish_archive(path, inputs.files, protection, write)
    stream, _ = inputs.open(path, len(raw))
    verify_pending_file(inputs.files, stream, protection)
    check(stream.read(len(raw) + 1) == raw, "archive readback differs")


def collect(inputs, args, dest):
    folder = local_path(args.records)
    raw = read_file(inputs, local_path(args.plan), PLAN_LIMIT)
    plan = validate_plan(raw, args.plan_sha256)
    expected = layout(plan)
    inputs.files.parents(inputs.stack, folder, inputs.held, share_directory_writes=False)
    check(not any(folder.samefile(parent) for parent in dest.parents), "output inside records")

    def listing():
        names = set()
        with os.scandir(folder) as items:
            for item in items:
                check(item.name in expected, "unexpected record")
                names.add(item.name)
        return names

    names = listing()
    records = {}
    remaining = DATA_LIMIT
    for name, limit in expected.items():
        value = None
        if name in names:
            value = read_file(inputs, folder / name, min(limit, remaining))
            remaining -= len(value)
        records[name] = value
    check(listing() == names, "roster changed during collection")
    return pack(raw, records, args.split_sha256)


def file_identity(info, limit):
    check(re.fullmatch("[0-9a-f]{16}", info["volume_serial"]) and re.fullmatch("[0-9a-f]{32}", info["file_id"])
          and uint(info["file_bytes"], limit), "invalid file identity")
    return dict(volume_serial=info["volume_serial"], file_id=info["file_id"], file_bytes=info["file_bytes"],
                opened_path_sha256=digest(info["opened_path_sha256"]))


def reconstruct(case, arm, raw, request):
    # File identities and the principal describe the recorded run. Replay never
    # resolves them to local paths, opens the binaries or sends the prompt.
    family = case["family"]
    origin = request["source"]
    kind = "capture" if family == "wct" else "journal"
    identity = file_identity(origin["file"], LIMITS[family])
    check(identity["file_bytes"] == len(raw), "source size mismatch")
    source = dict(kind=kind, principal_sha256=digest(origin["principal_sha256"]), file=identity,
                  **{kind + "_sha256": case["source_sha256"]})
    artifacts = {}
    for name, mib in (("exe", 512), ("worker", 64), ("model", 512)):
        info = request["artifacts"][name]
        artifacts[name] = dict(sha256=arm[name + "_sha256"], **file_identity(info, mib << 20))
    return propose(case, raw, source, artifacts)


def propose(case, raw, source, artifacts):
    family = case["family"]
    if family == "io":
        source = dict(source, completion_port=case["completion_port"])
    common = (raw, source, artifacts, case["claim"])
    if family == "wct":
        return wct.review(*common, case["max_views"], case["policy"], case["mutex_slot"])
    if family == "io":
        return directory.review(*common, case["generation"], case["max_lines"])
    return wait.review(*common, case["slot"], case["max_lines"])


def original(case, raw):
    pin = case["source_sha256"]
    check(sha(raw) == pin, "source digest mismatch")
    family = case["family"]
    if family == "wct":
        report = wct.investigate(raw, pin, case["max_views"], case["policy"], case["mutex_slot"])
    elif family == "io":
        source = dict(journal_sha256=pin, completion_port=case["completion_port"])
        report = directory.investigate(raw, source, case["generation"], case["max_lines"])
    else:
        report = wait.READER["investigate"](raw, pin, case["slot"], case["max_lines"])
    check(case["claim"] in report["plan"]["hypotheses"], "unavailable hypothesis")
    if report["status"] == "deferred":
        return "deferred", None, report["stop_reason"]
    check(report["status"] == "evaluated", "unusable replay")
    hypothesis, = [h for h in report["hypotheses"] if h["claim"] == case["claim"]]
    _, citations = POLICIES[family].observation(report, case["claim"])
    reason = None if citations else "no_relevant_observations"
    return report.get("replay_status", "complete"), hypothesis["verdict"], reason


def assess_slot(case, arm, raw, preview, result, reason):
    policy = POLICIES[case["family"]]
    failure = encoded(dict(schema=policy.FAMILY + "_error.v1", outcome="unavailable"))
    if preview is None:
        return "missing_preview", None
    if preview == failure and result is None:
        return "unavailable", None
    if reason:
        expected = encoded(dict(schema=policy.FAMILY + "_deferred.v1", reason=reason, model_calls=0))
        return ("deferred" if preview == expected and result is None else "invalid_preview"), None
    try:
        reviewed, _ = reconstruct(case, arm, raw, decode(preview)["request"])
        check(reviewed and encoded(reviewed) == preview, "review mismatch")
    except INVALID:
        return "invalid_preview", None
    if result is None:
        return "missing_result", None
    if result == failure:
        return "unavailable", None
    try:
        assessment = policy.assess(reviewed, raw, decode(result)["response"])
        check(encoded(assessment) == result, "assessment mismatch")
    except INVALID:
        return "invalid_result", None
    return assessment["outcome"], assessment["response"]["choice"]


def question(i, case, arms, records):
    raw = records[case["source_sha256"] + ".source"]
    verdict = reason = None
    if raw is None:
        replay = "source_missing"
    else:
        try:
            replay, verdict, reason = original(case, raw)
        except INVALID:
            replay = "source_invalid"
    reference = case["reference"]
    conflict = None if reference == "unknown" or verdict not in DECISIONS.values() else reference != verdict
    selection = {key: case[key] for key in SELECTION[case["family"]].split()}
    row = dict(case=i, family=case["family"], claim=case["claim"], selection=selection, source_sha256=case["source_sha256"],
               reference=reference, replay=replay, policy_verdict=verdict, reference_conflict=conflict,
               deferral=reason, attempts=[])
    for j, arm in enumerate(arms, 1):
        preview, result = (records[f"{i}-{j}.{kind}"] for kind in ("preview", "result"))
        if replay in ("source_missing", "source_invalid"):
            status, choice = replay, None
        else:
            status, choice = assess_slot(case, arm, raw, preview, result, reason)
        correct = None if choice not in DECISIONS or reference == "unknown" else DECISIONS[choice] == reference
        row["attempts"].append(dict(arm=j, preview_present=preview is not None, result_present=result is not None,
                                    status=status, choice=choice, matches_reference=correct))
    return row


def fraction(n, d):
    return dict(numerator=n, denominator=d, value=n / d if d else None)


def score(rows, index, artifacts):
    trials = [(row, row["attempts"][index]) for row in rows]
    known = [(r, t) for r, t in trials if r["reference"] != "unknown"]
    positives = [(r, t) for r, t in known if r["reference"] == "supported"]
    observed = [(r, t) for r, t in positives if r["replay"] == "complete" and r["deferral"] is None]
    answered = [t for _, t in known if t["choice"] in DECISIONS]
    supported = [t for t in answered if t["choice"] == "A"]
    correct = sum(t["matches_reference"] for t in answered)
    verified = sum(t["matches_reference"] and t["status"] == "verified" for t in answered)
    return dict(arm=index + 1, artifacts=artifacts, registered=len(rows), unknown=len(rows) - len(known),
                statuses=dict(Counter(t["status"] for _, t in trials)),
                choices=dict(Counter(t["choice"] for _, t in trials if t["choice"])),
                known_answer_accuracy=fraction(correct, len(answered)),
                known_correct_yield=fraction(correct, len(known)),
                verified_correct_yield=fraction(verified, len(known)),
                known_positive_precision=fraction(sum(t["matches_reference"] for t in supported), len(supported)),
                positive_recall=fraction(sum(t["choice"] == "A" for _, t in positives), len(positives)),
                observed_positive_recall=fraction(sum(t["choice"] == "A" for _, t in observed), len(observed)))


def compare(rows):
    counts = dict(both=0, first_only=0, second_only=0, neither=0, unknown=0)
    for row in rows:
        first, second = row["attempts"]
        if row["reference"] == "unknown":
            key = "unknown"
        elif first["matches_reference"]:
            key = "both" if second["matches_reference"] else "first_only"
        else:
            key = "second_only" if second["matches_reference"] else "neither"
        counts[key] += 1
    return counts


def conflict(reference, other):
    if reference == "unknown" or other not in DECISIONS.values():
        return None
    return reference != other


def rescore(execution, references):
    """Score the exact signed attempts again without changing their original labels or verification state."""
    rows = []
    for submitted, reference in zip(execution["questions"], references, strict=True):
        attempts = []
        for attempt in submitted["attempts"]:
            mismatch = conflict(reference, DECISIONS.get(attempt["choice"]))
            attempts.append(dict(attempt, matches_reference=None if mismatch is None else not mismatch))
        rows.append(dict(submitted, reference=reference, attempts=attempts))
    scores = []
    for i, arm in enumerate(execution["scores"]):
        result = score(rows, i, arm["artifacts"])
        verified = result["verified_correct_yield"]["numerator"]
        result.update(verified_over_registered=fraction(verified, len(rows)))
        if "confirmed_workers" in arm:
            from claim_worker import coverage
            attempts = [row["attempts"][i] for row in rows]
            result.update(**coverage(attempts, fraction))
            cpu = sum(bool(t["matches_reference"]) and t["status"] == "verified" and
                      t["execution"]["worker"]["kind"] == "cpu" for t in attempts)
            result.update(replayed_cpu_verified_over_registered=fraction(cpu, len(rows)))
        scores.append(result)
    return scores, compare(rows) if len(scores) == 2 else None, [
        [attempt["matches_reference"] for attempt in row["attempts"]] for row in rows]


def evaluate(data, pin, *, development=None, split_pin=None):
    check((development is None) == (split_pin is None), "incomplete split")
    plan, records = unpack(data, pin, split_pin)
    if development is not None:
        split = split_registration(plan, pin, development, records)
        check(split["split_sha256"] == split_pin, "split mismatch")
    report, status = summarize(plan, records, pin, sha(data))
    if development is not None:
        report.update(schema=FAMILY + "_report.v2", split=split)
    return report, status


def summarize(plan, records, pin, package_pin):
    arms = plan["arms"]
    rows = [question(i, c, arms, records) for i, c in enumerate(plan["cases"], 1)]
    sources = {name.removesuffix(".source"): raw for name, raw in records.items() if name.endswith(".source")}
    intact = sum(bool(raw) and sha(raw) == key for key, raw in sources.items())
    replays = Counter(row["replay"] for row in rows)
    complete = all(row["replay"] == "complete" and all(t["status"] in ASSESSED for t in row["attempts"])
                   for row in rows)
    return dict(schema=FAMILY + "_report.v1", plan_sha256=pin, package_sha256=package_pin, unit="claim",
                execution_authenticated=False, references_authenticated=False, complete=complete,
                original_retention=fraction(intact, len(sources)), replay_counts=dict(replays),
                complete_replay=fraction(replays["complete"], len(rows)),
                reference_conflicts=sum(r["reference_conflict"] is True for r in rows),
                scores=[score(rows, j, arm) for j, arm in enumerate(arms)],
                paired_correct=compare(rows) if len(arms) == 2 else None, questions=rows), int(not complete)
