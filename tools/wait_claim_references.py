"""Adjudicate a retained lab wait using owner probes independently of the child's answer."""
import base64
from types import SimpleNamespace

import claim_cohort as cohort
import claim_execution as proof
import wait_lab_journal as lab
from owned_module_benchmark import check, encoded, fields, sha
from saved_etl_comparison import digest

FAMILY = "kn.wait_reference"
MANIFEST = FAMILY + "_manifest.v1"
ARCHIVE = FAMILY + "_archive.v1"
REPORT = FAMILY + "_report.v1"
MANIFEST_LIMIT = 128 << 10
ARCHIVE_LIMIT = 17 << 20
EFFECTS = ("wait_satisfied", "slot_selected_by_wait", "wait_consumed_signal_or_permit")


def roster(raw, manifest_pin, plan_raw):
    check(0 < len(raw) <= MANIFEST_LIMIT and sha(raw) == digest(manifest_pin), "wrong reference manifest")
    manifest = cohort.decode(raw)
    fields(manifest, "schema plan_sha256 bindings", "manifest")
    plan = cohort.validate_plan(plan_raw, manifest["plan_sha256"])
    sources = {case["source_sha256"] for case in plan["cases"] if case["family"] == "wait"}
    bindings = manifest["bindings"]
    check(manifest["schema"] == MANIFEST and type(bindings) is list and
          1 <= len(bindings) <= len(sources), "unexpected bindings")
    operations = set()
    for row in bindings:
        fields(row, "operation request_sha256 head_sha256 journal_sha256", "lab binding")
        key = lab.operation_id(row["operation"])
        digest(row["request_sha256"])
        digest(row["head_sha256"])
        pin = digest(row["journal_sha256"])
        check(key not in operations and pin in sources, "duplicate or unregistered lab operation")
        sources.remove(pin)
        operations.add(key)
    return plan, bindings


def effect(request, witness, signal=None):
    """Use only the parent's initial state, confirmed input and destructive probes."""
    if witness is None:
        return "missing_witness", None
    if any(witness["close_win32"]):
        return "cleanup_failed", None
    if any(witness["probe_win32"]):
        return "probe_failed", None
    added = None
    if "signal" in request:
        if not signal or not signal["applied"]:
            return "signal_unconfirmed", None
        # The successful parent API call adds exactly one available unit.
        # Do not use the native wait return, inferred selection or timing verdict.
        added = signal["slot"]
    ready, consumable, lost = [], set(), []
    for i, (spec, probes) in enumerate(zip(request["objects"], witness["probe_results"], strict=True)):
        # The parent drains until WAIT_TIMEOUT. A signalled manual event
        # instead yields two consecutive successes. No PSS snapshot or
        # wait result participates in interpreting these observations.
        kind, count, *_ = spec.split(":")
        initial = int(count) + (i == added)
        if initial:
            ready.append(i)
        if kind == "manual":
            if probes != ([0, 0] if initial else [258]):
                return "inconsistent_probes", None
            continue
        consumable.add(i)
        if probes[-1] != 258:
            return "inconsistent_probes", None
        decrement = initial - (len(probes) - 1)
        if decrement == 1:
            lost.append(i)
        elif decrement != 0:
            return "inconsistent_probes", None

    if not lost:
        # A manual event can satisfy a wait without changing any state.
        # Nor can an unchanged fixture distinguish a timeout from no call.
        return "no_distinct_effect", None
    if request["mode"] == "any":
        selected = ready[:1]
    else:
        selected = ready if len(ready) == len(request["objects"]) else []
    if lost != [i for i in selected if i in consumable]:
        return "inconsistent_probes", None
    return "observed_decrement", dict(selected=selected, consumed=lost)


def recover(binding, records):
    if records is None:
        return dict(**binding, state="missing_operation", effect=None), None
    scope = cohort.decode(records[0])["scope"]
    fields(scope, "operation store_sha256 principal_sha256 encrypted", "lab scope")
    check(scope["operation"] == binding["operation"] and type(scope["encrypted"]) is bool, "foreign operation")
    digest(scope["store_sha256"])
    digest(scope["principal_sha256"])
    report, journal = lab.evaluate(records, scope)
    check(journal is not None and all(report[k] == binding[k] for k in
                                     ("request_sha256", "head_sha256", "journal_sha256")), "unpinned lab journal")
    delivery = report["engine_returned"]
    prefix = proof.unbase(cohort.decode(records[3])["payload"]["journal_base64"], lab.READER["LIMIT"])
    if not delivery or delivery["approval_errno"] or delivery["approval_bytes"] != len(lab.approval_frame(prefix)):
        state, observed = "approval_unconfirmed", None
    else:
        state, observed = effect(report["request"], report["witness"], report.get("parent_signal"))
    row = dict(**binding, state=state, effect=observed, lab_state=report["state"],
               child=report["child"], scope=scope, objects=report["request"]["objects"],
               mode=report["request"]["mode"], collector_sha256=report["request"]["executable"]["sha256"],
               probes=report["witness"])
    if "signal" in report["request"]:
        receipt = report["parent_signal"]
        row["parent_signal"] = None if receipt is None else {
            k: receipt[k] for k in ("slot", "action", "call", "applied", "kernel_waker_identified")}
    return row, journal


def label(case, op):
    if op is None:
        return "unknown", "outside_roster"
    index, claim = case["slot"], case["claim"]
    if "objects" in op:
        check(index < len(op["objects"]), "slot outside lab operation")
    if claim not in EFFECTS:
        return "unknown", "not_observable_by_owner"
    observation = op["effect"]
    if observation is None:
        return "unknown", op["state"]
    positive = {"wait_satisfied": True, "slot_selected_by_wait": index in observation["selected"],
                "wait_consumed_signal_or_permit": index in observation["consumed"]}
    return ("supported" if positive[claim] else "refuted"), op["state"]


def reference_for(case, op):
    reference, reason = label(case, op)
    evidence_id = None
    if reference != "unknown":
        evidence_id = sha(encoded([FAMILY + "_effect.v1", op["request_sha256"], op["head_sha256"],
                                   case["source_sha256"], case["slot"], case["claim"], reference]))
    return reference, reason, evidence_id


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def pack(manifest, plan, chains):
    return encoded(dict(schema=ARCHIVE, manifest_base64=b64(manifest), plan_base64=b64(plan),
                        checkpoints_base64=[None if chain is None else list(map(b64, chain)) for chain in chains]))


def unpack(raw, manifest_pin):
    archive = proof.decode(raw, ARCHIVE_LIMIT)
    fields(archive, "schema manifest_base64 plan_base64 checkpoints_base64", "reference archive")
    manifest = proof.unbase(archive["manifest_base64"], MANIFEST_LIMIT)
    plan_raw = proof.unbase(archive["plan_base64"], cohort.PLAN_LIMIT)
    plan, bindings = roster(manifest, manifest_pin, plan_raw)
    chains = archive["checkpoints_base64"]
    check(archive["schema"] == ARCHIVE and type(chains) is list and len(chains) == len(bindings), "wrong roster")
    operations, journals, generations = {}, {}, set()
    directory = None
    remaining = cohort.DATA_LIMIT
    for binding, chain in zip(bindings, chains, strict=True):
        records = None
        if chain is not None:
            check(type(chain) is list and 4 <= len(chain) <= len(lab.PHASES), "invalid history")
            records = [proof.unbase(item, lab.LIMIT) for item in chain]
            remaining -= sum(map(len, records))
            check(remaining >= 0, "too much retained data")
        entry, source = recover(binding, records)
        pin = binding["journal_sha256"]
        operations[pin] = entry
        if source is not None:
            key = (entry["child"]["pid"], entry["child"]["process_created"])
            check(key not in generations, "repeated collector generation")
            generations.add(key)
            scope = entry["scope"]
            binding_key = (scope["store_sha256"], scope["principal_sha256"], scope["encrypted"])
            check(directory in (None, binding_key), "mixed lab stores")
            directory = binding_key
            journals[pin] = source
    return plan, sha(plan_raw), operations, journals


def adjudicate(report, execution):
    """Keep signed replay and registered scores intact. Rescore a separate copy of every attempt."""
    check(execution["plan_sha256"] == report["plan_sha256"], "different signed plan")
    for submitted, finding in zip(execution["questions"], report["questions"], strict=True):
        check(all(submitted[k] == finding[k] for k in ("case", "source_sha256", "claim")), "question mismatch")
    scores, paired, matches = cohort.rescore(execution, [q["owner_reference"] for q in report["questions"]])
    for finding, values in zip(report["questions"], matches, strict=True):
        finding["matches_owner"] = values
    report.update(execution=execution, owner_scores=scores, paired_owner_correct=paired,
                  complete=report["complete"] and execution["complete"])


def evaluate(raw, manifest_pin, args=None, snapshot=None):
    plan, plan_pin, operations, journals = unpack(raw, manifest_pin)
    rows = []
    for i, case in enumerate(plan["cases"], 1):
        pin = case["source_sha256"]
        op = operations.get(pin)
        reference, reason, evidence_id = reference_for(case, op)
        native = replay = None
        if pin in journals:
            replay, native, _ = cohort.original(case, journals[pin])
        rows.append(dict(case=i, source_sha256=pin, claim=case["claim"], slot=case.get("slot"),
                         owner_reference=reference, reason=reason, owner_evidence_id=evidence_id,
                         submitted_reference=case["reference"], submitted_conflict=cohort.conflict(reference, case["reference"]),
                         native_replay=replay, native_verdict=native, native_conflict=cohort.conflict(reference, native)))
    known = sum(row["owner_reference"] != "unknown" for row in rows)
    complete = known == len(rows) and all(
        row["native_replay"] == "complete" and row["native_conflict"] is False and not row["submitted_conflict"]
        for row in rows) and all(op.get("lab_state") == "verified" for op in operations.values())
    report = dict(schema=REPORT, manifest_sha256=manifest_pin, plan_sha256=plan_pin, archive_sha256=sha(raw),
                  trust="independently_pinned_local_checkpoints", lab_signatures_verified=False,
                  retained_operations=cohort.fraction(len(journals), len(operations)),
                  adjudicated_claims=cohort.fraction(known, len(rows)), complete=complete,
                  submitted_conflicts=sum(row["submitted_conflict"] is True for row in rows),
                  native_conflicts=sum(row["native_conflict"] is True for row in rows),
                  operations=list(operations.values()), questions=rows)
    if snapshot is not None:
        # The model registration independently rehashes each retained source
        # against this exact plan. Missing sources remain in the denominator.
        check(sha(snapshot) == args.package_sha256, "different signed snapshot")
        trusted = SimpleNamespace(plan_sha256=plan_pin, controller_sha256=args.controller_sha256,
                                  challenge=args.challenge, registration_sha256=args.registration_sha256,
                                  split_sha256=args.split_sha256, development=args.development)
        execution, _ = proof.replay_package(snapshot, trusted)
        adjudicate(report, execution)
    return report, journals
