"""Check direct interprocess WCT observations against two cooperating mutex participants."""
import claim_cohort as cohort
import mutex_wait_evidence as mutex
from owned_module_benchmark import check, encoded, sha


FAMILY = "kn.wct_reference"
TRUST = "pinned_local_collector_and_cooperating_participants"
PRIMARY, RECIPROCAL, REPEATED = cohort.wct.PEER, cohort.wct.RECIPROCAL, cohort.wct.PEER_REPEAT
CLAIMS = (PRIMARY, RECIPROCAL, REPEATED)
POLICY = cohort.wct.READER["PROCESS_POLICY"]


def held(receipt, root):
    """Require live process and thread handles of the exact generation around both traversals."""
    if receipt["requested"] != root or not receipt["threads"]:
        return False
    for pin, key, created in ((receipt["process"], "pid", "process_created"),
                              (receipt["threads"][0], "tid", "thread_created")):
        if (pin["failure"] is not None or pin["id"] != root[key] or pin["requested"] != root[key] or
                pin["pid"] != root["pid"] or pin["created"] != root[created] or
                any(pin[p]["result"] != 258 for p in ("initial", "before", "after"))):
            return False
    return True


def retained_names(cap, journal):
    # Check both slots, including a mutex that never appeared in a traversal.
    for slot, item in enumerate(journal["objects"]):
        tail = f"\\BaseNamedObjects\\KnLiveDbg-Mutex-{cap['witness_id']}-{slot}"
        allowed = [f"\\Sessions\\{cap['session_id']}" + tail]
        if cap["session_id"] == 0:
            allowed.append(tail)
        if mutex.object_spelling(item["native_name"]) not in allowed:
            return False
    return True


def observation(journal, actors, row, slot):
    """Join one raw node triple to one call, with a tick of uncertainty across threads."""
    actor, peer = actors[slot], actors[1-slot]
    view = row["views"][slot]
    timing, query = view["timing"], view["receipt"]["query"]
    if not timing or not query or not query["ok"] or not query["nodes"]:
        return dict(state="query_unavailable")
    if not all((row["begin_qpc"], row["end_qpc"], timing["begin"], timing["end"])):
        return dict(state="clock_unavailable")
    start, end = int(timing["begin"]), int(timing["end"])
    if not 0 < start <= end:
        return dict(state="clock_unavailable")
    nodes = query["nodes"]

    def thread(node, root):
        return (node["type"] == 8 and node["status"] in (2, 3) and
                (node["pid"], node["tid"]) == (root["pid"], root["tid"]))

    if not thread(nodes[0], actor["root"]):
        return dict(state="other_root")
    if len(nodes) == 1 and not query["cycle"] and not actor["waits"]:
        # Absence is usable only with a complete actor transcript showing no peer
        # call at all and successful root-only queries throughout that ownership.
        owner = actor["owner"]
        if int(owner["acquired_qpc"]) + 1 < start and end + 1 < int(owner["until_qpc"]):
            return dict(state="root_only_without_call", owner_lines=[owner["acquired_line"], owner["until_line"]])
    if (len(nodes) != 3 or nodes[0]["status"] != 3 or nodes[1] != dict(type=3, status=6) or
            not thread(nodes[2], peer["root"])):
        return dict(state="no_direct_mutex_path")
    names = view["mutex_names"]
    if (len(names) != 1 or names[0]["node"] != 1 or names[0]["slot"] != 1-slot or
            names[0]["name_utf16le"] != journal["objects"][1-slot]["native_name"]["utf16le"]):
        return dict(state="object_unconfirmed")
    owner = peer["owner"]
    for call in actor["waits"]:
        if call["outcome"] in ("unobserved", "failed"):
            continue
        lo = max(int(call["begin_qpc"]), int(owner["acquired_qpc"]))
        hi = min(int(call["return_qpc"]), int(owner["until_qpc"]))
        if lo + 1 < start and end + 1 < hi:
            return dict(state="direct", attempt=call["attempt"], peer_blocked=nodes[2]["status"] == 3,
                        wait_lines=[call["begin_line"], call["return_line"]],
                        owner_lines=[owner["acquired_line"], owner["until_line"]])
    return dict(state="outside_call_or_ownership")


def rounds(cap, journal, actors):
    records = []
    previous = None
    for i, row in enumerate(cap["rounds"], 1):
        views = row["views"]
        bound = all(held(v["receipt"], a["root"]) for v, a in zip(views, actors, strict=True))
        directions = [observation(journal, actors, row, j) if bound else dict(state="generation_unconfirmed")
                      for j in (0, 1)]
        item = dict(round=i, directions=directions, reciprocal=False, repeated=False)
        records.append(item)
        if row["dispatch"] != "parallel" or not all(d.get("peer_blocked") for d in directions):
            previous = None
            continue
        starts = [int(v["timing"]["begin"]) for v in views]
        ends = [int(v["timing"]["end"]) for v in views]
        # One tick of uncertainty at either end. Do not join non-overlapping queries.
        interior = min(ends) - max(starts) - 2
        if interior <= 0:
            previous = None
            continue
        item.update(reciprocal=True, overlap_lower_bound_ticks=str(interior))
        attempts = [d["attempt"] for d in directions]
        if previous and row["pause"]["signal"]["result"] == 258:
            last, prior_attempts = previous
            gap = min(starts) - last - 1
            item["repeated"] = prior_attempts == attempts and gap * 1000 >= cap["pause_ms"] * int(cap["qpc_hz"])
        previous = max(ends), attempts
    return records


def references(report):
    rows = report["rounds"]
    no_call = [slot for slot in (0, 1) if rows and len(rows) == report["planned_rounds"] and
               all(r["directions"][slot]["state"] == "root_only_without_call" for r in rows)]
    result = {}
    for claim in CLAIMS:
        if claim == PRIMARY:
            hits = [r["round"] for r in rows if r["directions"][0]["state"] == "direct"]
        else:
            hits = [r["round"] for r in rows if r["reciprocal" if claim == RECIPROCAL else "repeated"]]
        evidence_id = None
        if hits:
            label = "supported"
            reason = {PRIMARY: "direct_path", RECIPROCAL: "overlap", REPEATED: "same_attempts_in_adjacent_rounds"}[claim]
            selected = [hits[0]-1, hits[0]] if claim == REPEATED else hits[:1]
        elif 0 in no_call or (claim != PRIMARY and no_call):
            label, reason = "refuted", "all_rounds_root_only_without_call"
            selected = [r["round"] for r in rows]
        else:
            label, reason, selected = "unknown", "scope_gap" if report["scope_gaps"] else "not_corroborated", []
        if selected:
            evidence_id = sha(encoded([FAMILY + "_evidence.v1", report["source_sha256"], report["journal_sha256"],
                                       claim, label, selected]))
        result[claim] = dict(actor_reference=label, reason=reason, evidence_rounds=selected, actor_evidence_id=evidence_id)
    return result


def inspect_capture(raw, pin, collector):
    check(sha(raw) == pin, "different capture")
    data = mutex.unpack(mutex.decode(raw))
    wct, journal = data["wct"], data["journal"]
    study = mutex.decode(journal)
    # Use the existing acquisition checks and actor state machines. Never
    # consume peer_path, sightings, intersections or the claim policy's facts.
    checked = mutex.assess(wct, journal)
    check(checked["collector_sha256"] == collector, "different collector")
    actors = checked["actors"]
    gaps = list(checked["scope_gaps"])
    report = dict(capture_sha256=pin, source_sha256=sha(wct), journal_sha256=sha(journal),
                  actor_transcripts=[a["transcript_sha256"] for a in actors], scope_gaps=gaps,
                  planned_rounds=None, rounds=[])
    if not gaps:
        cap = mutex.decode(wct)
        report.update(planned_rounds=cap["planned_rounds"])
        if retained_names(cap, study):
            report.update(rounds=rounds(cap, study, actors))
        else:
            gaps.append("retained_name_mismatch")
    report["references"] = references(report)
    report["complete"] = all(r["actor_reference"] != "unknown" for r in report["references"].values())
    generations = [(study["boot_id"], p["pid"], p["process_created"])
                   for p in [study["collector"]["process"], *(a["root"] for a in actors)]]
    return report, wct, study["witness_id"], generations


def reference_for(row, study):
    finding = dict(actor_reference="unknown", actor_evidence_id=None, evidence_rounds=[], reason="unsupported_question")
    if row["selection"].get("policy") == POLICY and row["claim"] in CLAIMS:
        if study is None or row["replay"] == "source_missing":
            finding.update(reason="capture_missing" if study is None else "source_missing")
        else:
            finding = study["references"][row["claim"]]
    return finding


def adjudicate(report, execution):
    sources = {r["source_sha256"]: r for r in report["sources"]}
    wct = {q["source_sha256"] for q in execution["questions"] if q["family"] == "wct"}
    check(sources.keys() <= wct, "capture not registered in this WCT cohort")
    questions = []
    for row in execution["questions"]:
        finding = reference_for(row, sources.get(row["source_sha256"]))
        label = finding["actor_reference"]
        questions.append(dict(case=row["case"], family=row["family"], source_sha256=row["source_sha256"],
                              claim=row["claim"], **finding, native_verdict=row["policy_verdict"],
                              native_conflict=cohort.conflict(label, row["policy_verdict"]),
                              submitted_reference=row["reference"], submitted_conflict=cohort.conflict(label, row["reference"])))
    labels = [q["actor_reference"] for q in questions]
    scores, paired, matches = cohort.rescore(execution, labels)
    for q, values in zip(questions, matches, strict=True):
        q["matches_actor"] = values
    matched = sum(s["registered_bytes_match"] for s in sources.values())
    report.update(execution=execution, questions=questions, actor_scores=scores, paired_actor_correct=paired,
                  matched_wct_sources=cohort.fraction(matched, len(wct)),
                  adjudicated_claims=cohort.fraction(len(labels) - labels.count("unknown"), len(labels)),
                  native_conflicts=sum(q["native_conflict"] is True for q in questions),
                  submitted_conflicts=sum(q["submitted_conflict"] is True for q in questions),
                  complete=execution["complete"] and all(q["native_conflict"] is False and not q["submitted_conflict"]
                                                         for q in questions))


def checked_captures(captures, collector):
    runs, generations, digests = set(), set(), set()
    for raw, pin in captures:
        result, wct, run, actors = inspect_capture(raw, pin, collector)
        digest = result["source_sha256"]
        check(digest not in digests and run not in runs and generations.isdisjoint(actors), "duplicate acquisition")
        runs.add(run)
        generations.update(actors)
        digests.add(digest)
        yield result, wct


def evaluate(captures, collector, registration=None, execution=None):
    sources = []
    for result, wct in checked_captures(captures, collector):
        digest = result["source_sha256"]
        if registration is not None:
            check(digest in registration.originals, "unregistered WCT source")
            original = registration.originals[digest]
            check(original is None or original == wct, "different WCT original")
            result.update(registered_bytes_match=original is not None)
        sources.append(result)
    report = dict(schema=FAMILY + "_report.v1", trust=TRUST, collector_sha256=collector, sources=sources,
                  complete=all(s["complete"] for s in sources),
                  fully_adjudicated_captures=cohort.fraction(sum(s["complete"] for s in sources), len(sources)))
    if execution is not None:
        adjudicate(report, execution)
    return report
