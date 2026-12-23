"""Time an assigned reviewer's follow-up work without disclosing the reference answers."""
from collections import Counter

import claim_cohort as cohort
import claim_review_observations as observations
import claim_review_packet as packet
import claim_review_pair as pair
import claim_review_work as work
from owned_module_benchmark import check, sha


RECEIPT = work.FAMILY + "_investigation.v1"
REPORT = work.FAMILY + "_investigation_report.v1"
MARKER = work.FAMILY + "_investigation_checkpoint.v1"
COMPARISON = work.FAMILY + "_comparison.v6"
# Canonical JSON escapes non-ASCII characters, including surrogate pairs.
LIMIT = 512 << 10
NOTE_LIMIT = 512
LINE_LIMIT = 4 * NOTE_LIMIT + 5
ATTEMPTS = ("reassessed", "failed")


def valid_note(note):
    return type(note) is str and 1 <= len(note) <= NOTE_LIMIT and note.isprintable() and bool(note.strip())


def response(line, *, observed=False):
    if not line:
        return "eof", None, None
    limit = LINE_LIMIT + (observations.VALUE_LIMIT + 1 if observed else 0)
    if len(line) < limit and line.endswith(b"\n"):
        try:
            answer = line[:-1].removesuffix(b"\r").decode("utf-8")
        except UnicodeDecodeError:
            return "invalid_input", None, None
        code, space, note = answer.partition(" ")
        if not space and code.isascii() and code.upper() in ("S", "Q"):
            return ("skipped" if code.upper() == "S" else "quit"), None, None
        if code.isascii() and code.upper() == "U" and valid_note(note):
            return "failed", None, note
        if code.isascii() and code.upper() in ("A", "B", "C"):
            if valid_note(note.partition(" ")[2] if observed else note):
                return "reassessed", code.upper(), note
    return "invalid_input", None, None


class Session:
    """Derive the second pass solely from the original packet and a verified first pass."""
    receipt_schema = RECEIPT

    def __init__(self, session, review, *, supplement=None, sources=None, review_set=None):
        check(session.receipt_schema in (packet.RECEIPT, packet.READBACK_RECEIPT), "expected isolated review")
        events, _ = work.checked_events(review, session.receipt_schema, session.receipt_binding, session.displays)
        self.receipt_binding = dict(session.receipt_binding, review_receipt_sha256=sha(review))
        requested = [i for i, event in events.items() if event["review_followup"] not in (None, "none")]
        self.screens = None
        self.line_limit = LINE_LIMIT
        if sources is not None:
            check(supplement is None, "unexpected external observations")
            supplement = observations.build(self.receipt_binding, requested, sources, review_set=review_set)
        check(review_set is None or supplement is not None, "missing joint observations")
        if supplement is not None:
            self.screens = observations.read(supplement, self.receipt_binding, requested, review_set=review_set)
            self.observation_packet = supplement
            self.receipt_schema = observations.RECEIPT
            self.receipt_binding["review_observations_sha256"] = sha(supplement)
            self.line_limit += observations.VALUE_LIMIT + 1
        self.displays = {}
        for i in requested:
            event = events[i]
            prompt = f"Prior answer {event['review_choice']}. Follow up now ({event['review_followup']}).\n"
            if self.screens is None:
                prompt += "Enter A/B/C or U for failed attempt, space and private observation or reason.\n"
            else:
                prompt += self.screens[i][0] + "\nA/B/C value note, ? for unknown value, or U reason on failure.\n"
            prompt += "Use S to skip or Q to end. Only enter information approved for retention.\n> "
            question = session.displays[i].removesuffix(work.INSTRUCTIONS.encode("ascii"))
            self.displays[i] = question + prompt.encode("ascii")

    def answer(self, index, line):
        state, choice, note = response(line, observed=self.screens is not None)
        answer = {}
        if self.screens is not None:
            value = None
            if state == "reassessed":
                value, _, note = note.partition(" ")
                if not observations.valid(value, self.screens[index][1]):
                    state, choice, note, value = "invalid_input", None, None, None
            answer["observation_value"] = value
        return state, dict(answer, investigation_choice=choice, investigation_note=note)

    def verify(self, raw):
        keys = "investigation_choice investigation_note"
        if self.screens is not None:
            keys += " observation_value"
        events, total = work.checkpoint(raw, self.receipt_schema, self.receipt_binding, self.displays, LIMIT, keys)
        states = Counter()
        for event in events.values():
            state, choice, note = event["state"], event["investigation_choice"], event["investigation_note"]
            if state == "reassessed":
                check(choice in ("A", "B", "C") and valid_note(note), "missing follow-up evidence")
            elif state == "failed":
                check(choice is None and valid_note(note), "missing failure reason")
            else:
                check((state == "skipped" or state in work.STOP) and choice is None and note is None,
                      "invalid investigation event")
            if self.screens is not None:
                value = event["observation_value"]
                expected = self.screens[event["case"]][1]
                check(observations.valid(value, expected) if state == "reassessed" else value is None,
                      "invalid observation value")
            states[state] += 1
        requested = len(self.displays)
        states["pending"] = requested - len(events)
        result = dict(schema=REPORT, **self.receipt_binding, investigation_sha256=sha(raw),
                      requested=requested, timed=len(events), states=dict(states),
                      investigation_elapsed_ns=str(total), complete=states["reassessed"] == requested)
        if self.screens is not None:
            result.update(schema=observations.REPORT)
        if self.receipt_binding["review_mode"] == work.READBACK:
            times = work.split_time(events.values())
            result.update(investigation_setup_ns=times["review_setup_ns"],
                          investigation_response_ns=times["review_response_ns"])
        return result, events

    def replay(self, raw):
        return self.verify(raw)[0]


def observation(review, events, index, readback):
    event = events.get(index) if events is not None else None
    if review["state"] != "reviewed":
        state = "no_review"
    elif review["review_followup"] == "none":
        state = "no_action"
    elif events is None:
        state = "missing_receipt"
    else:
        state = event["state"] if event else "pending"

    note = event["investigation_note"] if event else None
    result = dict(investigation_state=state, investigation_choice=event["investigation_choice"] if event else None,
                  investigation_note_sha256=sha(note.encode("utf-8")) if note else None,
                  investigation_elapsed_ns=None)
    if event:
        result["investigation_elapsed_ns"] = str(int(event["review_finished_ns"]) - int(event["review_started_ns"]))
    if readback:
        times = work.split_time([event]) if event else {}
        result.update(investigation_setup_ns=times.get("review_setup_ns"),
                      investigation_response_ns=times.get("review_response_ns"))
    # A first-pass decision to stop needs no second prompt. An absent,
    # unfinished or failed investigation never supplies a final verdict.
    result.update(investigation_final_choice=None, investigation_combined_ns=None)
    if state == "no_action":
        result.update(investigation_final_choice=review["review_choice"],
                      investigation_combined_ns=review["review_elapsed_ns"])
    elif state == "reassessed":
        total = int(review["review_elapsed_ns"]) + int(result["investigation_elapsed_ns"])
        result.update(investigation_final_choice=event["investigation_choice"], investigation_combined_ns=str(total))
    return result


def correct(row, role, key):
    verdict = cohort.DECISIONS.get(row[role][key])
    return verdict is not None and verdict == row["independent_reference"]


def outcomes(rows, role):
    requested = [q for q in rows if q[role]["review_followup"] not in (None, "none")]
    attempted = [q for q in requested if q[role]["investigation_state"] in ATTEMPTS]
    assessed = [q for q in attempted if q[role]["investigation_state"] == "reassessed"]
    known = [q for q in requested if q["independent_reference"] != "unknown"]
    matched = [q for q in assessed if q["independent_reference"] != "unknown"]
    before = sum(correct(q, role, "review_choice") for q in matched)
    after = sum(correct(q, role, "investigation_choice") for q in matched)
    both = sum(correct(q, role, "review_choice") and correct(q, role, "investigation_choice") for q in matched)
    final = [q for q in rows if q[role]["investigation_final_choice"] is not None]
    final_correct = sum(correct(q, role, "investigation_final_choice") for q in final)
    elapsed = sum(int(q[role]["investigation_elapsed_ns"]) for q in attempted)
    return dict(states=dict(Counter(q[role]["investigation_state"] for q in rows)),
                requested_over_registered=cohort.fraction(len(requested), len(rows)),
                attempted_over_requested=cohort.fraction(len(attempted), len(requested)),
                reassessed_over_requested=cohort.fraction(len(assessed), len(requested)),
                correct_over_known_requested=cohort.fraction(after, len(known)),
                correct_over_registered=cohort.fraction(after, len(rows)),
                final_over_registered=cohort.fraction(len(final), len(rows)),
                final_correct_over_registered=cohort.fraction(final_correct, len(rows)),
                attempted_ns=str(elapsed) if attempted else None,
                known_transitions=dict(pairs=len(matched), gained=after-both, lost=before-both,
                                       correct_both=both, correct_neither=len(matched)-before-after+both))


def compare(result, studies, receipts, records, *, sources=None, review_set=None):
    """Extend a verified pair. Missing follow-up evidence never removes a registered question."""
    rows = result["questions"]
    readback = result["review_mode"] == work.READBACK
    summaries = {}
    complete = True
    for role in pair.ROLES:
        study = studies[role]
        check(study.receipt_schema in (packet.RECEIPT, packet.READBACK_RECEIPT), "expected isolated assignment")
        raw = records[role]
        events = report = None
        session = None
        if receipts[role] is not None and (raw is not None or sources is not None):
            session = Session(study, receipts[role], sources=sources, review_set=review_set)
        if raw is not None:
            check(session is not None, "missing first pass")
            report, events = session.verify(raw)
        for row in rows:
            row[role].update(observation(row[role], events, row["case"], readback))
        summaries[role] = dict(checkpoint=report, **outcomes(rows, role))
        complete = complete and report is not None and report["complete"]
        if sources is not None:
            screens = session.screens if session else {}
            checks = observations.grade(rows, role, screens, events)
            summaries[role]["observation_checks"] = checks
            complete = complete and checks["complete"]

    attempted = [q for q in rows if all(q[r]["investigation_state"] in ATTEMPTS for r in pair.ROLES)]
    assessed = [q for q in attempted if all(q[r]["investigation_state"] == "reassessed" for r in pair.ROLES)]
    both = [q for q in assessed if all(correct(q, r, "investigation_choice") for r in pair.ROLES)]

    def times(field):
        return dict(attempted=pair.intervals(attempted, field), reassessed=pair.intervals(assessed, field),
                    both_correct=pair.intervals(both, field))

    # Sum each participant's own intervals on the same questions. Adding two
    # independently filtered totals would miss pairs with only one follow-up.
    final = [q for q in rows if all(q[r]["investigation_final_choice"] is not None for r in pair.ROLES)]
    final_correct = [q for q in final if all(correct(q, r, "investigation_final_choice") for r in pair.ROLES)]
    combined = dict(final=pair.intervals(final, "investigation_combined_ns"),
                    both_correct=pair.intervals(final_correct, "investigation_combined_ns"))
    summaries.update(complete=complete, paired_times=times("investigation_elapsed_ns"), paired_combined_times=combined)
    if readback:
        summaries.update(paired_setup_times=times("investigation_setup_ns"),
                         paired_response_times=times("investigation_response_ns"))
    if sources is not None:
        matched = [q for q in assessed if all(q[r]["observation_check"] == "matched" for r in pair.ROLES)]
        accurate = [q for q in matched if all(correct(q, r, "investigation_choice") for r in pair.ROLES)]
        summaries["paired_observations"] = dict(matched=len(matched), matched_and_correct=len(accurate),
                                                paired_times=pair.intervals(accurate, "investigation_elapsed_ns"))
    result.update(schema=observations.COMPARISON if sources is not None else COMPARISON,
                  review_pair_complete=result["complete"],
                  complete=result["complete"] and complete, investigation_outcomes=summaries)
