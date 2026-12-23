"""Time an assigned reviewer's follow-up work without disclosing the reference answers."""
from collections import Counter

import claim_cohort as cohort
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


def response(line):
    if not line:
        return "eof", None, None
    if len(line) < LINE_LIMIT and line.endswith(b"\n"):
        try:
            answer = line[:-1].removesuffix(b"\r").decode("utf-8")
        except UnicodeDecodeError:
            return "invalid_input", None, None
        code, space, note = answer.partition(" ")
        if not space and code.isascii() and code.upper() in ("S", "Q"):
            return ("skipped" if code.upper() == "S" else "quit"), None, None
        if code.isascii() and code.upper() in ("A", "B", "C", "U") and valid_note(note):
            if code.upper() == "U":
                return "failed", None, note
            return "reassessed", code.upper(), note
    return "invalid_input", None, None


class Session:
    """Derive the second pass solely from the original packet and a verified first pass."""
    receipt_schema = RECEIPT

    def __init__(self, session, review):
        check(session.receipt_schema in (packet.RECEIPT, packet.READBACK_RECEIPT), "expected isolated review")
        events, _ = work.checked_events(review, session.receipt_schema, session.receipt_binding, session.displays)
        self.receipt_binding = dict(session.receipt_binding, review_receipt_sha256=sha(review))
        self.displays = {}
        for i, event in events.items():
            action = event["review_followup"]
            if action in (None, "none"):
                continue
            prompt = (f"Prior answer {event['review_choice']}. Follow up now ({action}).\n"
                      "Enter A/B/C or U for failed attempt, space and private observation or reason.\n"
                      "Use S to skip or Q to end. Only enter information approved for retention.\n> ")
            question = session.displays[i].removesuffix(work.INSTRUCTIONS.encode("ascii"))
            self.displays[i] = question + prompt.encode("ascii")

    def verify(self, raw):
        events, total = work.checkpoint(raw, RECEIPT, self.receipt_binding, self.displays, LIMIT,
                                        "investigation_choice investigation_note")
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
            states[state] += 1
        requested = len(self.displays)
        states["pending"] = requested - len(events)
        result = dict(schema=REPORT, **self.receipt_binding, investigation_sha256=sha(raw),
                      requested=requested, timed=len(events), states=dict(states),
                      investigation_elapsed_ns=str(total), complete=states["reassessed"] == requested)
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


def compare(result, studies, receipts, records):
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
        if raw is not None:
            check(receipts[role] is not None, "missing first pass")
            report, events = Session(study, receipts[role]).verify(raw)
        for row in rows:
            row[role].update(observation(row[role], events, row["case"], readback))
        summaries[role] = dict(checkpoint=report, **outcomes(rows, role))
        complete = complete and report is not None and report["complete"]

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
    result.update(schema=COMPARISON, review_pair_complete=result["complete"],
                  complete=result["complete"] and complete, investigation_outcomes=summaries)
