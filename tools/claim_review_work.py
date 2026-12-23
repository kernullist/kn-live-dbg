"""Replay a timed review of the evidence behind a frozen mixed claim comparison."""
from collections import Counter

import claim_cohort as cohort
import claim_execution as proof
from owned_module_benchmark import check, decimal, encoded, fields, sha, uint


FAMILY = "kn.claim_review"
RECEIPT = FAMILY + "_receipt.v1"
READBACK = "console-readback"
LIMIT = 64 << 10
FOLLOWUP = {"N": "none", "F": "recheck_facts", "R": "seek_counterevidence", "M": "more_observations"}
STOP = ("quit", "eof", "invalid_input", "interrupted")
INSTRUCTIONS = (
    "Choose a next step. N none, F recheck facts, R seek counterevidence, M more observations.\n"
    "Enter a verdict, one space and a next step. Enter S to skip or Q to end the session.\n> "
)


def response(line):
    if not line:
        return "eof", None, None
    # Bound the input and never keep unexpected console text.
    if line.endswith(b"\n") and len(line) <= 8 and line.isascii():
        value = line.decode("ascii").removesuffix("\n").removesuffix("\r").upper()
        if value in ("S", "Q"):
            return ("skipped" if value == "S" else "quit"), None, None
        if len(value) == 3 and value[1] == " " and value[0] in "ABC" and value[2] in FOLLOWUP:
            return "reviewed", value[0], FOLLOWUP[value[2]]
    return "invalid_input", None, None


def presentation(case, original, index, advice):
    # Rebuild the same safe projection even when the broker never ran. No
    # plan basis, reference observation, worker identity or verdict is shown.
    kind = "capture" if case["family"] == "wct" else "journal"
    source = {kind + "_sha256": case["source_sha256"]}
    offer, reason = cohort.propose(case, original, source, {})
    check(reason is None, "missing question projection")
    request = offer["request"]
    prompt = request["prompt"].replace("Answer with one letter.\n", "")
    header = dict(schema=FAMILY + "_display.v1", case=index, review_prompt_sha256=request["prompt_sha256"])
    text = encoded(header) + (prompt + "\n").encode("ascii")
    if advice is not None:
        choices = ", ".join(c if c is not None else "unavailable" for c in advice)
        text += ("Recorded choices in round order = " + choices + "\n").encode("ascii")
    text += INSTRUCTIONS.encode("ascii")
    check(all(c == 10 or 32 <= c <= 126 for c in text), "unsafe question")
    citations = request["choices"]["A"]["claims"][0]["evidence_ids"]
    return text, citations


def checkpoint(raw, schema, binding, displays, limit, answer_fields):
    """Verify the signed scope, ordered prefix and intervals shared by both passes."""
    body = proof.verify(proof.decode(raw, limit), schema, binding["reviewer_sha256"])
    fields(body, "binding events", "review")
    check(encoded(body["binding"]) == encoded(binding), "different review")
    events = body["events"]
    check(type(events) is list and len(events) <= len(displays), "unexpected review length")
    last = total = 0
    terminal = False
    by_case = {}
    timed = binding["review_mode"] == READBACK
    names = "case state review_started_ns review_finished_ns " + answer_fields
    for i, event in zip(displays, events):
        fields(event, names + (" review_ready_ns" if timed else ""), "answer")
        check(not terminal and uint(event["case"]) == i, "out of order review")
        begin, end = decimal(event["review_started_ns"]), decimal(event["review_finished_ns"])
        check(last <= begin <= end, "overlapping review intervals")
        if timed:
            check(begin <= decimal(event["review_ready_ns"]) <= end, "invalid presentation time")
        last = end
        total += end-begin
        terminal = event["state"] in STOP
        by_case[i] = event
    return by_case, total


def checked_events(raw, schema, binding, displays):
    by_case, total = checkpoint(raw, schema, binding, displays, LIMIT, "review_choice review_followup")
    for event in by_case.values():
        state, choice, follow = event["state"], event["review_choice"], event["review_followup"]
        if state == "reviewed":
            check(choice in ("A", "B", "C") and follow in FOLLOWUP.values(), "invalid review decision")
        else:
            check((state in STOP or state == "skipped") and choice is None and follow is None, "invalid nondecision")
    return by_case, total


def split_time(events):
    setup = sum(int(e["review_ready_ns"]) - int(e["review_started_ns"]) for e in events)
    response = sum(int(e["review_finished_ns"]) - int(e["review_ready_ns"]) for e in events)
    return dict(review_setup_ns=str(setup), review_response_ns=str(response))


class Study:
    def __init__(self, report, registration, args):
        execution = report["execution"]
        rounds = execution.get("rounds", [execution])
        arm = {"unaided": None, "arm-1": 0, "arm-2": 1}[args.view]
        check(arm is None or arm < len(registration.arms), "unregistered arm")
        sources = {s["source_sha256"]: s["registration"] for s in report["sources"]}
        self.tasks, self.displays = [], {}
        for i, (case, q) in enumerate(zip(registration.cases, report["questions"], strict=True), 1):
            pin = case["source_sha256"]
            first = rounds[0]["questions"][i-1]
            check(q["case"] == i and q["source_sha256"] == pin, "different review case")
            reason = None
            if sources[pin] != "matched":
                reason = sources[pin]
            elif first["replay"] != "complete":
                reason = first["replay"]
            elif first["deferral"] is not None:
                reason = first["deferral"]
            display_pin, advice, citations = None, None, []
            if reason is None:
                if arm is not None:
                    advice = [r["questions"][i-1]["attempts"][arm]["choice"] for r in rounds]
                text, citations = presentation(case, registration.originals[pin], i, advice)
                self.displays[i] = text
                display_pin = sha(text)
            self.tasks.append(dict(case=i, family=case["family"], source_sha256=pin, claim=case["claim"],
                                   unavailable_reason=reason, display_sha256=display_pin, evidence_ids=citations,
                                   advice=advice, independent_reference=q["independent_reference"],
                                   policy_verdict=first["policy_verdict"]))
        self.adjudicated = report["complete"]
        self.binding = dict(review_session=args.review_session, reviewer_sha256=args.reviewer_sha256,
                            review_mode=args.review_mode, view=args.view, plan_sha256=report["plan_sha256"],
                            package_sha256=execution["package_sha256"], archive_sha256=report["archive_sha256"],
                            claim_report_sha256=sha(encoded(report)), review_displays_sha256=sha(encoded(self.tasks)))
        self.receipt_binding = self.binding

    receipt_schema = RECEIPT
    report_schema = FAMILY + "_report.v1"

    def bind_assignment(self, pin, rubric_pin, rubric_scope):
        # The assignment digest already covers the rubric commitment.
        # Keep the answer file off the review host and out of its receipts.
        self.rubric_pin = rubric_pin
        self.rubric_scope = rubric_scope
        self.binding["review_assignment_sha256"] = pin
        self.receipt_schema = FAMILY + "_receipt.v2"
        self.report_schema = FAMILY + "_report.v2"

    def replay(self, raw):
        by_case, total = checked_events(raw, self.receipt_schema, self.receipt_binding, self.displays)
        timed = self.binding["review_mode"] == READBACK
        rows, states, actions = [], Counter(), Counter()
        answered = correct = consistent = known = 0
        for task in self.tasks:
            i = task["case"]
            row = dict(task, state="pending" if i in self.displays else "unavailable",
                       review_choice=None, review_followup=None, review_elapsed_ns=None)
            if i in by_case:
                row.update(by_case[i])
                row["review_elapsed_ns"] = str(int(row["review_finished_ns"]) - int(row["review_started_ns"]))
            if timed:
                if i in by_case:
                    row.update(split_time([row]))
                else:
                    row.update(review_ready_ns=None, review_setup_ns=None, review_response_ns=None)
            states[row["state"]] += 1
            if row["review_followup"]:
                actions[row["review_followup"]] += 1
            decision = cohort.DECISIONS.get(row["review_choice"])
            reference = row["independent_reference"]
            answered += decision is not None
            known += reference != "unknown"
            if decision is not None and decision == reference:
                correct += 1
                consistent += decision == row["policy_verdict"]
            rows.append(row)
        n = len(rows)
        reviewed = states["reviewed"]
        complete = self.adjudicated and reviewed == n
        times = split_time(by_case.values()) if timed else {}
        return dict(schema=self.report_schema, **self.binding, **times, review_receipt_sha256=sha(raw),
                    adjudication_complete=self.adjudicated, review_complete=reviewed == n, complete=complete,
                    registered=n, eligible=len(self.displays), timed=len(by_case), review_elapsed_ns=str(total),
                    states=dict(states), next_steps=dict(actions), answered=answered, abstained=reviewed-answered,
                    known=known, correct_over_known=cohort.fraction(correct, known),
                    correct_over_registered=cohort.fraction(correct, n),
                    correct_and_native_agreement=cohort.fraction(consistent, n), questions=rows)
