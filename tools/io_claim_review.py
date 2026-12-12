"""Project a single directory request into a reviewed question for the local worker."""
import io
from pathlib import Path
import runpy

import reviewed_claim_model as model


READER = runpy.run_path(str(Path(__file__).with_name("replay-io-lifecycle.py")))
FAMILY = "kn.io_claim"
ADMIT = "request_admitted"
SUBMIT = "submission_accepted"
INITIAL = "pending_at_initial_probe"
CANCEL = "cancellation_accepted"
SUCCESS = "final_io_succeeded"
ABORT = "final_io_aborted"
CLOSE = "both_closes_succeeded"
SELECT = "selected_on_last_wait"
POST = "pending_at_post_wait_probe"
MONITOR = "packet_dequeued_during_monitor"

QUESTIONS = {
    ADMIT: "Was the request admitted? Only the ready stage admits it.",
    SUBMIT: "Was the request submission accepted?",
    INITIAL: "Was the request still pending at the initial probe?",
    CANCEL: "Did the cancellation call return success? This does not imply the I/O was aborted.",
    SUCCESS: "Did the final I/O succeed?",
    ABORT: "Did the final I/O end with error 995 (operation aborted)?",
    CLOSE: "Did both the directory and event closes succeed?",
    SELECT: "Did the last recorded wait including this request select it?",
    POST: "Was the request still pending at the post-wait probe?",
    MONITOR: "Was the corresponding packet dequeued during monitoring, before the drain?",
}


def observation(report, claim):
    """Use only qualified facts and fixed replay vocabulary. Never expose a path, handle or journal payload."""
    facts = {fact["kind"]: fact for fact in report["facts"]}
    coverage = report["coverage"]
    port = report["mode"] == "port"
    rules, values, cited = [], {}, []

    def take(kind):
        fact = facts.get(kind)
        if fact:
            cited.append(fact["id"])
        return fact or {}

    values["admission_stage"] = take("admit").get("stage")
    if claim != ADMIT:
        values["identity_conflict"] = report["generation"] in coverage["conflicting_generations"]
        rules.append("Require ready admission and no identity conflict. Otherwise abstain.")
    if claim not in (ADMIT, CLOSE):
        values["submit_ok"] = take("submit").get("ok")
        if claim != SUBMIT:
            rules.append("Require successful submission. Otherwise abstain.")
    if claim == CLOSE:
        release = take("release")
        attempted = release.get("close_attempted")
        values.update(close_attempted=attempted,
                      directory_close_ok=release["directory_error"] is None if attempted else None,
                      event_close_ok=release["event_error"] is None if attempted else None)
        rules.append("Abstain if both closes were not attempted.")
    if claim == CANCEL:
        values["cancel_ok"] = take("cancel").get("ok")
        if port:
            values["cancel_bound"] = coverage["cancellation_bound"]
            rules.append("Require the cancellation to be bound to this request.")
    if claim in (SELECT, POST):
        wait = take("wait")
        values.update(wait_qualified=wait.get("qualified"), wait_result=wait.get("result"))
        rules.append("Require a qualified wait and a result other than 4294967295 (failed).")
        if claim == SELECT:
            rules.append("Timeout (258) selects no request.")
            if report["mode"] == "wait_any":
                values["wait_index"] = wait["generations"].index(report["generation"]) if wait else None
                rules.append("A successful wait selects just the index equal to the result.")
            else:
                rules.append("A successful wait selects all requests.")
    if claim in (INITIAL, POST, SUCCESS, ABORT, MONITOR):
        probe = claim in (INITIAL, POST)
        result = take("probe" if claim == INITIAL else "wait_probe" if claim == POST else "result")
        values.update(io_ok=result.get("ok"), io_error=result.get("error"), event_result=result.get("event_result"))
        if probe:
            rules.append("Error 996 means pending. A terminal observation refutes pending. Otherwise abstain.")
        else:
            rules.append("Require a terminal observation. Otherwise abstain.")
        rules.append("Terminal requires event result 0 and either I/O success or error 995 or 1022.")
        if port and not probe:
            packet = take("dequeue")
            values["packet_agrees"] = packet["correspondence"] == "packet_and_result_agree" if packet else None
            rules.append("Require an agreeing packet. Otherwise abstain.")
            if claim == MONITOR:
                values["packet_phase"] = packet.get("phase")
    return model.prompt(QUESTIONS[claim], rules, values), cited


def investigate(raw, source, generation, budget, proposal=None):
    pin, port = source["journal_sha256"], source["completion_port"]
    lines = []
    records = READER["read_journal_stream"](io.BytesIO(raw), pin, port=port, event_lines=lines, cite_all=True)
    return READER["investigate"](records, lines, pin, generation, budget, proposal, port=port)


def review(raw, source, artifacts, claim, generation, budget):
    report = investigate(raw, source, generation, budget)
    return model.propose(report, source, artifacts, claim, observation, FAMILY, "kn.io_lifetime_claim_proposal.v1",
                         dict(generation=generation))


def assess(reviewed, raw, response):
    def check_proposal(data, request, proposal):
        return investigate(data, request["source"], request["generation"], request["max_lines"], proposal)

    return model.assess(reviewed, raw, response, check_proposal, FAMILY, "generation")
