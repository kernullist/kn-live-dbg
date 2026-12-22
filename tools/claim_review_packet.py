"""An assigned reviewer's private screens and signed, unscored responses."""
import re

import claim_execution as proof
import claim_review_work as work
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import digest


LIMIT = 2 << 20
PACKET = work.FAMILY + "_packet.v1"
RECEIPT = work.FAMILY + "_receipt.v3"
SCOPE = ("reviewer_sha256", "review_session", "view", "review_mode", "review_assignment_sha256")
ADVICE = "Recorded choices in round order = "


def attach(study):
    """Rebuild the packet at assignment and again at evaluator replay."""
    # Do not forward a Study binding. Several of its digests cover hidden labels.
    scope = {k: study.binding[k] for k in SCOPE}
    screens = [dict(case=i, text=data.decode("ascii")) for i, data in study.displays.items()]
    raw = encoded(dict(schema=PACKET, **scope, registered=len(study.tasks), review_displays=screens))
    session = Session(raw)
    check(session.displays == study.displays, "different review screens")
    study.packet = raw
    study.receipt_schema = RECEIPT
    study.report_schema = work.FAMILY + "_report.v3"
    study.receipt_binding = session.receipt_binding
    study.binding["review_packet_sha256"] = sha(raw)


def display(text, index, view):
    # The approved digest authenticates the wording. Also enforce the safe
    # console alphabet and the structure of the assigned view before printing.
    check(type(text) is str and len(text) <= 16384 and text.endswith(work.INSTRUCTIONS)
          and all(c == "\n" or " " <= c <= "~" for c in text), "unsafe review display")
    header, sep, body = text.removesuffix(work.INSTRUCTIONS).partition("\n")
    check(sep and body.endswith("\n") and body.strip(), "missing question")
    raw = (header + "\n").encode("ascii")
    value = proof.decode(raw, 256)
    fields(value, "schema case review_prompt_sha256", "question header")
    check(value["schema"] == work.FAMILY + "_display.v1" and uint(value["case"]) == index,
          "different review question")
    digest(value["review_prompt_sha256"])
    if view == "unaided":
        check(ADVICE not in body, "unexpected advice")
    else:
        question, marker, choices = body.partition(ADVICE)
        check(marker and question.strip() and question.endswith("\n") and
              re.fullmatch(r"(?:[ABC]|unavailable)(?:, (?:[ABC]|unavailable))*\n", choices),
              "invalid recorded choices")
    return text.encode("ascii")


class Session:
    """Validate, present and sign a packet without access to adjudication inputs."""
    receipt_schema = RECEIPT

    def __init__(self, raw):
        data = proof.decode(raw, LIMIT)
        fields(data, "schema registered review_displays " + " ".join(SCOPE), "review packet")
        check(data["schema"] == PACKET and data["view"] in ("unaided", "arm-1", "arm-2")
              and data["review_mode"] in ("console", "scripted"), "invalid review scope")
        for k in ("reviewer_sha256", "review_session", "review_assignment_sha256"):
            check(digest(data[k]) != "0"*64, "invalid review identity")
        self.registered = uint(data["registered"], 64)
        screens = data["review_displays"]
        check(self.registered and type(screens) is list and len(screens) <= self.registered, "invalid packet size")
        self.displays = {}
        last = 0
        for screen in screens:
            fields(screen, "case text", "screen")
            i = uint(screen["case"], self.registered)
            check(last < i, "out of order screen")
            self.displays[i] = display(screen["text"], i, data["view"])
            last = i
        self.receipt_binding = {k: data[k] for k in SCOPE}
        self.receipt_binding["review_packet_sha256"] = sha(raw)

    def check_scope(self, args):
        for k in ("reviewer_sha256", "review_session", "view", "review_mode"):
            check(self.receipt_binding[k] == getattr(args, k), "different review scope")

    def replay(self, raw):
        events, total = work.checked_events(raw, RECEIPT, self.receipt_binding, self.displays)
        reviewed = sum(e["state"] == "reviewed" for e in events.values())
        return dict(schema=work.FAMILY + "_response.v1", **self.receipt_binding, review_receipt_sha256=sha(raw),
                    registered=self.registered, eligible=len(self.displays), timed=len(events), reviewed=reviewed,
                    review_elapsed_ns=str(total), complete=reviewed == self.registered)
