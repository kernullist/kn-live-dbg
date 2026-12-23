"""Project retained measurements after a first-pass review and score the signed readings."""
from collections import Counter
import re

import claim_cohort as cohort
import claim_execution as proof
import claim_review_work as work
import io_claim_references as directory
import wait_claim_references as owner
import wct_claim_references as actors
from owned_module_benchmark import check, decimal, encoded, fields, uint


PACKET = work.FAMILY + "_observations.v1"
JOINT_PACKET = work.FAMILY + "_observations.v2"
ISSUED = work.FAMILY + "_observations_issued.v1"
RECEIPT = work.FAMILY + "_investigation.v2"
REPORT = work.FAMILY + "_investigation_report.v2"
COMPARISON = work.FAMILY + "_comparison.v7"
LIMIT = 64 << 10
VALUE_LIMIT = 29  # 8 status digits, colon, up to 20 decimal digits


def project(question, sources):
    """Never copy the reference label, answer choices or free-form source data."""
    pin, selection = question["source_sha256"], question["selection"]
    family, claim = question["family"], question["claim"]
    if family == "wait" and claim in owner.EFFECTS:
        operation = sources.wait.get(pin)
        if operation and operation["state"] in ("observed_decrement", "no_distinct_effect"):
            slot = selection["slot"]
            probes = operation["probes"]["probe_results"]
            if slot < len(probes):
                return dict(kind="wait", slot=slot, probes=probes[slot])
    elif family == "io" and claim in directory.OUTCOMES.values() and not selection["completion_port"]:
        for row in sources.io[pin]["requests"]:
            if row["generation"] == selection["generation"] and row["terminal_outcome"]:
                receipt = row["packet"]
                return dict(kind="io", generation=row["generation"],
                            block=[row["block_status"], row["block_information"]],
                            packet=[receipt["status"], receipt["information"]])
    elif family == "wct" and claim in actors.CLAIMS and selection["policy"] == actors.POLICY:
        study = sources.studies.get(pin)
        if study and not study["scope_gaps"] and study["rounds"]:
            # Count corroborated paths, never infer an absent call from a gap.
            symbols = {"direct": "D", "root_only_without_call": "R"}
            rounds = ["".join(symbols.get(d["state"], "?") for d in r["directions"]) for r in study["rounds"]]
            if any(value[0] != "?" for value in rounds):
                return dict(kind="wct", rounds=rounds)
    return None


def build(binding, requested, sources, *, review_set=None):
    rows = []
    for index in requested:
        question = sources.questions[index-1]
        check(question["case"] == index, "wrong observation order")
        rows.append(dict(case=index, review_measurement=project(question, sources)))
    data = dict(schema=PACKET, binding=binding, review_observations=rows)
    if review_set is not None:
        data.update(schema=JOINT_PACKET, review_set_sha256=review_set)
    return encoded(data)


def screen(value):
    """Validate the complete display vocabulary, including when the packet is read in isolation."""
    if value is None:
        return "No qualified measurement. Enter ? for the value.", None
    check(type(value) is dict, "bad measurement")
    kind = value["kind"]
    if kind == "wait":
        fields(value, "kind slot probes", "probe results")
        slot = uint(value["slot"], 15)
        probes = value["probes"]
        check(type(probes) is list and 1 <= len(probes) <= 17 and
              all(uint(p) in (0, 258) for p in probes) and
              (probes == [0, 0] or probes == [0]*(len(probes)-1) + [258]), "bad probe sequence")
        return (f"Slot {slot} parent probes = {probes}. Enter the number of zero results.",
                str(probes.count(0)))
    if kind == "io":
        fields(value, "kind generation block packet", "terminal results")
        generation = uint(value["generation"], 2)
        block, packet = value["block"], value["packet"]
        check(generation and type(block) is list and len(block) == 2 and encoded(block) == encoded(packet),
              "unconfirmed terminal result")
        status = uint(block[0], 0xffffffff)
        decimal(block[1])
        return (f"Generation {generation} block = {status:08x} {block[1]}, packet = {packet[0]:08x} {packet[1]}.\n"
                "Enter status:information (8 hex digits:decimal). Information need not count bytes.",
                f"{status:08x}:{block[1]}")
    fields(value, "kind rounds", "participant paths")
    rounds = value["rounds"]
    check(kind == "wct" and type(rounds) is list and 1 <= len(rounds) <= 64 and
          all(type(r) is str and re.fullmatch(r"[DR?]{2}", r) for r in rounds)
          and any(r[0] != "?" for r in rounds), "bad direction sequence")
    return ("Rounds (forward, reverse) = " + " ".join(rounds) +
            ". D direct, R root only without call, ? unknown.\nEnter the number of forward D reports.",
            str(sum(r[0] == "D" for r in rounds)))


def read(raw, binding, requested, *, review_set=None):
    data = proof.decode(raw, LIMIT)
    names = "schema binding review_observations"
    if review_set is not None:
        names += " review_set_sha256"
        check(review_set != "0"*64 and data["review_set_sha256"] == review_set, "different first-pass set")
    fields(data, names, "observation packet")
    rows = data["review_observations"]
    expected = JOINT_PACKET if review_set is not None else PACKET
    check(data["schema"] == expected and encoded(data["binding"]) == encoded(binding)
          and type(rows) is list and len(rows) == len(requested), "different first pass")
    result = {}
    for i, row in zip(requested, rows, strict=True):
        fields(row, "case review_measurement", "measurement")
        check(uint(row["case"]) == i, "different observation case")
        result[i] = screen(row["review_measurement"])
    return result


def valid(value, expected):
    if value == "?":
        return True
    if expected is None or type(value) is not str:
        return False
    if ":" in expected:
        if not re.fullmatch(r"[0-9a-f]{8}:(?:0|[1-9][0-9]{0,19})", value):
            return False
        return int(value[9:]) < 1 << 64
    return bool(re.fullmatch(r"0|[1-9][0-9]?", value))


def grade(rows, role, screens, events):
    requested = available = matched = correct = 0
    states = Counter()
    for row in rows:
        item = row[role]
        index = row["case"]
        status = item["investigation_state"]
        if index in screens:
            requested += 1
            _, expected = screens[index]
            available += expected is not None
            if status == "reassessed":
                value = events[index]["observation_value"]
                if expected is None:
                    status = "unavailable"
                elif value == "?":
                    status = "omitted"
                elif value != expected:
                    status = "mismatch"
                else:
                    status = "matched"
                    matched += 1
                    correct += cohort.DECISIONS.get(item["investigation_choice"]) == row["independent_reference"]
        item["observation_check"] = status
        states[status] += 1
    return dict(states=dict(states), available_over_requested=cohort.fraction(available, requested),
                matched_over_available=cohort.fraction(matched, available),
                matched_over_requested=cohort.fraction(matched, requested),
                matched_and_correct_over_registered=cohort.fraction(correct, len(rows)),
                complete=matched + states["mismatch"] == requested)
