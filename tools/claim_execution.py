"""Controller-signed registration, broker receipts and independent claim replay."""
import base64
import re

import claim_cohort as cohort
import claim_costs as costs
import claim_repeat as repeat
import claim_worker as worker
from owned_module_benchmark import check, decimal, encoded, fields, identity, sha, uint
from saved_etl_comparison import digest

FAMILY = "kn.claim_execution"
REGISTRATION = FAMILY + "_registration.v1"
WORKER_REGISTRATION = FAMILY + "_registration.v2"
COST_REGISTRATION = FAMILY + "_registration.v3"
REPEAT_REGISTRATION = FAMILY + "_registration.v4"
SPLIT_REGISTRATION = FAMILY + "_registration.v5"
TRIAL_SCHEMAS = (REGISTRATION, WORKER_REGISTRATION, COST_REGISTRATION, REPEAT_REGISTRATION)
ADMISSION = FAMILY + "_admission.v1"
RETURN = FAMILY + "_return.v1"
COST_RETURN = FAMILY + "_return.v2"
PACKAGE = FAMILY + "_package.v1"
REGISTER_LIMIT = 17 << 20
SLOT_LIMIT = 64 << 10
PACKAGE_LIMIT = 34 << 20


def add_split_options(parser):
    parser.add_argument("--development-plan", action="append", nargs=2, metavar=("PATH", "SHA256"),
                        help="v1 development plan and independent digest, repeat for all registered plans")
    parser.add_argument("--split-sha256", action="append",
                        help="independent digest from evaluate-claim-cohort.py register-split")


def read_split(inputs, args):
    check(bool(args.development_plan) == (args.split_sha256 is not None), "incomplete split options")
    args.development = cohort.development_sources(inputs, args.development_plan) if args.development_plan else None


def check_split(plan, args):
    if args.split_sha256 is None:
        return None
    split = cohort.split_registration(plan, args.plan_sha256, args.development)
    check(split["split_sha256"] == args.split_sha256, "different development split")
    return split


def decode(raw, limit):
    check(0 < len(raw) <= limit and raw.count(b"{") + raw.count(b"[") < 100000 and
          raw.count(b",") < 500000, "record outside budget")
    value = cohort.decode(raw)
    check(encoded(value) == raw, "noncanonical signed record")
    return value


def signed(key, schema, body):
    signature = key.sign(schema.encode("ascii") + b"\0" + encoded(body))
    return dict(schema=schema, public_key=key.public_key().public_bytes_raw().hex(),
                signature=signature.hex(), body=body)


def verify(envelope, schema, key_pin):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    fields(envelope, "schema public_key signature body", "signed receipt")
    check(envelope["schema"] == schema and re.fullmatch("[0-9a-f]{64}", envelope["public_key"]) and
          re.fullmatch("[0-9a-f]{128}", envelope["signature"]), "invalid signature fields")
    public = bytes.fromhex(envelope["public_key"])
    check(sha(public) == key_pin, "unexpected controller")
    message = schema.encode("ascii") + b"\0" + encoded(envelope["body"])
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(envelope["signature"]), message)
    except InvalidSignature:
        raise ValueError("invalid controller signature") from None
    return envelope["body"]


def unbase(value, limit):
    raw = base64.b64decode(value, validate=True)
    check(len(raw) <= limit and base64.b64encode(raw).decode("ascii") == value, "invalid retained bytes")
    return raw


class Registration:
    """Every trial is tied to one signed plan and the same frozen originals."""
    def __init__(self, envelope, args, binding=None):
        raw = encoded(envelope)
        self.pin = sha(raw)
        check(len(raw) <= REGISTER_LIMIT and args.registration_sha256 in (None, self.pin), "registration changed")
        self.envelope = envelope
        self.controller = args.controller_sha256
        schema = envelope["schema"]
        screened = schema == SPLIT_REGISTRATION
        check(screened == (args.split_sha256 is not None), "wrong registration mode")
        check(screened or schema in TRIAL_SCHEMAS, "unexpected registration")
        body = verify(envelope, schema, self.controller)
        if screened:
            check(body["split_sha256"] == args.split_sha256 and body["trial_schema"] in TRIAL_SCHEMAS,
                  "wrong split or trial schema")
            schema = body["trial_schema"]
        witnessed = schema != REGISTRATION
        measured = schema in (COST_REGISTRATION, REPEAT_REGISTRATION)
        self.repeated = schema == REPEAT_REGISTRATION
        self.rounds = (1, 2) if self.repeated else (1,)
        # Reserve space for every slot in the existing bounded package.
        self.slot_limit = SLOT_LIMIT // len(self.rounds)
        fields(body, "scope challenge plan_base64 originals" + (" trial_schema split_sha256" if screened else "") +
               (" worker_receipts" if witnessed else "") +
               (" cost_plan" if measured else "") + (" repeat_order" if self.repeated else ""), "registration")
        scope = body["scope"]
        fields(scope, "store_sha256 principal_sha256 encrypted", "store")
        digest(scope["store_sha256"])
        self.principal = digest(scope["principal_sha256"])
        check(type(scope["encrypted"]) is bool and (binding is None or scope == binding), "wrong private store")
        check(body["challenge"] == args.challenge, "wrong challenge")
        self.plan_pin = args.plan_sha256
        self.plan = cohort.validate_plan(unbase(body["plan_base64"], cohort.PLAN_LIMIT), self.plan_pin)
        # Recheck every declared digest, including missing originals. Present
        # originals must also match these exact digests below.
        self.split = check_split(self.plan, args)
        self.cases, self.arms = self.plan["cases"], self.plan["arms"]
        self.workers = body.get("worker_receipts")
        if witnessed:
            worker.validate_roles(self.arms, self.workers)
        self.cost_plan = body.get("cost_plan")
        if measured:
            costs.validate(self.cost_plan, self.arms)
        if self.repeated:
            check(body["repeat_order"] == repeat.ORDER, "unknown repeat order")
            repeat.validate(self.arms, self.workers)
        expected = {c["source_sha256"]: c["family"] for c in self.cases}
        originals = body["originals"]
        check(type(originals) is dict and originals.keys() == expected.keys(), "original roster changed")
        self.originals = {}
        self.files = {}
        total = 0
        for pin, family in expected.items():
            item = originals[pin]
            if item is None:
                self.originals[pin] = None
                continue
            fields(item, "file original_base64", "original")
            limit = cohort.LIMITS[family]
            data = unbase(item["original_base64"], limit)
            info = cohort.file_identity(item["file"], limit)
            total += len(data)
            check(total <= cohort.DATA_LIMIT and sha(data) == pin and info == item["file"] and
                  len(data) == info["file_bytes"], "original differs from registration")
            self.originals[pin], self.files[pin] = data, info

    def slots(self):
        for i in range(1, len(self.cases) + 1):
            for j in range(1, len(self.arms) + 1):
                yield i, j

    def slot_name(self, r, i, j):
        check(r in self.rounds, "invalid round")
        return f"{i}-{j}-r{r}" if self.repeated else f"{i}-{j}"

    def offer(self, i, j, artifacts, step=None):
        case = self.cases[i-1]
        pin = case["source_sha256"]
        data = self.originals[pin]
        check(data is not None, "registered original missing")
        kind = "capture" if case["family"] == "wct" else "journal"
        source = dict(kind=kind, principal_sha256=self.principal, file=self.files[pin], **{kind + "_sha256": pin})
        review, reason = cohort.propose(case, data, source, artifacts)
        if reason is not None:
            return None, reason
        offer = dict(schema=FAMILY + "_offer.v1", registration_sha256=self.pin, case=i, arm=j, review=review)
        if self.workers:
            offer.update(schema=FAMILY + "_offer.v2", worker_receipt=self.workers[j-1])
        if self.cost_plan:
            check(step is not None, "missing dispatch order")
            offer.update(schema=FAMILY + ("_offer.v4" if self.repeated else "_offer.v3"), order=step)
        return dict(offer=offer, approval_sha256=sha(encoded(offer))), None

    def replay_admission(self, i, j, envelope, step=None):
        approval = verify(envelope, ADMISSION, self.controller)
        request = approval["offer"]["review"]["request"]
        artifacts = {}
        for name, mib in (("exe", 512), ("worker", 64), ("model", 512)):
            info = cohort.file_identity(request["artifacts"][name], mib << 20)
            artifacts[name] = dict(sha256=self.arms[j-1][name + "_sha256"], **info)
        expected, reason = self.offer(i, j, artifacts, step)
        check(reason is None and encoded(expected) == encoded(approval), "admission differs from registered question")
        return expected["offer"]["review"]

    def assessment(self, i, review, response):
        case = self.cases[i-1]
        policy = cohort.POLICIES[case["family"]]
        return policy.assess(review, self.originals[case["source_sha256"]], response)

    def interpret(self, i, j, review, admission_pin, process, raw):
        if raw is not None:
            try:
                response = cohort.decode(raw)
                evidence = generation = None
                if self.workers:
                    response, evidence, generation = worker.verify(response, review["request"], admission_pin,
                                                                   process, self.workers[j-1])
                return self.assessment(i, review, response), evidence, generation
            except cohort.INVALID:
                pass  # A malformed response is still an observed attempt.
        return None, None, None

    def check_return(self, i, j, review, admission_pin, returned, generations):
        result = verify(returned, COST_RETURN if self.cost_plan else RETURN, self.controller)
        fields(result, "admission_sha256 process assessment_sha256" + (" cost" if self.cost_plan else ""), "return")
        check(result["admission_sha256"] == admission_pin, "wrong admission")
        process = result["process"]
        confirmed, raw = check_process(process, generations)
        assessment, evidence, generation = self.interpret(i, j, review, admission_pin, process, raw)
        if generation is not None:
            check(generation not in generations, "repeated worker generation")
            generations.add(generation)
        expected = sha(encoded(assessment)) if assessment is not None else None
        check(expected == result["assessment_sha256"], "assessment differs from the broker response")
        state = "answered" if assessment is not None else process["state"]
        if state == "exited":
            state = "invalid_response" if raw is not None else "unavailable"
        summary = process.copy()
        if "stdout_hex" in summary:
            output = bytes.fromhex(summary.pop("stdout_hex"))
            summary.update(stdout_bytes=len(output), stdout_sha256=sha(output))
        proof = dict(state=state, admission_sha256=admission_pin, return_sha256=sha(encoded(returned)),
                     broker_confirmed=confirmed, process=summary)
        if self.workers:
            proof.update(worker=evidence)
        if self.cost_plan:
            proof["cost"] = costs.verify(result["cost"], proof, generations, review["request"]["prompt_sha256"])
        return proof, assessment

    def replay(self, slots, package_pin=None):
        report, status = self._replay(slots, package_pin)
        if self.split is not None:
            report["split"] = self.split
        return report, status

    def _replay(self, slots, package_pin):
        count = len(self.cases) * len(self.arms)
        check(type(slots) is list and len(slots) == count * len(self.rounds), "missing trial slots")
        steps = costs.schedule(self, slots)[0] if self.cost_plan else {1: {}}
        generations = set()
        if not self.repeated:
            return self.replay_round(slots, package_pin, steps[1], generations, 1)
        rounds = []
        for r in self.rounds:
            rows = slots[(r-1)*count:r*count]
            report, _ = self.replay_round(rows, None, steps[r], generations, r)
            # Only the combined report represents the single sealed package.
            del report["package_sha256"]
            report.update(schema=FAMILY + "_round.v1", round=r)
            rounds.append(report)
        return repeat.combine(rounds, package_pin)

    def replay_round(self, slots, package_pin, steps, generations, r):
        records = {key + ".source": value for key, value in self.originals.items()}
        proofs = []
        for (i, j), row in zip(self.slots(), slots, strict=True):
            fields(row, "admission returned", "trial slot")
            admission, returned = row["admission"], row["returned"]
            preview = result = None
            if admission is None:
                check(returned is None, "return without admission")
                proof = dict(state="not_recorded", broker_confirmed=False)
            else:
                check(len(encoded(admission)) <= self.slot_limit, "admission too large")
                review = self.replay_admission(i, j, admission, steps.get((i, j)))
                preview = encoded(review)
                pin = sha(encoded(admission))
                if returned is None:
                    proof = dict(state="unknown", admission_sha256=pin, broker_confirmed=False)
                else:
                    check(len(encoded(returned)) <= self.slot_limit, "return too large")
                    proof, assessment = self.check_return(i, j, review, pin, returned, generations)
                    if assessment is not None:
                        result = encoded(assessment)
                    else:
                        family = cohort.POLICIES[self.cases[i-1]["family"]].FAMILY
                        result = encoded(dict(schema=family + "_error.v1", outcome="unavailable"))
            records[f"{i}-{j}.preview"] = preview
            records[f"{i}-{j}.result"] = result
            proofs.append(proof)
        report, status = cohort.summarize(self.plan, records, self.plan_pin, package_pin)
        trials = [trial for row in report["questions"] for trial in row["attempts"]]
        for proof, trial in zip(proofs, trials, strict=True):
            check((proof["state"] == "answered") == (trial["choice"] is not None), "inconsistent assessment")
            if self.workers:
                proof.setdefault("worker", None)
            trial["execution"] = proof
        count = sum(p["broker_confirmed"] for p in proofs)
        report.update(schema=FAMILY + "_report.v1", registration_sha256=self.pin, controller_sha256=self.controller,
                      challenge=self.envelope["body"]["challenge"], execution_scope="local_broker",
                      execution_authenticated=count == len(proofs), worker_execution_authenticated=False,
                      confirmed_brokers=cohort.fraction(count, len(proofs)))
        if self.workers:
            # execution_authenticated always describes the broker, even for
            # an invalid worker response. Report worker coverage separately.
            report.update(worker_receipts=self.workers,
                          worker_execution_authenticated=all(p["worker"] is not None for p in proofs),
                          **worker.coverage(trials, cohort.fraction))
            for j, score in enumerate(report["scores"]):
                score.update(**worker.coverage(trials[j::len(self.arms)], cohort.fraction))
        if self.cost_plan:
            plan = self.cost_plan if r == 1 else dict(self.cost_plan, first_arm=3-self.cost_plan["first_arm"])
            report["costs"] = costs.report(plan, self.workers, report["questions"], steps)
            if not report["costs"]["complete"]:
                report["complete"], status = False, 1
        return report, status


def check_process(process, generations):
    state = process["state"]
    decimal(process["elapsed_ns"])
    if state == "launch_error":
        fields(process, "state elapsed_ns os_error", "failed launch")
        check(uint(process["os_error"], 0xffffffff), "missing launch error")
        return False, None
    fields(process, "state elapsed_ns exit_code image_binding process_times prompt_delivered stdout_hex", "broker")
    check(state in ("exited", "failed", "timeout") and type(process["prompt_delivered"]) is bool and
          re.fullmatch("(?:[0-9a-f]{2}){0,4097}", process["stdout_hex"]), "invalid broker state")
    code = uint(process["exit_code"], 0xffffffff)
    raw = bytes.fromhex(process["stdout_hex"])
    binding = process["image_binding"]
    matched = False
    if binding is not None:
        fields(binding, "status win32_status", "broker image")
        error = uint(binding["win32_status"], 0xffffffff)
        check(binding["status"] in ("matched", "different_path", "unavailable") and
              (binding["status"] == "unavailable" or error == 0), "invalid broker binding")
        matched = binding["status"] == "matched"
    delivered = process["prompt_delivered"]
    check((not delivered or matched) and (not raw or delivered), "prompt or response before binding")
    check(state != "exited" or 0 < len(raw) <= 4096, "incomplete broker return")
    times = process["process_times"]
    fields(times, "pid win32 created_100ns exited_100ns kernel_100ns user_100ns", "broker times")
    check(uint(times["pid"], 0xffffffff) > 4, "invalid broker PID")
    if uint(times["win32"], 0xffffffff):
        check(all(value is None for key, value in times.items() if key.endswith("_100ns")), "unavailable clock")
        return False, None
    generation = identity([times["pid"], times["created_100ns"]])
    check(generation not in generations, "repeated broker generation")
    generations.add(generation)
    exited = decimal(times["exited_100ns"])
    decimal(times["kernel_100ns"])
    decimal(times["user_100ns"])
    if not exited:
        return False, None
    check(exited >= decimal(times["created_100ns"]), "unordered broker lifetime")
    return matched, raw if state == "exited" and code == 0 and len(raw) <= 4096 else None


def replay_with_originals(raw, args, *, allow_repeat=False):
    """Expose the frozen inputs only after replaying their signed trial roster."""
    envelope = decode(raw, PACKAGE_LIMIT)
    body = verify(envelope, PACKAGE, args.controller_sha256)
    fields(body, "registration trials", "snapshot")
    registration = Registration(body["registration"], args)
    check(allow_repeat or not registration.repeated, "use mixed adjudication for repeated trials")
    report, status = registration.replay(body["trials"], sha(raw))
    return registration, report, status


def replay_package(raw, args, *, allow_repeat=False):
    _, report, status = replay_with_originals(raw, args, allow_repeat=allow_repeat)
    return report, status
