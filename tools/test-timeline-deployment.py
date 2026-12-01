"""Check two signed authorities and exact deployment windows on archived Windows image loads."""
import argparse
import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import runpy
import subprocess
import tempfile

from image_approval_policy import filetime
import publisher_history as history


HERE = Path(__file__).resolve().parent
previous = runpy.run_path(str(HERE / "test-timeline-publisher.py"))
release = previous["repo_tools"]
sha, assess = previous["sha"], previous["assess"]
PUBLISHER_TARGET = previous["TARGET"]
DEPLOYMENT_TARGET = "deployment/windows/candidate"
SCOPE = "workstations.qa"


def repository():
    repo = release["Repository"]()
    for role in repo.base.values():
        role["expires"] = "2090-01-01T00:00:00Z"
    return repo


def descriptor(data):
    return dict(length=len(data), hashes=dict(sha256=sha(data), sha512=hashlib.sha512(data).hexdigest()))


def rule(anchor, name, begin, end):
    return dict(schema="kn.image_deployment_rule.v1", policy_id="Windows release test", policy_epoch="7", scope=SCOPE,
                publisher_root_sha256=anchor, publisher_target=name, not_before_filetime=str(begin), not_after_filetime=str(end))


def signed(repo, name, entry):
    files = repo.files({"targets": {"targets": {name: entry}}})
    previous["independently_verify"](repo, files)
    return release["bundle"](files)


def exercise(cli, reader_pin, fixture, root):
    binary = (Path(os.environ["SystemRoot"]) / "System32" / "version.dll").read_bytes()
    vendor, admin = repository(), repository()
    vendor_pin, admin_pin = (sha(r.files()["root"]) for r in (vendor, admin))
    assert vendor_pin != admin_pin
    now = datetime.now(timezone.utc)
    at = (now - timedelta(days=1)).strftime("%Y%m%dT%H%M%SZ")
    start, stop = (filetime(now + timedelta(days=days)) for days in (-2, 2))
    policy = rule(vendor_pin, PUBLISHER_TARGET, start, stop)
    measured = descriptor(binary)
    def authorize(item):
        return dict(measured, custom=dict(kn_image_deployment=item))

    metadata, deployment = root / "publisher metadata", root / "deployment metadata"
    raw_vendor = signed(vendor, PUBLISHER_TARGET, measured)
    raw_admin = signed(admin, DEPLOYMENT_TARGET, authorize(policy))
    metadata.write_bytes(raw_vendor)
    deployment.write_bytes(raw_admin)
    # Freeze both independent root and release pins before starting the controlled Windows observation.
    approved_pins = sha(raw_vendor), sha(raw_admin)
    before = filetime(datetime.now(timezone.utc))
    cases, data = previous["capture"](cli, fixture, root / "removed capture", (1, 2, 3, 4, 6, 9))
    after = filetime(datetime.now(timezone.utc))
    assert data == binary

    def cmd(event=1, **changes):
        options = dict(verification_time=at, deployment_reference=deployment, deployment_reference_sha256=sha(deployment.read_bytes()),
                       deployment_root_sha256=admin_pin, deployment_target=DEPLOYMENT_TARGET, deployment_scope=SCOPE)
        options.update(changes)
        return previous["arguments"](cli, reader_pin, cases[event], metadata, vendor_pin, **options)

    def decide(status, reason, event=1, **changes):
        result = assess(cmd(event, **changes), int(status == "unresolved"))
        assert result["schema"] == "kn.timeline_deployment_assessment.v1"
        assert (result["status"], result["reason"]) == (status, reason), result
        if status != "covered":
            assert result["policy_covered_stream_edge"] is None
        return result

    for event, (_, _, native) in cases.items():
        result = decide("covered", "rule_covers_reference_at_recorded_event", event,
                        publisher_reference_sha256=approved_pins[0], deployment_reference_sha256=approved_pins[1])
        direct = result["release_assessment"]
        assert before <= int(direct["observation"]["event_filetime"]) <= after
        assert direct == assess(previous["arguments"](cli, reader_pin, cases[event], metadata, vendor_pin, verification_time=at))
        assert result["signed_deployment_rule"] == policy and result["deployment_authority"]["trusted_root_sha256"] == admin_pin
        assert result["scope_source"] == "operator_selected" and result["policy_availability_at_event"] == "not_established"
        assert result["policy_covered_stream_edge"] == native["reference_stream"]["edge"]
        assert bool(result["policy_covered_stream_edge"]) == (event in (1, 2))
    assert previous["run"](cmd()).stdout == previous["run"](cmd()).stdout
    ticks = int(cases[1][2]["edge"]["evidence"]["timestamp_filetime"])
    for lo, hi, covered in ((ticks, ticks + 1, True), (ticks - 1, ticks + 1, True),
                            (ticks - 1, ticks, False), (ticks + 1, ticks + 2, False)):
        deployment.write_bytes(signed(admin, DEPLOYMENT_TARGET, authorize(rule(vendor_pin, PUBLISHER_TARGET, lo, hi))))
        decide("covered" if covered else "not_covered",
               "rule_covers_reference_at_recorded_event" if covered else "event_outside_signed_window")
    for changed, status, reason in (
            (dict(scope="workstations.other"), "not_covered", "rule_names_other_scope"),
            (dict(publisher_target="other/same-bytes.dll"), "not_covered", "rule_names_other_release"),
            (dict(publisher_root_sha256=admin_pin), "not_covered", "rule_names_other_release"),
            (dict(scope=True), "unresolved", "invalid_deployment_rule"),
            (dict(policy_epoch=7), "unresolved", "invalid_deployment_rule"),
            (dict(not_before_filetime=str(stop)), "unresolved", "invalid_deployment_rule"),
            (dict(not_after_filetime=str(1 << 64)), "unresolved", "invalid_deployment_rule"),
            (dict(extra=True), "unresolved", "invalid_deployment_rule")):
        deployment.write_bytes(signed(admin, DEPLOYMENT_TARGET, authorize(dict(policy, **changed))))
        assert decide(status, reason)["release_assessment"]["reference_trust"] == "R-approved"
    for entry, status, reason in ((measured, "unresolved", "deployment_rule_missing"),
                                  (dict(authorize(policy), length=len(binary) + 1), "not_covered", "deployment_target_differs"),
                                  (dict(authorize(policy), hashes={**measured["hashes"], "sha512": "0"*128}),
                                   "not_covered", "deployment_target_differs"),
                                  (dict(authorize(policy), hashes={"sha512": measured["hashes"]["sha512"]}),
                                   "covered", "rule_covers_reference_at_recorded_event")):
        deployment.write_bytes(signed(admin, DEPLOYMENT_TARGET, entry))
        decide(status, reason)
    deployment.write_bytes(signed(admin, DEPLOYMENT_TARGET, dict(authorize(policy), length=len(binary) + 1)))
    decide("unresolved", "deployment_epoch_below_minimum", minimum_deployment_epoch=8)
    deployment.write_bytes(signed(admin, DEPLOYMENT_TARGET, descriptor(binary + b"other")))
    decide("unresolved", "deployment_rule_missing")
    deployment.write_bytes(raw_admin)
    decide("unresolved", "deployment_epoch_below_minimum", minimum_deployment_epoch=8)
    decide("covered", "rule_covers_reference_at_recorded_event", minimum_deployment_epoch=7)
    decide("unresolved", "untrusted_root", deployment_root_sha256=vendor_pin)
    decide("unresolved", "root_version_below_minimum", deployment_minimum_root_version=2)
    decide("unresolved", "publisher_reference_pin_mismatch", deployment_reference_sha256="0"*64)
    decide("unresolved", "publisher_input_roles_alias", deployment_reference=cases[1][0], deployment_reference_sha256=cases[1][1])
    decide("unresolved", "target_not_in_top_level", deployment_target="deployment/windows/absent")
    boundary = (now - timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
    def expired_release(repo, name, entry):
        return release["bundle"](repo.files({"timestamp": {"expires": boundary}, "targets": {"targets": {name: entry}}}))
    deployment.write_bytes(expired_release(admin, DEPLOYMENT_TARGET, authorize(policy)))
    assert decide("unresolved", "metadata_expired_at_event")["expired_authority"] == "deployment"
    decide("unresolved", "expired_metadata", deployment_verification_time=now.strftime("%Y%m%dT%H%M%SZ"))
    deployment.write_bytes(expired_release(admin, DEPLOYMENT_TARGET, descriptor(binary + b"other")))
    assert decide("unresolved", "metadata_expired_at_event")["expired_authority"] == "deployment"
    deployment.write_bytes(raw_admin)
    metadata.write_bytes(expired_release(vendor, PUBLISHER_TARGET, measured))
    assert decide("unresolved", "metadata_expired_at_event")["expired_authority"] == "publisher"
    metadata.write_bytes(expired_release(vendor, PUBLISHER_TARGET, descriptor(binary + b"other")))
    assert decide("unresolved", "metadata_expired_at_event")["expired_authority"] == "publisher"
    metadata.write_bytes(signed(vendor, PUBLISHER_TARGET, descriptor(binary + b"other")))
    assert decide("not_covered", "publisher_target_differs")["deployment_authority"]["status"] == "matched"
    decide("unresolved", "untrusted_root", deployment_root_sha256=vendor_pin)
    decide("unresolved", "deployment_epoch_below_minimum", minimum_deployment_epoch=8)
    metadata.write_bytes(raw_vendor)
    decide("unresolved", "publisher_release_unverified", trusted_root_sha256="f"*64)
    # A signed deployment rule in a lower-priority sibling cannot authorize the selected target.
    d = release["delegation"]
    body = release["role_body"]
    top = body(admin, {}, [d(admin, "first", ["deployment/windows/*"]), d(admin, "second", ["deployment/windows/*"])])
    second = admin.sign("timestamp", body(admin, {DEPLOYMENT_TARGET: authorize(policy)}))
    for first, status, reason in ((body(admin, {DEPLOYMENT_TARGET: measured}), "unresolved", "deployment_rule_missing"),
                                  (body(admin, {}), "covered", "rule_covers_reference_at_recorded_event"),
                                  (body(admin, {}, expires=boundary), "unresolved", "metadata_expired_at_event")):
        roles = dict(first=admin.sign("timestamp", first), second=second)
        deployment.write_bytes(release["delegated_release"](admin, top, roles))
        result = decide(status, reason)
        search = result["deployment_authority"]["target_comparison"]["delegation_search"]
        assert search["target_role"] == ("first" if reason == "deployment_rule_missing" else "second")
    # Alter only custom data inside the original signed target and keep its old signatures.
    forged = json.loads(raw_admin)
    signed_targets = json.loads(base64.b64decode(forged["targets"]))
    signed_targets["signed"]["targets"][DEPLOYMENT_TARGET]["custom"]["kn_image_deployment"]["policy_epoch"] = "99"
    forged["targets"] = base64.b64encode(release["raw"](signed_targets)).decode()
    deployment.write_bytes(release["raw"](forged))
    decide("unresolved", "signature_threshold_failed")
    earlier = history.Observation((now-timedelta(days=2)).strftime("%Y%m%dT%H%M%SZ"), raw_admin)
    deployment.write_bytes(history.pack(earlier, history.Observation(at, raw_admin)))
    result = decide("covered", "rule_covers_reference_at_recorded_event", deployment_previous_checkpoint_sha256=earlier.checkpoint(admin_pin))
    assert result["deployment_authority"]["publisher_proof"]["publisher_history"]["transition"] == "unchanged"
    decide("unresolved", "previous_checkpoint_mismatch", deployment_previous_checkpoint_sha256=earlier.checkpoint(vendor_pin))
    logical = "deployment/windows/edition?name"
    deployment.write_bytes(signed(admin, logical, authorize(dict(policy, scope="CON"))))
    out = root / "assessment output"
    with out.open("wb") as sink:
        proc = subprocess.run(cmd(deployment_target=logical, deployment_scope="CON"), stdout=sink, stderr=subprocess.PIPE, timeout=45)
    assert proc.returncode == 0 and not proc.stderr and json.loads(out.read_bytes())["status"] == "covered"
    deployment.write_bytes(raw_admin)
    previous["collisions"](cmd(), (deployment, metadata, cases[1][0].parent / "store.knprivacy"), root / "output alias")
    base = previous["arguments"](cli, reader_pin, cases[1], metadata, vendor_pin, verification_time=at)
    assert previous["run"]([*base, "--minimum-deployment-epoch", "7"], 2).stdout == b""
    print("Passed six archived PE events, two preselected authorities, 100 ns limits, delegation order, expiry, history and output controls.")


def external(args, cli, reader_pin, fixture, root):
    sample = args.external_file.read_bytes()
    vendor_pin = sha(args.external_root.read_bytes())
    admin = repository()
    anchor = sha(admin.files()["root"])
    now = datetime.now(timezone.utc)
    policy = rule(vendor_pin, args.external_target, filetime(now-timedelta(days=2)), filetime(now+timedelta(days=2)))
    entry = dict(descriptor(sample), custom=dict(kn_image_deployment=policy))
    envelope = root / "independent signed deployment"
    envelope.write_bytes(signed(admin, DEPLOYMENT_TARGET, entry))
    enrollment = sha(envelope.read_bytes())
    cases, _ = previous["capture"](cli, fixture, root / "public distribution", (1, 9), encrypted=True, separate=sample)
    for case in cases.values():
        cmd = previous["arguments"](cli, reader_pin, case, args.external_envelope, vendor_pin, verification_time=args.external_time,
                                    target=args.external_target, deployment_reference=envelope, deployment_reference_sha256=enrollment,
                                    deployment_root_sha256=anchor, deployment_target=DEPLOYMENT_TARGET, deployment_scope=SCOPE)
        result = assess(cmd)
        assert result["status"] == "covered" and result["policy_covered_stream_edge"] is None
        assert result["release_assessment"]["observation"]["reference_sha512"] == hashlib.sha512(sample).hexdigest()
        assert result["release_assessment"]["observation"]["stream_status"] in ("different_stream", "reference_not_retained")
    print("Passed two EFS cases using a public vendor release and a separately signed deployment authority.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("fixture", type=Path)
    for name in ("file", "root", "envelope", "target", "time"):
        parser.add_argument("--external-" + name, type=Path if name in ("file", "root", "envelope") else str)
    args = parser.parse_args()
    options = (args.external_file, args.external_root, args.external_envelope, args.external_target, args.external_time)
    if any(options) and not all(options):
        parser.error("supply all five external release arguments together")
    cli, fixture = args.cli.resolve(strict=True), args.fixture.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="kn-deployment-test-") as temp:
        root = Path(temp)
        reader_pin = sha(cli.read_bytes())
        exercise(cli, reader_pin, fixture, root)
        if all(options):
            external(args, cli, reader_pin, fixture, root)
