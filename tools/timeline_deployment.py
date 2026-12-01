"""Evaluate a deployment authority's signed rule against an authenticated image-load event."""
import re

from image_approval_policy import authority_expiry, fields, hash_field, identifier, number, window
from saved_etl_comparison import digest, local_path


SCHEMA = "kn.timeline_deployment_assessment.v1"
REQUIRED = ("deployment_reference", "deployment_reference_sha256", "deployment_root_sha256", "deployment_target", "deployment_scope")
OPTIONS = ("deployment_verification_time", "deployment_minimum_root_version", "deployment_previous_checkpoint_sha256",
           "minimum_deployment_epoch")


def add_arguments(parser):
    group = parser.add_argument_group("event-time deployment policy")
    for name, help_text in (
            ("deployment_reference", "offline deployment authority TUF envelope or history"),
            ("deployment_reference_sha256", "independently retained deployment envelope SHA-256"),
            ("deployment_root_sha256", "independently trusted deployment authority root SHA-256"),
            ("deployment_target", "signed deployment target describing the same complete file"),
            ("deployment_scope", "deployment group identifier selected by the operator"),
            ("deployment_verification_time", "deployment metadata evaluation UTC, defaults to --verification-time"),
            ("deployment_minimum_root_version", "lowest accepted deployment root version"),
            ("deployment_previous_checkpoint_sha256", "independently retained previous deployment checkpoint"),
            ("minimum_deployment_epoch", "lowest accepted signed policy epoch")):
        group.add_argument("--" + name.replace("_", "-"), help=help_text)


def requested(args, parser):
    if not any(getattr(args, key) is not None for key in REQUIRED + OPTIONS):
        return False
    missing = [key for key in REQUIRED if getattr(args, key) is None]
    if missing:
        parser.error("deployment assessment requires " + ", ".join("--" + key.replace("_", "-") for key in missing))
    return True


def valid_scope(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value) is not None


def signed_rule(target, publisher):
    if not isinstance(target.custom, dict) or "kn_image_deployment" not in target.custom:
        return None, "deployment_rule_missing"
    rule = target.custom["kn_image_deployment"]
    try:
        if not (fields(rule, "schema policy_id policy_epoch scope publisher_root_sha256 publisher_target "
                            "not_before_filetime not_after_filetime") and rule["schema"] == "kn.image_deployment_rule.v1" and
                identifier(rule["policy_id"]) and valid_scope(rule["scope"]) and hash_field(rule["publisher_root_sha256"])):
            raise ValueError
        publisher.target_name(rule["publisher_target"])
        window(rule)
    except ValueError:
        return None, "invalid_deployment_rule"
    return rule, None


def assess(args, publisher, release, verify_target):
    envelope = local_path(args.deployment_reference)
    envelope_pin = digest(args.deployment_reference_sha256)
    anchor = digest(args.deployment_root_sha256)
    target_name = publisher.target_name(args.deployment_target)
    at = args.deployment_verification_time if args.deployment_verification_time is not None else args.verification_time
    instant = publisher.verification_time(at)
    floor = publisher.root_version_floor(args.deployment_minimum_root_version)
    checkpoint = digest(args.deployment_previous_checkpoint_sha256) if args.deployment_previous_checkpoint_sha256 is not None else None
    epoch_floor = number(args.minimum_deployment_epoch) if args.minimum_deployment_epoch is not None else None
    if not valid_scope(args.deployment_scope) or epoch_floor == 0:
        raise ValueError("invalid deployment scope or minimum epoch")
    authority = dict(status="not_evaluated", publisher_reference_sha256=envelope_pin, trusted_root_sha256=anchor,
                     target_path=target_name, verification_time=at, minimum_root_version=floor, previous_checkpoint_sha256=checkpoint)
    result = dict(schema=SCHEMA, release_assessment=release, deployment_authority=authority,
                  requested_scope=args.deployment_scope, minimum_deployment_epoch=args.minimum_deployment_epoch,
                  scope_source="operator_selected", policy_availability_at_event="not_established", policy_covered_stream_edge=None)

    def decision(status, reason):
        result.update(status=status, reason=reason)
        return result, int(status == "unresolved")

    if release["status"] not in ("matched", "different"):
        return decision("unresolved", "publisher_release_unverified")
    # A stale descriptor cannot support either a positive or a negative event-time decision.
    # FILETIME comparisons preserve the last 100 ns tick before each exclusive expiry.
    event = number(release["observation"]["event_filetime"])
    publisher_stop = authority_expiry(release["publisher_proof"], release["target_comparison"])
    result["authority_expiry_filetime"] = dict(publisher=str(publisher_stop))
    if event >= publisher_stop:
        result["expired_authority"] = "publisher"
        return decision("unresolved", "metadata_expired_at_event")
    verdict, evidence, target = verify_target(envelope, envelope_pin=envelope_pin, anchor=anchor, name=target_name,
                                             at=instant, minimum=floor, previous=checkpoint)
    authority.update(evidence)
    authority["status"] = {"positive": "matched", "negative": "different", "unknown": "unresolved"}[verdict]
    if verdict == "unknown":
        return decision("unresolved", evidence["reason"])
    deployment_stop = authority_expiry(evidence["publisher_proof"], evidence["target_comparison"])
    result["authority_expiry_filetime"]["deployment"] = str(deployment_stop)
    if event >= deployment_stop:
        result["expired_authority"] = "deployment"
        return decision("unresolved", "metadata_expired_at_event")
    rule, issue = signed_rule(target, publisher)
    if issue is not None:
        return decision("unresolved", issue)
    result["signed_deployment_rule"] = rule
    epoch, start, end = window(rule)
    if epoch_floor is not None and epoch < epoch_floor:
        return decision("unresolved", "deployment_epoch_below_minimum")
    if rule["publisher_root_sha256"] != release["trusted_root_sha256"] or rule["publisher_target"] != release["target_path"]:
        return decision("not_covered", "rule_names_other_release")
    if rule["scope"] != args.deployment_scope:
        return decision("not_covered", "rule_names_other_scope")
    if release["status"] == "different":
        return decision("not_covered", "publisher_target_differs")
    if verdict == "negative":
        return decision("not_covered", "deployment_target_differs")
    if not start <= event < end:
        return decision("not_covered", "event_outside_signed_window")
    result["policy_covered_stream_edge"] = release["signed_target_stream_edge"]
    return decision("covered", "rule_covers_reference_at_recorded_event")
