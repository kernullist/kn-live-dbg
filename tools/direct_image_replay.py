"""Shared identity and original-policy checks for retained direct image recipes."""
from owned_module_benchmark import check
from saved_etl_comparison import digest


MAX_CAPTURE = 4 << 20
MAX_REFERENCE = 64 << 20
PUBLICATION = "kn.image_claim_publication.v1"
RECIPES = ("kn.image_recipe.v1", "kn.image_recipe.v2", "kn.image_recipe.v3")
REPLAY = "kn.image_replay.v1"


def identity(document):
    # Only resolve the hash-named reference. The pinned reader validates
    # the canonical spelling, read set, normalization and claim policy.
    schema = document["schema"]
    recipe = document["payload"]["recipe"] if schema == PUBLICATION else document
    check(recipe["schema"] in RECIPES, "unknown_case_recipe")
    return schema, digest(recipe["recipe_sha256"]), digest(recipe["payload"]["reference_sha256"])


def check_original(report, schema, recipe, reference, issue):
    recorded = schema == PUBLICATION
    original, assessment = report["original_claim_replay"], report["claim_assessment"]
    check(report["schema"] == REPLAY and report["status"] == "replayed" and
          report["mode"] == "original_policy" and report["execution_observed"] is False and
          report["collector_authenticated"] is False and report["recorded_result"] == report["result"] and
          report["recipe_sha256"] == report["proof"]["recipe_sha256"] == assessment["capture_sha256"] == recipe and
          report["proof"]["reference_sha256"] == assessment["reference_sha256"] == reference and
          original["status"] == ("reproduced" if recorded else "not_recorded") and
          original["original_claim_policy_reproduced"] is recorded and
          original["assessment_matches_current_report"] is recorded and
          original["journal_membership_checked"] is False and original["collector_authenticated"] is False, issue)
    if recorded:
        digest(original["publication_sha256"])
        digest(original["recorded_assessment_sha256"])
        check(original["registry"] == assessment["registry"] and original["policy"] == assessment["policy"], issue)
    else:
        check(all(original[k] == "" for k in ("publication_sha256", "recorded_assessment_sha256", "registry", "policy")),
              issue)
