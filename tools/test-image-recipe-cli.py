"""Validate saved reference replay through the public offline CLI using owned fixtures."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from image_claim_oracle import check_report, check_original_claim, unpack_recipe


def check_dump_shapes(exe, fixtures, root, run, check, narrow):
    inventory = json.loads(subprocess.check_output([exe, "--capabilities"], timeout=30))

    def paths(domain, operation):
        return next(row["address_paths"] for row in inventory["capabilities"]
                    if (row["domain"], row["operation"], row["backend"]) == (domain, operation, "dump"))

    decoder = "amd64_pe_highlow" if narrow else "amd64_pe_dir64"
    image_path, = (entry for entry in paths("image", "capture_verification") if entry["decoder"] == decoder)
    reader, = (entry for entry in paths("memory", "read_virtual") if entry["decoder"] == "raw_bytes")
    check(image_path["basis"] == reader["basis"] == "captured_root_and_depth" and
          image_path["reader"] == reader["reader"] == "dump_observation_source", "shared captured root contract")
    check(image_path["decoded_field_bytes"] == (4 if narrow else 8) and image_path["descriptor_pointer_bytes"] == 8 and
          image_path["direct_probe"] is None and reader["decoded_field_bytes"] is None and
          reader["direct_probe"] == "saved_dump_range", "only raw bytes have a direct range probe")
    reference = fixtures / ("highlow.exe" if narrow else "owned-image.exe")
    original = reference.read_bytes()
    prefix = "highlow" if narrow else "owned"
    change_rva = 0x2002 if narrow else 0x2001
    sha = lambda content: hashlib.sha256(content).hexdigest()
    for suffix, levels, bits, base in ((".dmp", 4, 48, 0x180000000),
                                      ("-5-user.dmp", 5, 57, 0x0010000180000000),
                                      ("-5-kernel.dmp", 5, 57, 0xff10000180000000)):
        name = prefix + suffix
        raw = (fixtures / name).read_bytes()
        # The two runs contain one page per table and four owned image pages.
        start = 8192 + levels * 4096
        check(len(raw) == start + 16384 and bits in image_path["virtual_bits"] and bits in reader["virtual_bits"],
              "fixture geometry and declared virtual width")
        expected = bytes.fromhex("2143563412309ca5") if narrow else (base + 0x1111).to_bytes(8, "little")
        check(raw[start + 0x1ffc:start + 0x2004] == expected, "cross-page value and adjacent sentinels")
        bad_case = root / (name + "-noncanonical")
        invalid = 0x0010000180000000 if levels == 4 else 1 << 56
        rejected = run("verify-image", reference, fixtures / name, f"{invalid:x}",
                       "2000", "4096", bad_case, "/json", exit_code=1)
        check(rejected["status"] == "failed" and rejected["result"] is None and not bad_case.exists(),
              "noncanonical image address cannot publish even a reference")
        for modified in (False, True):
            folder = root / f"{name}-{int(modified)}"
            folder.mkdir()
            image, dump, case = folder / "input.exe", folder / "input.dmp", folder / "case"
            content = bytearray(raw)
            if modified:
                content[start + change_rva] ^= 1
            image.write_bytes(original)
            dump.write_bytes(content)
            sample = content[start + 0x1ffc:start + 0x2004]
            report = json.loads(subprocess.check_output([
                exe, "--capabilities", "--probe-dump", dump, "--header-sha256", sha(content[:8192]),
                "--range", hex(base + 0x1ffc), "8", "--expect-sha256", sha(sample)], timeout=30))
            probe = report["probe"]
            check(probe["status"] == "read" and probe["initialization"]["selected_levels"] == levels and
                  probe["sample_digest_comparison"] == "matched" and probe["sample_identity_revalidated"] is True,
                  "explicit captured range has qualified paging depth and content")
            observed, = (r["range_evidence"] for r in report["capabilities"] if "range_evidence" in r)
            check(observed["virtual_address_bits"] == bits and observed["virtual_address"] == str(base + 0x1ffc) and
                  observed["sample_sha256"] == sha(sample) and observed["captured_bytes"] == 8 and
                  observed["unobserved_bytes"] == 0, "dump read preserves the whole address and byte count")
            check(observed["translation_count"] == 2 and len(observed["translations"]) == 2 and
                  all(t["entries_revalidated"] is True for t in observed["translations"]) and
                  observed["charged_physical_reads"] == 4 * levels + 2 and
                  observed["charged_physical_bytes"] == 32 * levels + 8, "both pages and repeated table reads charged")
            check(observed["spans"] == [dict(range_offset=offset, requested_bytes=4, captured_bytes=4,
                  state="complete", span_sha256=sha(sample[offset:offset + 4])) for offset in (0, 4)],
                  "each half of the field agrees with the independent fixture")
            capture = run("verify-image", image, dump, f"{base:x}", "2000", "4096", case, "/json")
            image.unlink()
            dump.unlink()
            replay = run("replay-image", case, "/json")
            payload = unpack_recipe(json.loads((case / "recipe.knverify").read_bytes()))["payload"]
            check(payload["virtual_address_bits"] == str(bits) and payload["image_base"] == str(base) and
                  payload["normalization"]["relocations"] == ([["8190", "4"]] if narrow else [["8188", "8"]]) and
                  payload["normalization"]["machine"] == str(0x8664), "recipe retains descriptor and AMD64 relocation")
            check(capture["status"] == "recorded" and capture["original_claim_recorded"] is True and
                  replay["status"] == "replayed" and replay["result"] == capture["result"], "originals removed before replay")
            result = replay["result"]
            check(result["relocation_base"] == str(base) and result["compared_bytes"] == "4096" and
                  result["changes"] == ([[str(change_rva), "1"]] if modified else []) and
                  result["ownership"] == ("owned_modified" if modified else "owned_verified"),
                  "post-relocation difference is exactly the controlled byte")
            check(len(payload["reads"]) == (8 if modified else 7), "only a changed page needs a second content read")
            for read in payload["reads"]:
                offset = int(read["address"]) - base
                length = int(read["length"])
                check(0 <= offset < 16384 and 0 < length <= 16384 - offset and read["state"] == "complete" and
                      read["source_id"] == payload["source_id"] and read["consistency"] == "offline_dump" and
                      read["spans"] == [dict(address=read["address"], length=str(length), state="complete",
                                            bytes=content[start + offset:start + offset + length].hex())],
                      "every retained byte matches the original dump range")


def main():
    if not __debug__:
        raise SystemExit("This check requires Python assertions.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    exe, fixtures = args.exe.resolve(), args.fixtures.resolve()
    checks = 0

    def check(ok, name):
        nonlocal checks
        assert ok, name
        checks += 1

    def run(*arguments, exit_code=0):
        result = subprocess.run([str(exe), "--offline", "!kmon", *map(str, arguments)],
                                capture_output=True, text=True, encoding="utf-8", timeout=60)
        check(result.returncode == exit_code, f"exit status for {arguments[0]}")
        if exit_code == 2:
            check(not result.stdout.strip() and "usage:" in result.stderr, "invalid grammar produces no DTO")
            return None
        document = json.loads(result.stdout)
        if arguments[0] == "replay-image":
            if document["status"] in ("replayed", "reanalyzed"):
                case = Path(arguments[1])
                source = json.loads((case / "recipe.knverify").read_bytes())
                recipe = unpack_recipe(source)
                check_original_claim(source, document)
                check_report(recipe, (case / (recipe["payload"]["reference_sha256"] + ".knblob")).read_bytes(), document)
            else:
                check(document["claim_assessment"] is None, "failed replay cannot expose a current claim report")
        return document

    def encode(document):
        payload = json.dumps(document["payload"], ensure_ascii=False, separators=(",", ":"))
        document["recipe_sha256"] = hashlib.sha256(payload.encode()).hexdigest()
        return json.dumps(document, ensure_ascii=False, separators=(",", ":"))

    with tempfile.TemporaryDirectory(prefix="recipe-cli-", dir=fixtures) as temporary:
        root = Path(temporary)
        for narrow in (False, True):
            check_dump_shapes(exe, fixtures, root, run, check, narrow)
        case = root / "case"
        image, dump = fixtures / "owned-image.exe", fixtures / "owned.dmp"
        result = run("verify-image", image, dump, "180000000", "2000", "4096", case, "/json")
        check(result["status"] == "recorded" and result["result"]["ownership"] == "owned_verified",
              "qualified full dump source can record a normalized comparison")
        manifest = case / "recipe.knverify"
        original = manifest.read_bytes()
        publication = json.loads(original)
        recipe = unpack_recipe(publication)
        check(encode(copy.deepcopy(recipe)) == json.dumps(recipe, ensure_ascii=False, separators=(",", ":")), "independent Python inner recipe digest matches")
        check(publication["schema"] == "kn.image_claim_publication.v1", "new capture commits recipe and original claim together")
        blob = case / (recipe["payload"]["reference_sha256"] + ".knblob")
        artifact = blob.read_bytes()
        check(artifact == image.read_bytes() and hashlib.sha256(artifact).hexdigest() == result["reference_sha256"],
              "content-addressed artifact contains the complete original file")
        replay = run("replay-image", case, "/json")
        check(replay["status"] == "replayed" and replay["mode"] == "original_policy" and
              replay["result"] == replay["recorded_result"] == result["result"] and
              replay["recorded_policy"] == replay["current_policy"] == recipe["payload"]["policy"], "fresh-process exact replay")
        proof = replay["proof"]
        check(proof["schema"] == "kn.image_proof.v1" and proof["input_consistent"] and
              proof["recipe_sha256"] == recipe["recipe_sha256"], "proof binds the exact replayed recipe")
        claims = {claim["name"]: claim for claim in proof["claims"]}
        match, difference = (claims["recorded_range_matches_reference_policy"],
                             claims["recorded_range_differs_reference_policy"])
        check(match["status"] == "supported" and difference["status"] == "contradicted" and
              not match["unfulfilled_requirements"] and difference["contradicts"], "claim-specific support and contradiction")
        check(match["ranges"] == [{"address": str(0x180002000), "length": "4096"}], "claim is confined to the requested range")
        ledgers = proof["ledgers"]
        check(set(ledgers) == {"discovery", "address", "temporal", "semantic", "persistence", "replay", "trust"},
              "all seven coverage dimensions remain separate")
        address = ledgers["address"]
        check(address["status"] == "complete" and int(address["requested_bytes"]) ==
              sum(int(address[key]) for key in ("compared_bytes", "failed_bytes", "skipped_bytes", "unvisited_bytes")),
              "comparison byte accounting is conserved")
        reads = recipe["payload"]["reads"]
        persisted = sum(len(bytes.fromhex(span["bytes"])) for read in reads for span in read["spans"])
        check(int(ledgers["persistence"]["retained_read_bytes_including_repeats"]) == persisted and
              int(ledgers["persistence"]["requested_read_bytes"]) == sum(int(read["length"]) for read in reads) and
              ledgers["persistence"]["unique_target_bytes_retained"] == "4096", "independent persisted-byte denominator")
        check(ledgers["temporal"]["intervals"] == [
            {"read_index": str(index), "started_tick": read["started_tick"], "ended_tick": read["ended_tick"]}
            for index, read in enumerate(reads)] and not ledgers["temporal"]["continuous_observation"] and
              not ledgers["temporal"]["target_time_available"], "collector read intervals are not target execution time")
        for reference in proof["evidence_refs"]:
            prefix, index = reference.rsplit(":", 1)
            check(prefix == "recipe:" + recipe["recipe_sha256"] + "#read" and int(index) < len(reads),
                  "every claim read reference resolves to the retained recipe")
        check(not ledgers["trust"]["collector_authenticated"] and not ledgers["trust"]["approved_distribution"] and
              {"execution", "writer_identity", "maliciousness", "whole_image_integrity"} <= set(proof["not_proven"]),
              "byte comparison does not establish stronger claims")
        current = run("replay-image", case, "/current", "/json")
        check(current["mode"] == "current_reanalysis" and current["status"] == "reanalyzed" and
              not current["collector_authenticated"] and not current["execution_observed"], "reanalysis is distinct from new observation")
        check(current["proof"]["ledgers"]["replay"]["status"] == "current_policy_reanalysis",
              "proof distinguishes current reanalysis from original result reproduction")
        run("verify-image", image, dump, "180000000", "2000", "4096", case, exit_code=1)
        check(manifest.read_bytes() == original, "existing case cannot be overwritten")
        for arguments in (("verify-image",), ("replay-image",), ("replay-image", case, "/unknown"),
                          ("replay-image", case, "/current", "/current"), ("replay-image", case, "/json", "/json"),
                          ("verify-image", image, dump, "0", "0", "0", root / "bad"),
                          ("verify-image", image, dump, "180000000", "100000000", "8", root / "bad"),
                          ("verify-image", image, dump, "180000000", "2000", "4097", root / "bad")):
            run(*arguments, exit_code=2)

        def publish(document):
            manifest.write_text(encode(document), encoding="utf-8", newline="")

        for mutation, status in (("policy", "original_policy_unavailable"), ("normalization", "normalization_mismatch"),
                                 ("result", "recorded_result_mismatch"), ("read_order", "recorded_read_set_mismatch"),
                                 ("missing_bytes", "recipe_unavailable_or_corrupt"), ("source", "recipe_unavailable_or_corrupt"),
                                 ("over_budget", "recipe_unavailable_or_corrupt"), ("noncanonical_base", "recipe_unavailable_or_corrupt"),
                                 ("claimed_trust", "recipe_unavailable_or_corrupt")):
            changed = copy.deepcopy(recipe)
            payload = changed["payload"]
            if mutation == "policy":
                payload["policy"] = "unknown_original_policy"
            elif mutation == "normalization":
                payload["normalization"] = {}
            elif mutation == "result":
                payload["recorded_result"] = {}
            elif mutation == "read_order":
                payload["reads"] = payload["reads"][1:]
            elif mutation == "missing_bytes":
                payload["reads"][0]["spans"][0]["bytes"] = ""
            elif mutation == "source":
                payload["reads"][0]["source_id"] = "different-source"
            elif mutation == "over_budget":
                payload["reads"] = payload["reads"] * 65
            elif mutation == "noncanonical_base":
                payload["image_base"] = str(0x0000800000000000)
            else:
                payload["collector_authenticated"] = True
            publish(changed)
            rejected = run("replay-image", case, exit_code=1)
            check(rejected["status"] == status, "recomputed digest does not override validation")
            check(rejected["proof"] is None, "failed replay cannot expose a retained success proof")
            if mutation == "policy":
                current = run("replay-image", case, "/current")
                check(current["status"] == "reanalyzed" and current["recorded_policy"] == "unknown_original_policy" and
                      current["current_policy"] != current["recorded_policy"], "current policy must be selected explicitly")
        for malformed in (original + b" ", original[:-1], b"{}", b"not json", b"x" * (2 * 1024 * 1024 + 1)):
            manifest.write_bytes(malformed)
            check(run("replay-image", case, exit_code=1)["status"] == "recipe_unavailable_or_corrupt", "malformed input is unavailable")
        manifest.write_bytes(original)
        blob.write_bytes(artifact[:500] + bytes([artifact[500] ^ 1]) + artifact[501:])
        check(run("replay-image", case, exit_code=1)["status"] == "reference_corrupt", "reference corruption cannot reuse original success")
        moved = root / "temporarily-moved.knblob"
        blob.rename(moved)
        check(run("replay-image", case, exit_code=1)["status"] == "reference_missing_or_unreadable", "missing exact reference is explicit")
        moved.rename(blob)
        blob.write_bytes(artifact)
        check(run("replay-image", case)["status"] == "replayed", "restored exact artifact restores replay")
        check(run("replay-image", root / "absent", exit_code=1)["status"] == "recipe_unavailable_or_corrupt",
              "absent final manifest is incomplete publication")
        excluded = root / "excluded"
        excluded_result = run("verify-image", image, dump, "180000000", "1000", "4096", excluded)
        check(excluded_result["result"]["ownership"] == "owned_unverified" and
              excluded_result["result"]["skipped_bytes"] == "8" and excluded_result["result"]["compared_bytes"] == "4088",
              "loader exclusions cannot become completely verified bytes")
        excluded_replay = run("replay-image", excluded)
        check(excluded_replay["result"] == excluded_result["result"], "exclusions survive replay exactly")
        check(excluded_replay["proof"]["ledgers"]["address"]["status"] == "partial" and
              excluded_replay["proof"]["ledgers"]["address"]["skipped_bytes"] == "8" and
              all(claim["status"] == "not_established" and claim["unfulfilled_requirements"] and
                  claim["next_best_observation"] for claim in excluded_replay["proof"]["claims"]),
              "equal excluded bytes cannot establish a full match or difference")
        changed_replay = run("replay-image", fixtures / "modified")
        changed_proof = changed_replay["proof"]
        check(changed_proof["claims"][1]["status"] == "supported" and changed_proof["claims"][0]["status"] == "contradicted" and
              changed_proof["claims"][1]["ranges"] == [{"address": str(0x180001150), "length": "1"}] and
              len(changed_proof["evidence_refs"]) == 2, "stable differences have exact byte scope and two retained reads")
        sparse = root / "sparse"
        shutil.copytree(fixtures / "sparse", sparse)
        sparse_manifest = sparse / "recipe.knverify"
        sparse_recipe = unpack_recipe(json.loads(sparse_manifest.read_bytes()))
        for field in ("source_id", "consistency"):
            changed = copy.deepcopy(sparse_recipe)
            partial = [read for read in changed["payload"]["reads"] if read["state"] == "partial"]
            check(bool(partial), "partial provenance control contains retained sparse bytes")
            for read in partial:
                read[field] = "different-source-contract"
            sparse_manifest.write_text(encode(changed), encoding="utf-8", newline="")
            for options in ((), ("/current",)):
                check(run("replay-image", sparse, *options, exit_code=1)["status"] == "recipe_unavailable_or_corrupt",
                      "partial retained bytes require matching source and consistency in either replay mode")
        check(not list(root.rglob("*.pending-*")), "normal success and failure paths leave no temporary publications")
    print(f"image recipe CLI passed: {checks} checks; no live target")


if __name__ == "__main__":
    main()
