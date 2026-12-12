#include "EvidenceDisclosure.h"
#include "DisclosureInput.h"
#include "BoundedObservationJson.h"
#include "ImageScopeClaimPublication.h"
#include "ImageScopeReplayPaths.h"
#include "ImageSweepManifest.h"
#include <set>

namespace
{
    using bounded_observation_json::IndexedObject;
    using bounded_observation_json::N;
    using disclosure_input::FollowupFile;
    using mcpjson::Quote;
    constexpr size_t MaxSlices = 32;
    constexpr size_t MaxSidecarBytes = 32 * 1024 * 1024;

    struct Sweep
    {
        FollowupFile Input;
        ImageSweepManifest Manifest;
        std::wstring ManifestHash, PublicationHash;

        bool Open(const std::wstring& path)
        {
            if (!Input.Open(path, ImageRecipeMaxBytes)) { return false; }
            std::string bytes(static_cast<size_t>(Input.File.Bytes()), '\0');
            DWORD read = 0;
            if (!approved_file::ReadAt(Input.File.Handle(), 0, bytes.data(), static_cast<DWORD>(bytes.size()), &read) ||
                read != bytes.size()) { return false; }
            auto json = mcpjson::Utf8ToWide(bytes);
            if (json.empty() || DisclosureTextSha256(json) != Input.File.Sha256) { return false; }
            // Match the sweep reader's optional UTF-8 BOM handling after binding all bytes.
            if (json.front() == 0xfeff) { json.erase(0, 1); }
            ImageScopeClaimPublication publication;
            if (!UnwrapImageScopeClaimPublication(&json, &publication) ||
                !ParseImageSweepManifest(json, &Manifest) || !Manifest.TerminalObserved ||
                !Manifest.TraversalComplete || Manifest.Inconsistent || Manifest.Slices.empty() ||
                Manifest.ObservedSlices > MaxSlices || !mcpjson::GetString(json, L"manifest_sha256", &ManifestHash))
                { return false; }
            PublicationHash = std::move(publication.Sha256);
            return true;
        }

        bool Replay(const ImageScopeReplayPaths& paths, const std::wstring& id, MinimizedImageFacts& facts,
            std::wstring& proofHash, bool requireComplete)
        {
            if (!Input.File.PathNamesFile()) { return false; }
            const auto replay = ReplayImageSweepManifest(Input.File.Path, nullptr, nullptr, ManifestHash, &paths);
            bool complete = false;
            if (replay.ClaimPublicationSha256 != PublicationHash || !ProjectImageDisclosure(replay, id, &facts) ||
                !bounded_observation_json::Boolean(replay.CurrentResult, L"membership_complete", &complete) ||
                complete != requireComplete) { return false; }
            proofHash = DisclosureTextSha256(replay.Proof);
            return !proofHash.empty();
        }
    };

    bool RestoresOnlyMissingEntries(const Sweep& original, const Sweep& restored)
    {
        const auto& before = original.Manifest;
        auto reduced = restored.Manifest;
        if (original.PublicationHash.empty() != restored.PublicationHash.empty() ||
            reduced.Slices.size() != reduced.ObservedSlices || reduced.Slices.size() <= before.Slices.size())
            { return false; }
        // Both manifests are canonical. Projecting back must reproduce every
        // identity, timing, terminal and retained row field of the original.
        std::set<uint64_t> retained;
        for (const auto& row : before.Slices) { retained.insert(row.Ordinal); }
        auto& rows = reduced.Slices;
        rows.erase(std::remove_if(rows.begin(), rows.end(), [&](const auto& row)
            { return !retained.count(row.Ordinal); }), rows.end());
        const auto expected = ImageSweepManifestJson(before);
        return !expected.empty() && ImageSweepManifestJson(reduced) == expected;
    }

    struct SweepArtifacts
    {
        std::map<std::wstring, FollowupFile> Inputs;
        ImageScopeReplayPaths Paths;
        std::wstring Digest;
        size_t Bytes = 0;

        bool Open(const std::wstring& name, const ImageSweepManifest& manifest)
        {
            std::filesystem::path root;
            if (!symbol_artifacts::LocalRoot(name, &root)) { return false; }
            Paths.Sweep = true;
            const auto add = [&](const std::wstring& key, size_t limit)
            {
                auto [it, inserted] = Inputs.try_emplace(key);
                auto& input = it->second;
                if (!inserted || !limit || !input.Open((root / key).wstring(), limit) || !input.File.PathNamesFile())
                    { return false; }
                Paths.Files.emplace(key, input.File.Path);
                Bytes += static_cast<size_t>(input.File.Bytes());
                return true;
            };
            // Only digits and a canonical SHA-256 from ParseImageSweepManifest
            // enter the fixed archive layout. Never open a recorded source path.
            const auto& reference = manifest.Slices.front().ReferenceSha256;
            uint32_t nextRange = 0;
            for (const auto& row : manifest.Slices)
            {
                if (!row.RecipeWritten || !row.RawWritten || !row.ReferenceWritten || row.ReferenceSha256 != reference ||
                    !row.RangeCount || row.StartRange != nextRange) { return false; }
                nextRange += row.RangeCount;
                const auto base = L"image-reads/reads-" + manifest.Sweep.CollectionId + L"-" + std::to_wstring(row.ReadSetId);
                for (const auto suffix : {L".knslice", L".knreads"})
                {
                    if (!add(base + suffix, (std::min)(ImageRecipeMaxBytes, MaxSidecarBytes - Bytes))) { return false; }
                }
            }
            if (nextRange != manifest.Sweep.TotalRanges ||
                !add(L"image-references/" + reference + L".knblob", ReferenceArtifactMaxBytes)) { return false; }
            std::wstring inventory = L"kn.image_followup_inputs.v1\n";
            for (const auto& [key, input] : Inputs) { inventory += key + L"\n" + input.File.Sha256 + L"\n"; }
            Digest = DisclosureTextSha256(inventory);
            return !Digest.empty();
        }

        bool Intact()
        {
            for (auto& entry : Inputs)
            {
                if (!entry.second.Intact() || !entry.second.File.PathNamesFile()) { return false; }
            }
            return true;
        }
    };
}

std::wstring FollowImageDisclosure(const EvidenceDisclosurePackage& package, const std::wstring* proposal,
    const std::wstring& original, const std::wstring& restored, const std::wstring& artifactRoot,
    const std::wstring* approval, DisclosureFollowup* followup)
{
    if (followup) { *followup = {}; }
    bool verified = false;
    const auto report = InvestigateDisclosure(package, proposal, &verified);
    IndexedObject manifest, investigation, plan, next;
    std::wstring rawPlan, step, proposalHash, selected;
    MinimizedImageFacts before;
    if (report.empty() || !ParseMinimizedImageFacts(package.Facts, &before) || before.Scope != L"temporal_sweep" ||
        !before.Unobserved || !manifest.Parse(package.Manifest) || !investigation.Parse(report) ||
        !investigation.Raw(L"proposal_sha256", &proposalHash) || !investigation.Raw(L"plan", &rawPlan) ||
        !plan.Parse(rawPlan) || !plan.Raw(L"next_observation", &step) || !next.Parse(step) ||
        next.String(L"kind") != L"unobserved_range_coverage" || !next.Raw(L"affected_claims", &selected) ||
        selected != L"[\"qualified_match_across_recorded_extent\"]") { return {}; }

    Sweep source, candidate;
    SweepArtifacts artifacts;
    const auto reportHash = DisclosureTextSha256(report);
    if (reportHash.empty() || !source.Open(original) || source.Input.File.Sha256 != manifest.String(L"source_file_sha256") ||
        manifest.String(L"source_schema") != (source.PublicationHash.empty() ? L"kn.image_sweep.v1" : ImageScopeClaimPublicationSchema) ||
        manifest.String(L"source_semantic_sha256") != (source.PublicationHash.empty() ? source.ManifestHash : source.PublicationHash) ||
        !candidate.Open(restored) || !RestoresOnlyMissingEntries(source, candidate) ||
        !artifacts.Open(artifactRoot, candidate.Manifest)) { return {}; }
    const auto request = L"{\"schema\":\"kn.image_followup_request.v1\",\"operation\":\"replay_restored_sweep\""
        L",\"policy\":" + Quote(investigation.String(L"policy")) + L",\"manifest_sha256\":" + Quote(package.ManifestSha256) +
        L",\"facts_sha256\":" + Quote(package.FactsSha256) + L",\"investigation_sha256\":" + Quote(reportHash) +
        L",\"proposal_sha256\":" + proposalHash + L",\"original_file_sha256\":" + Quote(source.Input.File.Sha256) +
        L",\"restored_file_sha256\":" + Quote(candidate.Input.File.Sha256) + L",\"inputs_sha256\":" + Quote(artifacts.Digest) +
        L",\"input_files\":" + N(artifacts.Inputs.size()) + L",\"input_bytes\":" + N(artifacts.Bytes) +
        L",\"restored_entries\":" + N(candidate.Manifest.Slices.size() - source.Manifest.Slices.size()) +
        L",\"observation\":" + step + L",\"max_sweep_replays\":2,\"live_reads\":false,\"transfer_authorized\":false}";
    const auto digest = DisclosureTextSha256(request);
    const auto intact = [&]()
    {
        return source.Input.Intact() && source.Input.File.PathNamesFile() &&
            candidate.Input.Intact() && candidate.Input.File.PathNamesFile() && artifacts.Intact();
    };
    if (digest.empty() || (approval && *approval != digest)) { return {}; }
    const auto binding = L",\"review_sha256\":" + Quote(digest) + L",\"request\":" + request;
    if (!approval)
    {
        if (!intact()) { return {}; }
        return L"{\"schema\":\"kn.image_followup_review.v1\"" + binding + L",\"replayed\":false}";
    }

    // The same closed set of leased files serves both replays. Use the
    // restored projection on its own, never add counts across snapshots.
    MinimizedImageFacts prior, observed;
    std::wstring priorProof, observedProof;
    if (!source.Replay(artifacts.Paths, package.Id, prior, priorProof, false) ||
        priorProof != manifest.String(L"replay_proof_sha256") || MinimizedImageFactsJson(prior) != package.Facts ||
        !candidate.Replay(artifacts.Paths, package.Id, observed, observedProof, true) ||
        observed.Extent != prior.Extent || observed.Unobserved || observed.Compared < prior.Compared ||
        observed.Excluded < prior.Excluded || observed.Unreadable < prior.Unreadable ||
        observed.Changed < prior.Changed || !intact()) { return {}; }
    const auto result = ImageFollowupUpdate(observed, digest, observedProof, followup);
    if (result.empty()) { return {}; }
    if (followup) { followup->Investigation = report; }
    return L"{\"schema\":\"kn.image_followup_receipt.v1\"" + binding +
        L",\"original_proof_sha256\":" + Quote(priorProof) + L",\"restored_proof_sha256\":" + Quote(observedProof) +
        L",\"result\":" + result + L",\"stop_reason\":\"restored_sweep_replayed\",\"scope\":\"temporal_sweep\""
        L",\"atomic_snapshot\":false,\"execution_observed\":false,\"collector_authenticated\":false,"
        L"\"journal_membership_checked\":false,\"package_modified\":false}";
}
