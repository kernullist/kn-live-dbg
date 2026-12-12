#include "EvidenceDisclosure.h"
#include "BoundedObservationJson.h"
#include "OfflineModelProtocol.h"
#include <algorithm>
#include <map>
#include <set>

namespace
{
    using bounded_observation_json::IndexedObject;
    using mcpjson::Quote;
    constexpr wchar_t Policy[] = L"kn.disclosure_claim_policy.v1";

    struct Hypothesis
    {
        std::wstring Name;
        std::wstring Verdict;
        std::vector<std::wstring> Pointers;
        std::wstring Missing;
    };

    std::vector<Hypothesis> ImageHypotheses(const MinimizedImageFacts& facts)
    {
        const bool measured = facts.Compared != 0 && facts.ChangedKnown;
        const bool covered = facts.Extent != 0 && facts.Compared == facts.Extent;
        const auto change = !measured ? L"inconclusive" : facts.Changed ? L"supported" : L"refuted";
        const auto coverage = !facts.Extent ? L"inconclusive" : covered ? L"supported" : L"refuted";

        // One qualified difference refutes a match even in a partial observation.
        // Zero differences can establish a match only over a fully compared extent.
        Hypothesis match{L"qualified_match_across_recorded_extent", L"inconclusive",
            {L"/extent_bytes", L"/compared_bytes", L"/changed_bytes", L"/reference_qualified"}, {}};
        if (!facts.ReferenceQualified) { match.Missing = L"qualified_reference"; }
        else if (!measured) { match.Missing = L"known_change_count_for_compared_bytes"; }
        else if (facts.Changed) { match.Verdict = L"refuted"; }
        else if (!covered) { match.Missing = L"comparison_of_remaining_extent"; }
        else { match.Verdict = L"supported"; }

        return {
            {L"difference_in_compared_bytes", change, {L"/compared_bytes", L"/changed_bytes"},
                measured ? L"" : L"known_change_count_for_compared_bytes"},
            {L"recorded_extent_fully_compared", coverage,
                {L"/extent_bytes", L"/compared_bytes", L"/excluded_bytes", L"/unreadable_bytes", L"/unobserved_bytes"},
                facts.Extent ? L"" : L"nonempty_recorded_extent"},
            std::move(match)
        };
    }

    std::vector<Hypothesis> IrpHypotheses(const MinimizedIrpFacts& facts)
    {
        std::vector<Hypothesis> rows{
            {L"supplied_inventory_marked_complete", facts.Complete ? L"supported" : L"refuted",
                {L"/supplied_threads", L"/threads_visited", L"/qualified_replay", L"/complete_for_supplied_inventory"}, {}},
            {L"requests_retained", facts.Requests ? L"supported" : L"refuted",
                {L"/irps_inspected", L"/requests_retained"}, {}},
            {L"unstable_observations_recorded", facts.Unstable ? L"supported" : L"refuted",
                {L"/unstable_observations"}, {}}
        };
        if (facts.Claims)
        {
            rows.push_back({L"original_claims_omitted", facts.Claims->Omitted ? L"supported" : L"refuted",
                {L"/recorded_claims/claims_possible", L"/recorded_claims/claims_emitted", L"/recorded_claims/claims_omitted"}, {}});
            rows.push_back({L"contradiction_in_emitted_claims", facts.Claims->Contradicted ? L"supported" : L"refuted",
                {L"/recorded_claims/claims_emitted", L"/recorded_claims/contradicted"}, {}});
        }
        else
        {
            for (const auto name : {L"original_claims_omitted", L"contradiction_in_emitted_claims"})
                { rows.push_back({name, L"inconclusive", {L"/recorded_claims"}, L"original_claim_report"}); }
        }
        return rows;
    }

    // IndexedObject has already validated the full JSON grammar and duplicate keys.
    // Proposals can come from pretty-printing JSON encoders.
    bool ReadArray(const IndexedObject& object, const wchar_t* key, size_t limit, std::vector<std::wstring>& rows)
    {
        std::wstring raw;
        if (!object.Raw(key, &raw) || raw.empty() || raw.front() != L'[') { return false; }
        size_t pos = 1;
        mcpjson::SkipWhitespace(raw, &pos);
        while (pos < raw.size() && raw[pos] != L']')
        {
            size_t end = 0;
            if (rows.size() == limit || !mcpjson::ScanValue(raw, pos, &end)) { return false; }
            rows.push_back(raw.substr(pos, end - pos));
            pos = end;
            mcpjson::SkipWhitespace(raw, &pos);
            if (pos < raw.size() && raw[pos] == L',')
            {
                ++pos;
                mcpjson::SkipWhitespace(raw, &pos);
            }
        }
        return !rows.empty() && pos + 1 == raw.size();
    }

    using Evidence = std::map<std::wstring, std::wstring>; // JSON pointer within facts -> package-bound ID

    bool CheckProposal(const std::wstring& proposal, const EvidenceDisclosurePackage& package,
        const std::vector<Hypothesis>& hypotheses, const Evidence& evidence, std::wstring& checks, bool& verified)
    {
        IndexedObject root;
        std::vector<std::wstring> rows;
        if (!root.Parse(proposal) || root.Metadata({L"schema", L"policy", L"manifest_sha256", L"facts_sha256", L"claims"}) != L"{}" ||
            root.String(L"schema") != L"kn.disclosure_claim_proposal.v1" || root.String(L"policy") != Policy ||
            root.String(L"manifest_sha256") != package.ManifestSha256 || root.String(L"facts_sha256") != package.FactsSha256 ||
            !ReadArray(root, L"claims", hypotheses.size(), rows)) { return false; }

        std::set<std::wstring> seen;
        bool accepted = true;
        for (const auto& row : rows)
        {
            IndexedObject claim;
            std::vector<std::wstring> citations;
            if (!claim.Parse(row) || claim.Metadata({L"claim", L"verdict", L"evidence_ids"}) != L"{}" ||
                !ReadArray(claim, L"evidence_ids", evidence.size(), citations)) { return false; }
            const auto name = claim.String(L"claim"), verdict = claim.String(L"verdict");
            const auto actual = std::find_if(hypotheses.begin(), hypotheses.end(),
                [&](const Hypothesis& h) { return h.Name == name; });
            if (actual == hypotheses.end() || !seen.insert(name).second ||
                (verdict != L"supported" && verdict != L"refuted")) { return false; }

            std::set<std::wstring> ids;
            std::wstring submitted;
            for (const auto& citation : citations)
            {
                if (citation.front() != L'"') { return false; }
                const auto id = mcpjson::Unescape(citation);
                if (id.size() != 64 || id.find_first_not_of(L"0123456789abcdef") != std::wstring::npos ||
                    !ids.insert(id).second) { return false; }
                if (!submitted.empty()) { submitted += L","; }
                submitted += Quote(id);
            }
            size_t matched = 0;
            for (const auto& pointer : actual->Pointers) { matched += ids.count(evidence.at(pointer)); }
            std::wstring result = L"verified";
            if (actual->Verdict != verdict) { result = L"verdict_not_established"; }
            else if (matched != ids.size()) { result = L"citation_outside_decisive_evidence"; }
            else if (matched != actual->Pointers.size()) { result = L"missing_required_witness"; }
            if (result != L"verified") { accepted = false; }
            if (!checks.empty()) { checks += L","; }
            checks += L"{\"claim\":" + Quote(name) + L",\"proposed_verdict\":" + Quote(verdict) +
                L",\"evidence_ids\":[" + submitted + L"],\"result\":" + Quote(result) + L"}";
        }
        verified = accepted;
        return true;
    }
}

std::wstring InvestigateDisclosure(const EvidenceDisclosurePackage& package, const std::wstring* proposal, bool* allVerified)
{
    if (!allVerified) { return {}; }
    *allVerified = false;
    if (!package.Lease || package.Status != L"ready" || (proposal && proposal->size() > offline_model::MaxInputBytes))
        { return {}; }
    MinimizedImageFacts image;
    MinimizedIrpFacts irp;
    std::vector<Hypothesis> hypotheses;
    if (ParseMinimizedImageFacts(package.Facts, &image)) { hypotheses = ImageHypotheses(image); }
    else if (ParseMinimizedIrpFacts(package.Facts, &irp)) { hypotheses = IrpHypotheses(irp); }
    else { return {}; }

    Evidence evidence;
    const auto prefix = L"kn.disclosure_fact.v1\n" + package.ManifestSha256 + L"\n" + package.FactsSha256 + L"\n";
    std::wstring judgments;
    for (const auto& hypothesis : hypotheses)
    {
        std::wstring ids;
        for (const auto& pointer : hypothesis.Pointers)
        {
            auto [entry, inserted] = evidence.try_emplace(pointer);
            if (inserted) { entry->second = DisclosureTextSha256(prefix + pointer); }
            if (entry->second.empty()) { return {}; }
            if (!ids.empty()) { ids += L","; }
            ids += Quote(entry->second);
        }
        if (!judgments.empty()) { judgments += L","; }
        judgments += L"{\"claim\":" + Quote(hypothesis.Name) + L",\"verdict\":" + Quote(hypothesis.Verdict) +
            L",\"evidence_ids\":[" + ids + L"],\"missing_evidence\":" +
            (hypothesis.Missing.empty() ? L"null" : Quote(hypothesis.Missing)) + L"}";
    }
    std::wstring pointers;
    for (const auto& [pointer, id] : evidence)
    {
        if (!pointers.empty()) { pointers += L","; }
        pointers += L"{\"id\":" + Quote(id) + L",\"pointer\":" + Quote(pointer) + L"}";
    }
    std::wstring checks, proposalHash;
    if (proposal)
    {
        proposalHash = DisclosureTextSha256(*proposal);
        if (proposalHash.empty() || !CheckProposal(*proposal, package, hypotheses, evidence, checks, *allVerified)) { return {}; }
    }
    return L"{\"schema\":\"kn.disclosure_investigation.v1\",\"policy\":" + Quote(Policy) +
        L",\"manifest_sha256\":" + Quote(package.ManifestSha256) + L",\"facts_sha256\":" + Quote(package.FactsSha256) +
        L",\"facts\":" + package.Facts + L",\"evidence\":[" + pointers + L"],\"hypotheses\":[" + judgments +
        L"],\"proposal_sha256\":" + (proposal ? Quote(proposalHash) : L"null") + L",\"checks\":[" + checks +
        L"],\"all_verified\":" + (proposal ? bounded_observation_json::B(*allVerified) : L"null") + L"}";
}
