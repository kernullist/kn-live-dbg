#include "EvidenceDisclosure.h"
#include "BoundedObservationJson.h"
#include "OfflineModelProtocol.h"
#include "PendingIrpEvidence.h"
#include "SchemaArtifact.h"
#include <algorithm>
#include <map>
#include <set>

namespace
{
    using bounded_observation_json::IndexedObject;
    using mcpjson::Quote;
    constexpr wchar_t Policy[] = L"kn.disclosure_claim_policy.v1";

    using Hypothesis = DisclosureHypothesis;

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

    const wchar_t* Question(const std::wstring& name)
    {
        if (name == L"difference_in_compared_bytes") { return L"Did any compared byte differ?"; }
        if (name == L"recorded_extent_fully_compared") { return L"Was every byte of the recorded extent compared?"; }
        if (name == L"qualified_match_across_recorded_extent")
            { return L"Did the entire recorded extent match a qualified reference? One qualified difference rules out a match."; }
        if (name == L"supplied_inventory_marked_complete")
            { return L"Was the replay marked complete for the supplied thread inventory?"; }
        if (name == L"requests_retained") { return L"Was at least one IRP retained?"; }
        if (name == L"unstable_observations_recorded") { return L"Was any unstable observation recorded?"; }
        if (name == L"original_claims_omitted") { return L"Did the original report omit any claims?"; }
        if (name == L"contradiction_in_emitted_claims") { return L"Did the original report contradict any emitted claim?"; }
        return nullptr;
    }

    std::wstring FactPrefix(const EvidenceDisclosurePackage& package)
    {
        return L"kn.disclosure_fact.v1\n" + package.ManifestSha256 + L"\n" + package.FactsSha256 + L"\n";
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

    std::wstring Cite(const Hypothesis& hypothesis, const std::wstring& prefix, Evidence& evidence)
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
        return ids;
    }

    std::wstring EvidenceJson(const Evidence& evidence)
    {
        std::wstring pointers;
        for (const auto& [pointer, id] : evidence)
        {
            if (!pointers.empty()) { pointers += L","; }
            pointers += L"{\"id\":" + Quote(id) + L",\"pointer\":" + Quote(pointer) + L"}";
        }
        return L"[" + pointers + L"]";
    }

    std::wstring Strings(const std::vector<std::wstring>& items)
    {
        std::wstring result = L"[";
        for (const auto& item : items)
        {
            if (result.size() > 1) { result += L","; }
            result += Quote(item);
        }
        return result + L"]";
    }

    // A recommendation identifies a gap in the pinned facts. It cannot perform
    // a read, select a file, or establish that a different recording fills it.
    std::wstring NextObservation(const std::wstring& need, const std::vector<std::wstring>& claims,
        const Evidence& evidence, const MinimizedImageFacts* image)
    {
        std::vector<std::wstring> ids;
        const auto cite = [&](const wchar_t* field) { ids.push_back(evidence.at(field)); };
        std::wstring kind;
        if (!image)
        {
            if (need != L"original_claim_report") { return {}; }
            kind = L"capture_time_claim_report";
            cite(L"/recorded_claims");
        }
        else if (need == L"nonempty_recorded_extent")
        {
            kind = L"recorded_comparison_scope";
            cite(L"/extent_bytes");
        }
        else if (need == L"known_change_count_for_compared_bytes")
        {
            kind = image->Compared ? L"change_count" : L"nonempty_comparison";
            cite(L"/compared_bytes");
            cite(L"/changed_bytes");
        }
        else if (need == L"qualified_reference")
        {
            kind = L"reference_qualification";
            cite(L"/reference_qualified");
        }
        else if (need == L"comparison_of_remaining_extent")
        {
            // Select the largest gap by byte count, keeping all three witnesses.
            if (image->Unobserved >= image->Unreadable && image->Unobserved >= image->Excluded)
                { kind = L"unobserved_range_coverage"; }
            else if (image->Unreadable >= image->Excluded) { kind = L"unreadable_range_coverage"; }
            else { kind = L"excluded_range_scope"; }
            cite(L"/unobserved_bytes");
            cite(L"/unreadable_bytes");
            cite(L"/excluded_bytes");
        }
        else { return {}; }
        return L"{\"kind\":" + Quote(kind) + L",\"requirement\":" + Quote(need) +
            L",\"affected_claims\":" + Strings(claims) + L",\"evidence_ids\":" + Strings(ids) +
            L",\"authorization_required\":true,\"automatic_execution\":false}";
    }

    std::wstring InvestigationPlan(const EvidenceDisclosurePackage& package, const MinimizedImageFacts* image,
        const std::vector<Hypothesis>& hypotheses, const Evidence& evidence,
        const std::set<std::wstring>& submitted, bool verified)
    {
        const bool proposal = !submitted.empty();
        std::vector<std::wstring> selected, unresolved;
        std::map<std::wstring, std::vector<std::wstring>> needs;
        for (const auto& h : hypotheses)
        {
            if (proposal && !submitted.count(h.Name)) { continue; }
            selected.push_back(h.Name);
            if (h.Missing.empty()) { continue; }
            unresolved.push_back(h.Name);
            needs[h.Missing].push_back(h.Name);
        }

        // Group shared prerequisites. The fixed order breaks ties without
        // letting proposal order choose what the analyst sees first.
        auto best = needs.end();
        for (const auto key : {L"nonempty_recorded_extent", L"known_change_count_for_compared_bytes",
            L"qualified_reference", L"comparison_of_remaining_extent", L"original_claim_report"})
        {
            const auto candidate = needs.find(key);
            if (candidate != needs.end() && (best == needs.end() || candidate->second.size() > best->second.size()))
                { best = candidate; }
        }
        std::wstring next = L"null";
        if (!needs.empty())
        {
            if (best == needs.end()) { return {}; }
            next = NextObservation(best->first, best->second, evidence, image);
            if (next.empty()) { return {}; }
        }
        const auto stop = proposal ? (verified ? L"proposal_verified" : L"proposal_not_verified") :
            (unresolved.empty() ? L"all_claims_decided" : L"package_evidence_exhausted");
        return L"{\"schema\":\"kn.disclosure_investigation_plan.v1\",\"goal\":" +
            Quote(proposal ? L"check_submitted_claims" : L"evaluate_package_claims") +
            L",\"manifest_sha256\":" + Quote(package.ManifestSha256) + L",\"facts_sha256\":" + Quote(package.FactsSha256) +
            L",\"source_schema\":" + Quote(image ? L"kn.minimized_image_facts.v1" : L"kn.minimized_irp_facts.v1") +
            L",\"max_packages\":1,\"max_claims\":" + std::to_wstring(hypotheses.size()) +
            L",\"max_additional_observations\":0,\"max_suggestions\":1,\"selected_claims\":" + Strings(selected) +
            L",\"inconclusive_claims\":" + Strings(unresolved) + L",\"stop_reason\":" + Quote(stop) +
            L",\"next_observation\":" + next + L"}";
    }

    bool CheckRows(const IndexedObject& root,
        const std::vector<Hypothesis>& hypotheses, const Evidence& evidence, std::set<std::wstring>& seen,
        std::wstring& checks, bool& verified)
    {
        std::vector<std::wstring> rows;
        if (!ReadArray(root, L"claims", hypotheses.size(), rows)) { return false; }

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

    bool CheckProposal(const std::wstring& proposal, const EvidenceDisclosurePackage& package,
        const std::vector<Hypothesis>& hypotheses, const Evidence& evidence, std::set<std::wstring>& seen,
        std::wstring& checks, bool& verified)
    {
        IndexedObject root;
        return root.Parse(proposal) && root.Metadata({L"schema", L"policy", L"manifest_sha256", L"facts_sha256", L"claims"}) == L"{}" &&
            root.String(L"schema") == L"kn.disclosure_claim_proposal.v1" && root.String(L"policy") == Policy &&
            root.String(L"manifest_sha256") == package.ManifestSha256 && root.String(L"facts_sha256") == package.FactsSha256 &&
            CheckRows(root, hypotheses, evidence, seen, checks, verified);
    }
}

bool BuildDisclosureClaimOptions(const EvidenceDisclosurePackage& package, const std::wstring& name,
    DisclosureClaimOptions& options)
{
    options = {};
    const auto question = Question(name);
    if (!question || !package.Lease || package.Status != L"ready") { return false; }
    MinimizedImageFacts image;
    MinimizedIrpFacts irp;
    std::vector<Hypothesis> rows;
    if (ParseMinimizedImageFacts(package.Facts, &image)) { rows = ImageHypotheses(image); }
    else if (ParseMinimizedIrpFacts(package.Facts, &irp)) { rows = IrpHypotheses(irp); }
    const auto selected = std::find_if(rows.begin(), rows.end(), [&](const Hypothesis& row) { return row.Name == name; });
    if (selected == rows.end()) { return false; }

    Evidence evidence;
    const auto ids = Cite(*selected, FactPrefix(package), evidence);
    if (ids.empty()) { return false; }
    std::wstring prompt = L"Assess one historical claim.\n";
    prompt += question;
    prompt += L"\nUse all the listed facts. Null means unknown.\n";
    IndexedObject facts;
    if (!facts.Parse(package.Facts)) { return false; }
    // Only policy-owned pointers to counts, flags or missing reports are
    // admissible here. Never insert the source path or a computed verdict.
    for (const auto& pointer : selected->Pointers)
    {
        std::wstring value;
        const auto slash = pointer.find(L'/', 1);
        if (slash == std::wstring::npos)
        {
            if (!facts.Raw(pointer.c_str() + 1, &value)) { return false; }
        }
        else
        {
            std::wstring report;
            IndexedObject claims;
            if (pointer.substr(0, slash) != L"/recorded_claims" || !facts.Raw(L"recorded_claims", &report) ||
                !claims.Parse(report) || !claims.Raw(pointer.c_str() + slash + 1, &value)) { return false; }
        }
        if (value != L"true" && value != L"false" && value != L"null")
        {
            if (value.size() < 3 || value.front() != L'"' || value.back() != L'"' ||
                value.substr(1, value.size() - 2).find_first_not_of(L"0123456789") != std::wstring::npos) { return false; }
            value = value.substr(1, value.size() - 2);
        }
        prompt += pointer + L" = " + value + L"\n";
    }
    prompt += L"Answer with one letter.\nA. Yes, supported by these facts.\nB. No, refuted by these facts.\nC. Insufficient evidence.";
    const auto proposal = [&](const wchar_t* verdict)
    {
        return L"{\"schema\":\"kn.disclosure_claim_proposal.v1\",\"policy\":" + Quote(Policy) +
            L",\"manifest_sha256\":" + Quote(package.ManifestSha256) + L",\"facts_sha256\":" + Quote(package.FactsSha256) +
            L",\"claims\":[{\"claim\":" + Quote(name) + L",\"verdict\":" + Quote(verdict) + L",\"evidence_ids\":[" + ids + L"]}]}";
    };
    options = {std::move(prompt), EvidenceJson(evidence), proposal(L"supported"), proposal(L"refuted")};
    return true;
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
    const bool isImage = ParseMinimizedImageFacts(package.Facts, &image);
    if (isImage) { hypotheses = ImageHypotheses(image); }
    else if (ParseMinimizedIrpFacts(package.Facts, &irp)) { hypotheses = IrpHypotheses(irp); }
    else { return {}; }

    Evidence evidence;
    const auto prefix = FactPrefix(package);
    std::wstring judgments;
    for (const auto& hypothesis : hypotheses)
    {
        const auto ids = Cite(hypothesis, prefix, evidence);
        if (ids.empty()) { return {}; }
        if (!judgments.empty()) { judgments += L","; }
        judgments += L"{\"claim\":" + Quote(hypothesis.Name) + L",\"verdict\":" + Quote(hypothesis.Verdict) +
            L",\"evidence_ids\":[" + ids + L"],\"missing_evidence\":" +
            (hypothesis.Missing.empty() ? L"null" : Quote(hypothesis.Missing)) + L"}";
    }
    std::wstring checks, proposalHash;
    std::set<std::wstring> submitted;
    if (proposal)
    {
        proposalHash = DisclosureTextSha256(*proposal);
        if (proposalHash.empty() || !CheckProposal(*proposal, package, hypotheses, evidence, submitted, checks, *allVerified)) { return {}; }
    }
    const auto plan = InvestigationPlan(package, isImage ? &image : nullptr, hypotheses, evidence, submitted, *allVerified);
    if (plan.empty()) { return {}; }
    return L"{\"schema\":\"kn.disclosure_investigation.v1\",\"policy\":" + Quote(Policy) +
        L",\"manifest_sha256\":" + Quote(package.ManifestSha256) + L",\"facts_sha256\":" + Quote(package.FactsSha256) +
        L",\"plan\":" + plan + L",\"facts\":" + package.Facts + L",\"evidence\":" + EvidenceJson(evidence) + L",\"hypotheses\":[" + judgments +
        L"],\"proposal_sha256\":" + (proposal ? Quote(proposalHash) : L"null") + L",\"checks\":[" + checks +
        L"],\"all_verified\":" + (proposal ? bounded_observation_json::B(*allVerified) : L"null") + L"}";
}

std::wstring ImageFollowupUpdate(const MinimizedImageFacts& observed, const std::wstring& reviewHash,
    const std::wstring& proofHash, DisclosureFollowup* followup)
{
    using bounded_observation_json::B;
    using bounded_observation_json::N;
    if (observed.Scope != L"temporal_sweep" || !observed.ChangedKnown || MinimizedImageFactsJson(observed).empty())
        { return {}; }
    const auto rows = ImageHypotheses(observed);
    const auto match = std::find_if(rows.begin(), rows.end(), [](const Hypothesis& row)
        { return row.Name == L"qualified_match_across_recorded_extent"; });
    if (match == rows.end()) { return {}; }
    const auto prefix = L"kn.image_followup_fact.v1\n" + reviewHash + L"\n" + proofHash + L"\n";
    Evidence evidence;
    const auto ids = Cite(*match, prefix, evidence);
    if (ids.empty()) { return {}; }
    const auto observation = L"{\"extent_bytes\":" + N(observed.Extent) + L",\"compared_bytes\":" + N(observed.Compared) +
        L",\"excluded_bytes\":" + N(observed.Excluded) + L",\"unreadable_bytes\":" + N(observed.Unreadable) +
        L",\"unobserved_bytes\":" + N(observed.Unobserved) + L",\"changed_bytes\":" + N(observed.Changed) +
        L",\"reference_qualified\":" + B(observed.ReferenceQualified) + L"}";
    if (followup) { *followup = {L"", observation, prefix, {*match}}; }
    return L"{\"observation\":" + observation + L",\"evidence\":" + EvidenceJson(evidence) +
        L",\"updates\":[{\"claim\":" + Quote(match->Name) + L",\"previous_verdict\":\"inconclusive\",\"verdict\":" +
        Quote(match->Verdict) + L",\"evidence_ids\":[" + ids + L"],\"missing_evidence\":" +
        (match->Missing.empty() ? L"null" : Quote(match->Missing)) + L"}]}";
}

std::wstring FollowIrpDisclosure(const EvidenceDisclosurePackage& package, const std::wstring* proposal,
    SchemaArtifact& publication, SchemaArtifact* reference, const std::wstring* approval, DisclosureFollowup* followup)
{
    if (followup) { *followup = {}; }
    // Regenerate the selection from the leased package. A saved plan, receipt
    // or path written inside a manifest is never dispatched as an instruction.
    bool verified = false;
    const auto report = InvestigateDisclosure(package, proposal, &verified);
    IndexedObject manifest, investigation, plan, next;
    std::wstring rawPlan, step, proposalHash;
    std::vector<std::wstring> selected;
    if (report.empty() || !manifest.Parse(package.Manifest) || manifest.String(L"source_schema") != L"kn.irp_capture.v2" ||
        !investigation.Parse(report) || !investigation.Raw(L"proposal_sha256", &proposalHash) ||
        !investigation.Raw(L"plan", &rawPlan) || !plan.Parse(rawPlan) || !plan.Raw(L"next_observation", &step) ||
        !next.Parse(step) || next.String(L"kind") != L"capture_time_claim_report" ||
        !ReadArray(next, L"affected_claims", 2, selected)) { return {}; }
    const auto captureHash = manifest.String(L"original_capture_sha256");
    const auto reportHash = DisclosureTextSha256(report);
    if (reportHash.empty() || captureHash.empty() || publication.Sha256.empty() || (reference && reference->Sha256.empty()))
        { return {}; }
    const auto request = L"{\"schema\":\"kn.irp_followup_request.v1\",\"operation\":\"replay_original_claim_publication\""
        L",\"policy\":" + Quote(Policy) + L",\"manifest_sha256\":" + Quote(package.ManifestSha256) +
        L",\"facts_sha256\":" + Quote(package.FactsSha256) + L",\"investigation_sha256\":" + Quote(reportHash) +
        L",\"proposal_sha256\":" + proposalHash + L",\"original_capture_sha256\":" + Quote(captureHash) +
        L",\"publication_file_sha256\":" + Quote(publication.Sha256) +
        L",\"reference_file_sha256\":" + (reference ? Quote(reference->Sha256) : L"null") +
        L",\"observation\":" + step + L",\"max_replays\":1,\"live_reads\":false,\"transfer_authorized\":false}";
    const auto digest = DisclosureTextSha256(request);
    if (digest.empty()) { return {}; }
    const auto binding = L",\"review_sha256\":" + Quote(digest) + L",\"request\":" + request;
    if (!approval) { return L"{\"schema\":\"kn.irp_followup_review.v1\"" + binding + L",\"replayed\":false}"; }
    if (*approval != digest) { return {}; }

    PendingIrpPublicationWitness witness;
    const auto replay = ReplayPinnedIrpPublication(publication, reference, witness);
    if (!replay.SummaryMatched || replay.OriginalClaimStatus != L"reproduced" ||
        replay.OriginalCaptureSha256 != captureHash || replay.CaptureSha256 != publication.Sha256 ||
        witness.RawReplaySha256 != manifest.String(L"replay_proof_sha256")) { return {}; }

    // Independently require every previously projected field to match. The
    // report can only fill the absent counts, never revise the saved inventory.
    const auto projected = ProjectIrpDisclosure(replay, witness.RecordedReport, package.Id);
    MinimizedIrpFacts facts;
    if (!ParseMinimizedIrpFacts(projected, &facts) || !facts.Claims) { return {}; }
    const auto decisions = IrpHypotheses(facts);
    facts.Claims.reset();
    if (MinimizedIrpFactsJson(facts) != package.Facts) { return {}; }
    IndexedObject observed;
    std::wstring counts;
    const auto replayHash = DisclosureTextSha256(PendingIrpReplayJson(replay));
    if (replayHash.empty() || !observed.Parse(projected) || !observed.Raw(L"recorded_claims", &counts)) { return {}; }
    const auto prefix = L"kn.irp_followup_fact.v1\n" + digest + L"\n" + replay.RecordedClaimSha256 + L"\n";
    Evidence evidence;
    std::wstring updates;
    std::vector<Hypothesis> updated;
    for (const auto& name : selected)
    {
        const auto found = std::find_if(decisions.begin(), decisions.end(),
            [&](const Hypothesis& row) { return Quote(row.Name) == name; });
        if (found == decisions.end() || !found->Missing.empty()) { return {}; }
        const auto ids = Cite(*found, prefix, evidence);
        if (ids.empty()) { return {}; }
        if (followup) { updated.push_back(*found); }
        if (!updates.empty()) { updates += L","; }
        updates += L"{\"claim\":" + name + L",\"previous_verdict\":\"inconclusive\",\"verdict\":" +
            Quote(found->Verdict) + L",\"evidence_ids\":[" + ids + L"]}";
    }
    const auto observation = L"{\"recorded_claims\":" + counts + L"}";
    if (followup) { *followup = {report, observation, prefix, std::move(updated)}; }
    return L"{\"schema\":\"kn.irp_followup_receipt.v1\"" + binding +
        L",\"raw_replay_sha256\":" + Quote(witness.RawReplaySha256) + L",\"publication_sha256\":" +
        Quote(replay.ClaimPublicationSha256) + L",\"recorded_report_sha256\":" + Quote(replay.RecordedClaimSha256) +
        L",\"publication_replay_sha256\":" + Quote(replayHash) +
        L",\"observation\":" + observation + L",\"evidence\":" + EvidenceJson(evidence) +
        L",\"updates\":[" + updates + L"],\"stop_reason\":\"original_report_reproduced\""
        L",\"collector_authenticated\":false,\"journal_membership_checked\":false,\"package_modified\":false}";
}

std::wstring ResolveDisclosureFollowup(const DisclosureFollowup& followup, const std::wstring& approval,
    const std::wstring& receiptHash, const std::wstring* revision, bool& verified)
{
    using bounded_observation_json::B;
    verified = false;
    IndexedObject investigation;
    std::wstring originalHash;
    const auto investigationHash = DisclosureTextSha256(followup.Investigation);
    if (followup.Updates.empty() || followup.FactPrefix.empty() || followup.Observation.empty() ||
        investigationHash.empty() || !investigation.Parse(followup.Investigation) ||
        !investigation.Raw(L"proposal_sha256", &originalHash)) { return {}; }

    // Compare the prediction with the replay without crediting the earlier
    // submission for evidence it did not have when it was checked.
    std::map<std::wstring, std::wstring> predictions;
    if (originalHash != L"null")
    {
        std::vector<std::wstring> rows;
        if (!ReadArray(investigation, L"checks", 5, rows)) { return {}; }
        for (const auto& row : rows)
        {
            IndexedObject check;
            if (!check.Parse(row)) { return {}; }
            if (check.String(L"result") == L"verdict_not_established")
                { predictions.emplace(check.String(L"claim"), check.String(L"proposed_verdict")); }
        }
    }
    Evidence evidence;
    std::wstring updates;
    bool exhausted = false;
    for (const auto& claim : followup.Updates)
    {
        const auto ids = Cite(claim, followup.FactPrefix, evidence);
        if (ids.empty()) { return {}; }
        const bool unresolved = claim.Verdict == L"inconclusive";
        exhausted |= unresolved;
        std::wstring original = L"null";
        if (originalHash != L"null")
        {
            const auto found = predictions.find(claim.Name);
            if (found == predictions.end()) { return {}; }
            original = L"{\"proposed_verdict\":" + Quote(found->second) +
                L",\"result\":\"verdict_not_established\",\"agrees_with_update\":" +
                (unresolved ? L"null" : B(found->second == claim.Verdict)) + L"}";
        }
        if (!updates.empty()) { updates += L","; }
        updates += L"{\"claim\":" + Quote(claim.Name) + L",\"previous_verdict\":\"inconclusive\",\"original_check\":" +
            original + L",\"verdict\":" + Quote(claim.Verdict) + L",\"evidence_ids\":[" + ids + L"],\"missing_evidence\":" +
            (claim.Missing.empty() ? L"null" : Quote(claim.Missing)) + L"}";
    }

    std::wstring checks, revisionHash;
    if (revision)
    {
        IndexedObject root;
        std::set<std::wstring> seen;
        if (revision->size() > offline_model::MaxInputBytes || !root.Parse(*revision) ||
            root.Metadata({L"schema", L"policy", L"review_sha256", L"receipt_sha256", L"claims"}) != L"{}" ||
            root.String(L"schema") != L"kn.followup_claim_proposal.v1" || root.String(L"policy") != Policy ||
            root.String(L"review_sha256") != approval || root.String(L"receipt_sha256") != receiptHash ||
            !CheckRows(root, followup.Updates, evidence, seen, checks, verified)) { return {}; }
        revisionHash = DisclosureTextSha256(*revision);
        if (revisionHash.empty()) { return {}; }
    }
    return L"{\"schema\":\"kn.followup_resolution.v1\",\"policy\":" + Quote(Policy) +
        L",\"manifest_sha256\":" + Quote(investigation.String(L"manifest_sha256")) +
        L",\"facts_sha256\":" + Quote(investigation.String(L"facts_sha256")) +
        L",\"investigation_sha256\":" + Quote(investigationHash) + L",\"original_proposal_sha256\":" + originalHash +
        L",\"review_sha256\":" + Quote(approval) + L",\"receipt_sha256\":" + Quote(receiptHash) +
        L",\"receipt_verified\":true,\"observation\":" + followup.Observation + L",\"evidence\":" + EvidenceJson(evidence) +
        L",\"updates\":[" + updates + L"],\"stop_reason\":" + Quote(exhausted ? L"evidence_exhausted" : L"updated_claims_decided") +
        L",\"revision_sha256\":" + (revision ? Quote(revisionHash) : L"null") + L",\"checks\":[" + checks +
        L"],\"all_revisions_verified\":" + (revision ? B(verified) : L"null") + L"}";
}
