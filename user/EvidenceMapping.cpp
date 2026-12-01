#include "EvidenceMapping.h"
#include "EvidenceBundle.h"
#include "BoundedObservationJson.h"
#include "EvidenceTimeReceipt.h"
#include "KmonHuntingJson.h"
#include "SnapshotBootReceipt.h"

namespace
{
    constexpr uint64_t PageBytes = 4096;

    bool SameAssertions(const ObservationIdentity& a, const ObservationIdentity& b)
    {
        return a.SameCanonicalKey(b) && a.Eprocess == b.Eprocess &&
            a.SessionKnown == b.SessionKnown && (!a.SessionKnown || a.SessionId == b.SessionId);
    }

    std::wstring Facts(const EvidenceBundle& bundle, size_t* pageSpanIndex = nullptr)
    {
        using bounded_observation_json::N;
        const auto& origin = bundle.Origin;
        const auto& r = bundle.Receipt.Reference;
        const auto& c = r.Context;
        const uint64_t base = r.Address & ~(PageBytes - 1);
        if (!origin.Valid() || !ObservationMapping::CatalogId(origin.CollectorScope) ||
            !ObservationMapping::CatalogId(origin.CaptureId) || !ObservationMapping::CatalogId(origin.LocalBootId) ||
            origin.LocalBootId != c.Identity.BootId || !c.Identity.HasCanonicalKey() ||
            (bundle.Acquisition != L"local_user_reader" && bundle.Acquisition != L"local_kernel_reader" &&
                bundle.Acquisition != L"local_mixed_reader") || (bundle.Acquisition != L"local_user_reader" && !origin.NativeEpoch) ||
            !bundle.ReferenceConsistent || !c.MappingGeneration || !c.Timestamp || !c.MonotonicMs ||
            !bundle.CaptureStartedMs || c.MonotonicMs < bundle.CaptureStartedMs || c.MonotonicMs > bundle.CaptureEndedMs ||
            !r.PageComparable || !KmonHuntHash(r.PageSha256) || !c.AddressSpace.Range(base, PageBytes, c.Identity.ProcessId == 0))
            { return {}; }
        const EvidenceSpan* page = nullptr;
        for (const auto& span : bundle.Spans)
        {
            if (span.Role != L"target_page") { continue; }
            if (page || span.Address != base || span.RequestedBytes != PageBytes || span.State != L"valid" ||
                span.Bytes.size() != PageBytes) { return {}; }
            page = &span;
        }
        std::vector<uint8_t> agreed;
        if (!page || !EvidenceRead(bundle, base, PageBytes, &agreed) || !KmonComparablePage(agreed) ||
            ContentHash::Bytes(agreed) != r.PageSha256) { return {}; }
        if (pageSpanIndex) { *pageSpanIndex = static_cast<size_t>(page - bundle.Spans.data()); }
        return L"{\"operation\":\"executable_catalog_page_assignment\",\"catalog_scope\":" + mcpjson::Quote(origin.CollectorScope) +
            L",\"capture_id\":" + mcpjson::Quote(origin.CaptureId) + L",\"native_epoch\":" + N(origin.NativeEpoch) +
            L",\"acquisition\":" + mcpjson::Quote(bundle.Acquisition) + L",\"generation\":" + N(c.MappingGeneration) +
            L",\"range_base\":" + N(base) + L",\"range_size\":" + N(PageBytes) + L",\"reference_address\":" + N(r.Address) +
            L",\"observed_tick\":" + N(c.MonotonicMs) + L",\"observed_filetime\":" + N(c.Timestamp) +
            L",\"capture_begin_tick\":" + N(bundle.CaptureStartedMs) + L",\"capture_end_tick\":" + N(bundle.CaptureEndedMs) +
            L",\"page_sha256\":" + mcpjson::Quote(r.PageSha256) + L"}";
    }

    std::wstring Statement(const std::wstring& facts, const std::wstring& hash)
    {
        return L"{\"assignment\":" + facts + L",\"original_bytes_sha256\":" + mcpjson::Quote(hash) + L"}";
    }

    std::wstring Envelope(const std::wstring& statement, const std::wstring& protection)
    {
        return L"{\"schema\":\"kn.evidence_mapping.v1\",\"statement\":" + statement +
            L",\"local_protection\":" + mcpjson::Quote(protection) + L"}";
    }

    std::string ProtectedMessage(const std::wstring& statement)
    {
        return "kn.evidence_mapping.v1:" + mcpjson::WideToUtf8(statement);
    }
}

CapturedCatalogPage CaptureCatalogPage(const ExecutableRegionRecord& record, const std::wstring& captureId, uint64_t address)
{
    const auto& page = record.Latest;
    const auto& c = page.Context;
    if (!record.Active || !record.Generation || c.MappingGeneration != record.Generation || !c.Mapping.AssignedPage(address) ||
        !ObservationMapping::CatalogId(captureId) || !page.Executable || page.ContentBytes != PageBytes ||
        !KmonHuntHash(page.ContentSha256) || page.Range.Address != (address & ~(PageBytes - 1)) || page.Range.Size != PageBytes ||
        c.Mapping.Range.Address != page.Range.Address) { return {}; }
    try { return {page, captureId, address}; }
    catch (const std::bad_alloc&) { return {}; }
}

IssuedEvidenceMapping IssueEvidenceMapping(const CapturedCatalogPage& sample, const EvidenceBundle& bundle)
{
    const auto& r = bundle.Receipt.Reference;
    const auto& c = r.Context;
    const auto& observed = sample.Page.Context;
    if (sample.CaptureId.empty() || sample.CaptureId != bundle.Origin.CaptureId || sample.Address != r.Address ||
        observed.Mapping.Catalog != bundle.Origin.CollectorScope || c.Mapping.Catalog != observed.Mapping.Catalog ||
        c.Mapping.Range.Address != observed.Mapping.Range.Address || c.Mapping.Range.Size != observed.Mapping.Range.Size ||
        !SameAssertions(observed.Identity, c.Identity) || !SameAddressContract(observed.AddressSpace, c.AddressSpace) ||
        observed.MappingGeneration != c.MappingGeneration || observed.Timestamp != c.Timestamp || observed.MonotonicMs != c.MonotonicMs ||
        observed.Source != c.Source || observed.Ownership != c.Ownership || observed.PfnKnown != c.PfnKnown ||
        (c.PfnKnown && observed.Pfn != c.Pfn) || sample.Page.ContentSha256 != r.PageSha256 || bundle.Receipt.Disposition.empty())
        { return {}; }
    try
    {
        auto facts = Facts(bundle);
        if (!facts.empty()) { return {std::move(facts), KmonHuntReceiptJson(bundle.Receipt)}; }
    }
    catch (const std::bad_alloc&) {} // Optional receipt allocation must not discard the original capture.
    return {};
}

std::wstring EvidenceMappingPath(const std::wstring& directory, const std::wstring& bundlePath)
{
    return (std::filesystem::path(directory) / (std::filesystem::path(bundlePath).filename().wstring() + L".knmapping")).wstring();
}

const wchar_t* SaveEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, const IssuedEvidenceMapping& issued, size_t budget, size_t& written)
{
    written = 0;
    if (issued.Facts.empty() || issued.ReceiptJson != KmonHuntReceiptJson(bundle.Receipt) || issued.Facts != Facts(bundle))
        { return L"no_matching_catalog_sample"; }
    if (!budget) { return L"receipt_budget_exhausted"; }
    if (!KmonHuntHash(originalHash)) { return L"original_hash_unavailable"; }
    const auto statement = Statement(issued.Facts, originalHash);
    const auto protection = ProtectLocalStatement(ProtectedMessage(statement));
    if (protection.empty()) { return L"local_protection_unavailable"; }
    if (directory.empty()) { return L"receipt_write_failed"; }
    return evidence_time_receipt::Write(EvidenceMappingPath(directory, bundlePath), Envelope(statement, protection), budget, written);
}

EvidenceMappingReceipt ReadEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle)
{
    EvidenceMappingReceipt result;
    std::wstring json, raw, facts, protection, hash;
    size_t bytes = 0;
    if (directory.empty() || !evidence_time_receipt::Read(EvidenceMappingPath(directory, bundlePath), json, bytes, result.ReceiptSha256))
        { return result; }
    result.Status = L"invalid_receipt";
    if (bytes != json.size() || !KmonHuntHash(result.ReceiptSha256) || !mcpjson::FindRawValue(json, L"statement", &raw) ||
        !mcpjson::GetString(json, L"local_protection", &protection) || protection.empty() || protection.size() > 8192 ||
        !mcpjson::FindRawValue(raw, L"assignment", &facts) || !mcpjson::GetString(raw, L"original_bytes_sha256", &hash) ||
        !KmonHuntHash(hash) || raw != Statement(facts, hash) || json != Envelope(raw, protection)) { return result; }
    if (!VerifyLocalStatement(ProtectedMessage(raw), protection)) { result.Status = L"local_protection_unverified"; return result; }
    if (hash != originalHash) { result.Status = L"original_bytes_mismatch"; return result; }
    size_t pageSpanIndex = SIZE_MAX;
    if (facts != Facts(bundle, &pageSpanIndex) || pageSpanIndex == SIZE_MAX)
        { result.Status = L"mapping_fields_mismatch"; return result; }
    result.Status = L"bound";
    result.Statement = std::move(raw);
    result.PageSpanIndex = pageSpanIndex;
    return result;
}

bool CatalogAssignmentsConflict(const EvidenceBundle& a, const EvidenceBundle& b)
{
    const auto& x = a.Receipt.Reference;
    const auto& y = b.Receipt.Reference;
    return (x.Address / PageBytes != y.Address / PageBytes) || !x.Context.Identity.CompatibleWith(y.Context.Identity) ||
        (x.Context.PfnKnown && y.Context.PfnKnown && x.Context.Pfn != y.Context.Pfn);
}

const wchar_t* CompareEvidenceMappings(const EvidenceBundle& a, const EvidenceMappingReceipt& left,
    const EvidenceBundle& b, const EvidenceMappingReceipt& right, bool* comparableRange)
{
    if (comparableRange) { *comparableRange = false; }
    if (left.Statement.empty() || right.Statement.empty()) { return L"unestablished"; }
    if (left.KeyConflict || right.KeyConflict) { return L"conflicting_catalog_records"; }
    if (a.Origin.CollectorScope != b.Origin.CollectorScope) { return L"different_catalogs"; }
    const auto& x = a.Receipt.Reference;
    const auto& y = b.Receipt.Reference;
    if (a.CollectionId != b.CollectionId || a.Origin.NativeEpoch != b.Origin.NativeEpoch ||
        a.Origin.LocalBootId != b.Origin.LocalBootId) { return L"different_source_context"; }
    if (!SameAssertions(x.Context.Identity, y.Context.Identity)) { return L"process_assertions_differ"; }
    if (x.Context.AddressSpace.LegacyAssumed || y.Context.AddressSpace.LegacyAssumed ||
        !SameAddressContract(x.Context.AddressSpace, y.Context.AddressSpace)) { return L"address_contract_unconfirmed"; }
    if (x.Address / PageBytes != y.Address / PageBytes) { return L"different_ranges"; }
    if (a.Receipt.Disposition == L"identity_conflict" || b.Receipt.Disposition == L"identity_conflict" ||
        a.Receipt.Disposition == L"prior_process_instance" || b.Receipt.Disposition == L"prior_process_instance" ||
        a.Receipt.Disposition == L"future_event" || b.Receipt.Disposition == L"future_event") { return L"unestablished"; }
    if (comparableRange) { *comparableRange = true; }
    return x.Context.MappingGeneration == y.Context.MappingGeneration ? L"same_observed_generation" : L"different_observed_generations";
}
