#include "EvidenceMapping.h"
#include "EvidenceBundle.h"
#include "BoundedObservationJson.h"
#include "EvidenceTimeReceipt.h"
#include "KmonHuntingJson.h"
#include "ProcessHandleObservation.h"
#include "ProcessImageSourceReceipt.h"
#include "SnapshotBootReceipt.h"
#include "SymbolArtifactCache.h"

namespace
{
    constexpr uint64_t PageBytes = 4096;
    constexpr auto MappingSchema = L"kn.evidence_mapping.v1";
    constexpr auto AllocationSchema = L"kn.evidence_allocation.v1";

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

    std::wstring Envelope(const std::wstring& statement, const std::wstring& protection, const wchar_t* schema = MappingSchema)
    {
        return L"{\"schema\":" + mcpjson::Quote(schema) + L",\"statement\":" + statement +
            L",\"local_protection\":" + mcpjson::Quote(protection) + L"}";
    }

    std::string ProtectedMessage(const std::wstring& statement, const wchar_t* schema = MappingSchema)
    {
        return mcpjson::WideToUtf8(std::wstring(schema) + L":" + statement);
    }

    bool MatchesPage(const CatalogAllocationSample& s, const ObservationContext& c, uint64_t page)
    {
        if (!s.ProcessId || s.ProcessId != c.Identity.ProcessId || !s.ProcessCreated || s.ProcessCreated != c.Identity.CreateTime ||
            !c.Identity.HasCanonicalKey() || !s.BeginMs || s.EndMs < s.BeginMs) { return false; }
        if (s.QueryAddress != page || page % PageBytes || !c.AddressSpace.UserRange(page, PageBytes) ||
            s.RegionBase % PageBytes || s.RegionBytes % PageBytes || s.RegionBytes < PageBytes ||
            !c.AddressSpace.UserRange(s.RegionBase, s.RegionBytes) || s.RegionBase > s.QueryAddress ||
            s.QueryAddress - s.RegionBase > s.RegionBytes - PageBytes) { return false; }
        // The reference and this query can straddle a release or remap.
        if (s.State == MEM_FREE) { return s.AllocationBase == 0; }
        return (s.State == MEM_COMMIT || s.State == MEM_RESERVE) && s.AllocationBase && s.AllocationBase % PageBytes == 0 &&
            s.AllocationBase <= s.RegionBase && c.AddressSpace.UserRange(s.AllocationBase, PageBytes);
    }

    bool MatchesAllocation(const CatalogAllocationSample& s, const EvidenceBundle& bundle)
    {
        const auto& r = bundle.Receipt.Reference;
        return s.BeginMs >= bundle.CaptureStartedMs && s.EndMs <= bundle.CaptureEndedMs &&
            MatchesPage(s, r.Context, r.Address & ~(PageBytes - 1));
    }

    uint64_t ReferenceBase(const ObservationContext& reference, uint64_t page)
    {
        const auto base = reference.AllocationBase;
        return base && base <= page && base % PageBytes == 0 && page % PageBytes == 0 &&
            reference.AddressSpace.UserRange(base, PageBytes) && reference.AddressSpace.UserRange(page, PageBytes) ? base : 0;
    }

    std::wstring AllocationStatement(const CatalogAllocationSample& s, const std::wstring& mappingHash, const std::wstring& originalHash)
    {
        using bounded_observation_json::N;
        return L"{\"method\":\"VirtualQueryEx\",\"clock\":\"GetTickCount64\",\"process_id\":" + N(s.ProcessId) +
            L",\"process_create_time\":" + N(s.ProcessCreated) + L",\"query_address\":" + N(s.QueryAddress) +
            L",\"region_base\":" + N(s.RegionBase) + L",\"region_bytes\":" + N(s.RegionBytes) + L",\"state\":" + N(s.State) +
            L",\"allocation_base\":" + (s.State == MEM_FREE ? L"null" : N(s.AllocationBase)) +
            L",\"begin_tick\":" + N(s.BeginMs) + L",\"end_tick\":" + N(s.EndMs) +
            L",\"mapping_receipt_sha256\":" + mcpjson::Quote(mappingHash) + L",\"original_bytes_sha256\":" + mcpjson::Quote(originalHash) + L"}";
    }

    bool ParseAllocation(const std::wstring& raw, CatalogAllocationSample& s, std::wstring& mappingHash, std::wstring& originalHash)
    {
        using bounded_observation_json::Number;
        return Number(raw, L"process_id", &s.ProcessId) && Number(raw, L"process_create_time", &s.ProcessCreated) &&
            Number(raw, L"query_address", &s.QueryAddress) && Number(raw, L"region_base", &s.RegionBase) &&
            Number(raw, L"region_bytes", &s.RegionBytes) && Number(raw, L"state", &s.State) &&
            (s.State == MEM_FREE || Number(raw, L"allocation_base", &s.AllocationBase)) &&
            Number(raw, L"begin_tick", &s.BeginMs) && Number(raw, L"end_tick", &s.EndMs) &&
            mcpjson::GetString(raw, L"mapping_receipt_sha256", &mappingHash) && KmonHuntHash(mappingHash) &&
            mcpjson::GetString(raw, L"original_bytes_sha256", &originalHash) && KmonHuntHash(originalHash) &&
            raw == AllocationStatement(s, mappingHash, originalHash);
    }
}

CatalogAllocationSample CaptureCatalogAllocation(HANDLE process, uint64_t address, const MEMORY_BASIC_INFORMATION& region,
    uint64_t beginMs, uint64_t endMs)
{
    const auto identity = ReadProcessHandleIdentity(process);
    return {identity.Pid, region.State, identity.Created, address, reinterpret_cast<uint64_t>(region.BaseAddress),
        region.RegionSize, region.State == MEM_FREE ? 0 : reinterpret_cast<uint64_t>(region.AllocationBase), beginMs, endMs};
}

uint64_t CatalogAllocationSample::AllocationBaseForRead(const ObservationContext& reference, uint64_t page) const
{
    // A later reservation can have another base even at exactly the same address.
    if (const auto earlier = ReferenceBase(reference, page)) { return earlier; }
    return State == MEM_COMMIT && MatchesPage(*this, reference, page) ? AllocationBase : 0;
}

CapturedCatalogPage FinishCatalogPageRead(ExecutableRegionCatalog& catalog, const ExecutableRegionObservation& read,
    uint64_t generation, const std::wstring& captureId, uint64_t address, const CatalogAllocationSample& allocation)
{
    CapturedCatalogPage captured;
    const auto entry = catalog.Snapshot().find(generation);
    if (entry != catalog.Snapshot().end())
    {
        captured = CaptureCatalogPage(entry->second, captureId, address, allocation);
    }
    // The analysis thread has finished assigning the earlier bytes. The later
    // native result applies even when those bytes have no publishable receipt.
    if (!read.Executable || read.Range.Size != PageBytes || !read.Range.Contains(address) || !read.Context.MonotonicMs ||
        read.Context.MonotonicMs > allocation.BeginMs || !MatchesPage(allocation, read.Context, read.Range.Address)) { return captured; }
    if (allocation.State == MEM_FREE || allocation.State == MEM_RESERVE)
    {
        catalog.RetireRange(read.Context.Identity, {allocation.RegionBase, allocation.RegionBytes}, allocation.EndMs);
    }
    else if (const auto earlier = ReferenceBase(read.Context, read.Range.Address); earlier && earlier != allocation.AllocationBase)
    {
        // Only the page just read supplied this earlier assignment.
        catalog.RetireRange(read.Context.Identity, read.Range, allocation.EndMs);
    }
    return captured;
}

CapturedCatalogPage CaptureCatalogPage(const ExecutableRegionRecord& record, const std::wstring& captureId, uint64_t address,
    const CatalogAllocationSample& allocation)
{
    const auto& page = record.Latest;
    const auto& c = page.Context;
    if (!record.Active || !record.Generation || c.MappingGeneration != record.Generation || !c.Mapping.AssignedPage(address) ||
        !ObservationMapping::CatalogId(captureId) || !page.Executable || page.ContentBytes != PageBytes ||
        !KmonHuntHash(page.ContentSha256) || page.Range.Address != (address & ~(PageBytes - 1)) || page.Range.Size != PageBytes ||
        c.Mapping.Range.Address != page.Range.Address) { return {}; }
    try { return {page, captureId, address, allocation}; }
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
        if (!facts.empty())
        {
            IssuedEvidenceMapping issued{std::move(facts), KmonHuntReceiptJson(bundle.Receipt), {}};
            if (MatchesAllocation(sample.Allocation, bundle) &&
                observed.AllocationBase == sample.Allocation.AllocationBaseForRead(c, sample.Page.Range.Address))
                { issued.Allocation = sample.Allocation; }
            return issued;
        }
    }
    catch (const std::bad_alloc&) {} // Optional receipt allocation must not discard the original capture.
    return {};
}

std::wstring EvidenceMappingPath(const std::wstring& directory, const std::wstring& bundlePath)
{
    return (std::filesystem::path(directory) / (std::filesystem::path(bundlePath).filename().wstring() + L".knmapping")).wstring();
}

std::wstring EvidenceAllocationPath(const std::wstring& directory, const std::wstring& bundlePath)
{
    return (std::filesystem::path(directory) / (std::filesystem::path(bundlePath).filename().wstring() + L".knallocation")).wstring();
}

const wchar_t* SaveEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, const IssuedEvidenceMapping& issued, size_t budget, size_t& written,
    AllocationPublication* allocation)
{
    written = 0;
    if (allocation) { allocation->Bytes = 0; allocation->Status = L"mapping_receipt_unavailable"; }
    if (issued.Facts.empty() || issued.ReceiptJson != KmonHuntReceiptJson(bundle.Receipt) || issued.Facts != Facts(bundle))
        { return L"no_matching_catalog_sample"; }
    if (!budget) { return L"receipt_budget_exhausted"; }
    if (!KmonHuntHash(originalHash)) { return L"original_hash_unavailable"; }
    const auto statement = Statement(issued.Facts, originalHash);
    const auto protection = ProtectLocalStatement(ProtectedMessage(statement));
    if (protection.empty()) { return L"local_protection_unavailable"; }
    if (directory.empty()) { return L"receipt_write_failed"; }
    ObservationFilePublication parent;
    const bool hasSample = allocation && MatchesAllocation(issued.Allocation, bundle);
    const auto status = evidence_time_receipt::Write(EvidenceMappingPath(directory, bundlePath), Envelope(statement, protection),
        budget, written, hasSample ? &parent : nullptr);
    if (!written || !allocation) { return status; }
    if (!hasSample) { allocation->Status = L"no_matching_allocation_query"; return status; }
    if (!allocation->Budget) { allocation->Status = L"receipt_budget_exhausted"; return status; }
    if (!KmonHuntHash(parent.BytesSha256)) { allocation->Status = L"mapping_hash_unavailable"; return status; }
    try
    {
        const auto raw = AllocationStatement(issued.Allocation, parent.BytesSha256, originalHash);
        const auto seal = ProtectLocalStatement(ProtectedMessage(raw, AllocationSchema));
        if (seal.empty()) { allocation->Status = L"local_protection_unavailable"; return status; }
        allocation->Status = evidence_time_receipt::Write(EvidenceAllocationPath(directory, bundlePath), Envelope(raw, seal, AllocationSchema),
            allocation->Budget, allocation->Bytes);
    }
    catch (const std::exception&) { allocation->Status = L"receipt_write_failed"; }
    return status;
}

EvidenceMappingReceipt ReadEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle)
{
    return ReadEvidenceMapping(directory, bundlePath, originalHash, bundle, nullptr);
}

EvidenceMappingReceipt ReadEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, SnapshotFileRead* observation)
{
    EvidenceMappingReceipt result;
    std::wstring json, raw, facts, protection, hash;
    size_t bytes = 0;
    if (directory.empty() || !evidence_time_receipt::Read(EvidenceMappingPath(directory, bundlePath), json, bytes, result.ReceiptSha256, observation))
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

EvidenceAllocationReceipt ReadEvidenceAllocation(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, const EvidenceMappingReceipt& mapping)
{
    return ReadEvidenceAllocation(directory, bundlePath, originalHash, bundle, mapping, nullptr);
}

EvidenceAllocationReceipt ReadEvidenceAllocation(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, const EvidenceMappingReceipt& mapping, SnapshotFileRead* observation)
{
    EvidenceAllocationReceipt result;
    std::wstring json, raw, seal, mappingHash, recordedHash;
    size_t bytes = 0;
    if (directory.empty() || !evidence_time_receipt::Read(EvidenceAllocationPath(directory, bundlePath), json, bytes, result.ReceiptSha256, observation))
        { return result; }
    result.Status = L"invalid_receipt";
    CatalogAllocationSample sample;
    if (bytes != json.size() || !KmonHuntHash(result.ReceiptSha256) || !mcpjson::FindRawValue(json, L"statement", &raw) ||
        !mcpjson::GetString(json, L"local_protection", &seal) || seal.empty() || seal.size() > 8192 ||
        !ParseAllocation(raw, sample, mappingHash, recordedHash) || json != Envelope(raw, seal, AllocationSchema)) { return result; }
    if (!VerifyLocalStatement(ProtectedMessage(raw, AllocationSchema), seal)) { result.Status = L"local_protection_unverified"; return result; }
    if (recordedHash != originalHash) { result.Status = L"original_bytes_mismatch"; return result; }
    if (mapping.Statement.empty()) { result.Status = L"mapping_receipt_unverified"; return result; }
    if (mappingHash != mapping.ReceiptSha256) { result.Status = L"mapping_receipt_bytes_mismatch"; return result; }
    if (!MatchesAllocation(sample, bundle)) { result.Status = L"allocation_fields_mismatch"; return result; }
    result.Status = L"bound";
    result.Statement = std::move(raw);
    result.Sample = sample;
    return result;
}

static std::wstring InputReadJson(const SnapshotFileRead& read, size_t limit, const std::wstring& sha)
{
    using bounded_observation_json::N;
    return L"{\"status\":" + mcpjson::Quote(read.Status) + L",\"limit_bytes\":" + N(limit) +
        L",\"file_bytes\":" + (read.FileBytes ? N(*read.FileBytes) : L"null") + L",\"bytes_read\":" + N(read.BytesRead) +
        L",\"win32_error\":" + (read.Win32Error ? N(read.Win32Error) : L"null") +
        L",\"bytes_sha256\":" + (sha.empty() ? L"null" : mcpjson::Quote(sha)) + L"}";
}

std::wstring KmonProcessImageContext(const KmonProcessQueryInput& input,
    const ReplayedProcessCreationImage& image, const std::wstring& reportSha256)
{
    using mcpjson::Quote;
    using bounded_observation_json::N;
    std::wstring bundleHash, query = L"null";
    EvidenceMappingReceipt mapping;
    EvidenceAllocationReceipt allocation;
    SnapshotFileRead bundleRead, mappingRead, allocationRead;
    const auto finish = [&](const wchar_t* status, const wchar_t* reason, const std::wstring& edge = L"null")
    {
        std::wstring reads;
        if (input.IncludeInputReads)
        {
            reads = L",\"input_reads\":{\"schema\":\"kn.kmon_query_input_reads.v1\",\"bundle\":" +
                InputReadJson(bundleRead, EvidenceBundleMaxJsonBytes, bundleHash) + L",\"mapping\":" +
                InputReadJson(mappingRead, evidence_time_receipt::MaximumBytes, mapping.ReceiptSha256) +
                L",\"allocation\":" + InputReadJson(allocationRead, evidence_time_receipt::MaximumBytes, allocation.ReceiptSha256) + L"}";
        }
        return L"{\"schema\":\"kn.kmon_process_image_context.v1\",\"status\":" + Quote(status) +
            L",\"reason\":" + Quote(reason) + L",\"bundle_sha256\":" + Quote(bundleHash) +
            L",\"mapping_status\":" + Quote(mapping.Status) + L",\"mapping_receipt_sha256\":" + Quote(mapping.ReceiptSha256) +
            L",\"allocation_status\":" + Quote(allocation.Status) + L",\"allocation_receipt_sha256\":" + Quote(allocation.ReceiptSha256) +
            L",\"query\":" + query + L",\"edge\":" + edge + L",\"page_backing_established\":false" + reads + L"}";
    };
    mapping.Status = allocation.Status = L"not_checked";
    try
    {
        EvidenceBundle bundle;
        std::filesystem::path path;
        symbol_artifacts::Directories parents;
        DWORD error = ERROR_SUCCESS;
        if (!symbol_artifacts::LocalRoot(input.Bundle, &path))
        {
            bundleRead.Fail(L"path_rejected");
            return finish(L"unfulfilled", L"bundle_unavailable_or_corrupt");
        }
        if (!parents.Pin(path.parent_path(), false, FILE_SHARE_READ | FILE_SHARE_WRITE, &error))
        {
            bundleRead.Fail(L"parent_unavailable", error);
            return finish(L"unfulfilled", L"bundle_unavailable_or_corrupt");
        }
        if (!LoadEvidenceBundle(path.wstring(), &bundle, nullptr, nullptr, EvidenceBundleMaxJsonBytes, nullptr,
            &bundleHash, nullptr, input.IncludeInputReads ? &bundleRead : nullptr))
            { return finish(L"unfulfilled", L"bundle_unavailable_or_corrupt"); }
        mapping = ReadEvidenceMapping(input.ReceiptDirectory, path.wstring(), bundleHash, bundle,
            input.IncludeInputReads ? &mappingRead : nullptr);
        if (mapping.Statement.empty()) { return finish(L"unfulfilled", L"mapping_receipt_unverified"); }
        allocation = ReadEvidenceAllocation(input.ReceiptDirectory, path.wstring(), bundleHash, bundle, mapping,
            input.IncludeInputReads ? &allocationRead : nullptr);
        if (allocation.Statement.empty()) { return finish(L"unfulfilled", L"allocation_receipt_unverified"); }

        // The allocation receipt identifies the process handle used in the native
        // query. The original's protected mapping receipt binds its local boot.
        const auto& process = bundle.Receipt.Reference.Context.Identity;
        const auto& sample = allocation.Sample;
        query = L"{\"boot_id\":" + Quote(bundle.Origin.LocalBootId) + L",\"pid\":" + N(sample.ProcessId) +
            L",\"creation_filetime\":" + N(sample.ProcessCreated) + L",\"state\":" + N(sample.State) + L"}";
        if (image.Node.empty()) { return finish(L"unfulfilled", L"creation_file_unverified"); }
        if (image.BootId.empty() || !IsRetainedProcessLifetime(process)) { return finish(L"unfulfilled", L"process_scope_incomplete"); }
        if (bundle.Origin.LocalBootId != image.BootId) { return finish(L"contradicted", L"boot_ids_differ"); }
        if (image.Pid != sample.ProcessId || image.Created != sample.ProcessCreated)
            { return finish(L"contradicted", L"process_generations_differ"); }
        const auto edge = L"{\"kind\":\"same_process_generation\",\"from\":" + Quote(L"allocation-query:" + allocation.ReceiptSha256) +
            L",\"to\":" + Quote(image.Node) + L",\"image_report_sha256\":" + Quote(reportSha256) +
            L",\"image_pointer\":\"/primary_image_file/statement\",\"allocation_pointer\":\"/statement\","
            L"\"bundle_boot_pointer\":\"/payload/origin/local_boot_id\"}";
        return finish(L"supported", L"same_local_process_generation", edge);
    }
    catch (const std::exception&) { return finish(L"unfulfilled", L"context_unavailable"); }
}

bool CatalogAssignmentsConflict(const EvidenceBundle& a, const EvidenceBundle& b)
{
    const auto& x = a.Receipt.Reference;
    const auto& y = b.Receipt.Reference;
    return (x.Address / PageBytes != y.Address / PageBytes) || !x.Context.Identity.CompatibleWith(y.Context.Identity) ||
        (x.Context.PfnKnown && y.Context.PfnKnown && x.Context.Pfn != y.Context.Pfn);
}

static const wchar_t* MappingComparisonIssue(const EvidenceBundle& a, const EvidenceMappingReceipt& left,
    const EvidenceBundle& b, const EvidenceMappingReceipt& right, bool requireSamePage)
{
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
    if (requireSamePage && x.Address / PageBytes != y.Address / PageBytes) { return L"different_ranges"; }
    if (a.Receipt.Disposition == L"identity_conflict" || b.Receipt.Disposition == L"identity_conflict" ||
        a.Receipt.Disposition == L"prior_process_instance" || b.Receipt.Disposition == L"prior_process_instance" ||
        a.Receipt.Disposition == L"future_event" || b.Receipt.Disposition == L"future_event") { return L"unestablished"; }
    return nullptr;
}

const wchar_t* CompareEvidenceMappings(const EvidenceBundle& a, const EvidenceMappingReceipt& left,
    const EvidenceBundle& b, const EvidenceMappingReceipt& right, bool* comparableRange)
{
    const auto issue = MappingComparisonIssue(a, left, b, right, true);
    if (comparableRange) { *comparableRange = issue == nullptr; }
    if (issue) { return issue; }
    return a.Receipt.Reference.Context.MappingGeneration == b.Receipt.Reference.Context.MappingGeneration ?
        L"same_observed_generation" : L"different_observed_generations";
}

bool AllocationQueryCoversEvidencePage(const EvidenceBundle& endpoint, const EvidenceMappingReceipt& page,
    const EvidenceBundle& intermediate, const EvidenceMappingReceipt& query)
{
    if (query.Allocation.Statement.empty() || MappingComparisonIssue(endpoint, page, intermediate, query, false)) { return false; }
    const auto& span = endpoint.Spans.at(page.PageSpanIndex);
    const auto& sample = query.Allocation.Sample;
    const ObservationRange region{sample.RegionBase, sample.RegionBytes};
    return region.Contains(span.Address) && span.RequestedBytes <= region.Size - (span.Address - region.Address);
}
