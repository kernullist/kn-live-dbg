#include "TemporalFactStore.h"
#include "BoundedObservationJson.h"
#include "EvidenceTimeReceipt.h"
#include "KmonHuntingJson.h"
#include "ObservedByteDifferences.h"
#include <set>
#include <string_view>
#include <tuple>

using namespace bounded_observation_json;

namespace
{
    constexpr const wchar_t* Policy = L"kn.local_temporal_candidate.v1";
    constexpr const wchar_t* AllocationHistoryPolicy = L"kn.intervening_allocation.v1";
    constexpr const wchar_t* AllocationAssignmentPolicy = L"kn.allocation_read_assignment.v3";
    constexpr size_t MaximumBundles = 32;
    constexpr auto InputReadSchema = L"kn.temporal_input_reads.v1";

    std::wstring Hash(const std::wstring& value)
    {
        const auto bytes = mcpjson::WideToUtf8(value);
        ContentHash hash;
        return hash.Add(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()) ? hash.Finish() : L"";
    }
    bool Digest(const std::wstring& value)
    {
        return value.size() == 64 && value.find_first_not_of(L"0123456789abcdef") == std::wstring::npos;
    }
    std::wstring Raw(const std::wstring& value, const wchar_t* key)
    {
        std::wstring result;
        return mcpjson::FindRawValue(value, key, &result) ? result : L"null";
    }
    std::wstring Strings(const std::vector<std::wstring>& values)
    {
        std::wstring result = L"[";
        for (const auto& value : values)
        {
            if (result.size() > 1) { result += L","; }
            result += mcpjson::Quote(value);
        }
        return result + L"]";
    }
    struct Decision
    {
        std::wstring Status, Order = L"unestablished";
        std::vector<std::wstring> Missing, Conflicts;
        uint64_t Gap = 0;
        bool ClockQualified = false;
    };
    // Versioned rules evaluate the original observations pairwise. There is no
    // union-find merge: unknown optional assertions cannot bridge known ones.
    Decision Join(const EvidenceBundle& a, const EvidenceBundle& b, uint64_t maximumGap)
    {
        Decision d;
        const auto& x = a.Receipt.Reference.Context;
        const auto& y = b.Receipt.Reference.Context;
        const auto& i = x.Identity;
        const auto& j = y.Identity;
        if (a.Origin.Empty() || b.Origin.Empty()) { d.Missing.push_back(L"recorded_collector_binding"); }
        else
        {
            if (a.Origin.CollectorScope != b.Origin.CollectorScope || a.CollectionId != b.CollectionId)
            { d.Conflicts.push_back(L"different_collector_namespace"); }
            if (a.Origin.LocalBootId != b.Origin.LocalBootId) { d.Conflicts.push_back(L"different_local_target_boot"); }
            if (a.Origin.NativeEpoch != b.Origin.NativeEpoch) { d.Conflicts.push_back(L"source_connection_changed"); }
            d.ClockQualified = a.Origin.CollectorScope == b.Origin.CollectorScope && a.CollectionId == b.CollectionId &&
                a.Origin.LocalBootId == b.Origin.LocalBootId;
        }
        if (!i.SameCanonicalKey(j)) { d.Conflicts.push_back(L"different_target_process_generation"); }
        if (i.Eprocess != j.Eprocess)
        {
            if (i.Eprocess == 0 || j.Eprocess == 0) { d.Missing.push_back(L"matching_object_identity_assertions"); }
            else { d.Conflicts.push_back(L"conflicting_object_identity_assertions"); }
        }
        if (i.SessionKnown != j.SessionKnown) { d.Missing.push_back(L"matching_session_assertions"); }
        else if (i.SessionKnown && i.SessionId != j.SessionId) { d.Conflicts.push_back(L"conflicting_session_assertions"); }
        if (!SameAddressContract(x.AddressSpace, y.AddressSpace)) { d.Conflicts.push_back(L"different_address_contract"); }
        for (const auto* value : {&a, &b})
        {
            if (!value->ReferenceConsistent || value->Receipt.Disposition == L"identity_conflict" ||
                value->Receipt.Disposition == L"future_event" || value->Receipt.Disposition == L"prior_process_instance")
            { d.Missing.push_back(L"consistent_original_reference"); break; }
        }
        if (d.ClockQualified)
        {
            if (a.CaptureEndedMs < b.CaptureStartedMs)
            { d.Order = L"left_before_right"; d.Gap = b.CaptureStartedMs - a.CaptureEndedMs; }
            else if (b.CaptureEndedMs < a.CaptureStartedMs)
            { d.Order = L"right_before_left"; d.Gap = a.CaptureStartedMs - b.CaptureEndedMs; }
            else { d.Order = L"overlapping_recorded_intervals"; }
            if (d.Gap > maximumGap) { d.Conflicts.push_back(L"outside_requested_recorded_gap"); }
        }
        else { d.Missing.push_back(L"common_recorded_clock_namespace"); }
        d.Status = !d.Conflicts.empty() ? L"contradicted" : !d.Missing.empty() ? L"unfulfilled" : L"supported";
        return d;
    }
    std::wstring WitnessedOrder(const etl_profile::CaptureClockBracket& a, const etl_profile::CaptureClockBracket& b)
    {
        const auto loA = a.Before.Earliest(), hiA = a.After.Latest();
        const auto loB = b.Before.Earliest(), hiB = b.After.Latest();
        if (hiA >= loB && hiB >= loA)
            { return L"{\"order\":\"unresolved\",\"minimum_gap_qpc\":null,\"maximum_gap_qpc\":null}"; }
        const bool leftFirst = hiA < loB;
        return L"{\"order\":" + mcpjson::Quote(leftFirst ? L"left_before_right" : L"right_before_left") +
            L",\"minimum_gap_qpc\":" + N(leftFirst ? loB - hiA : loA - hiB) +
            L",\"maximum_gap_qpc\":" + N(leftFirst ? hiB - loA : hiA - loB) + L"}";
    }

    std::wstring DecisionJson(const std::wstring& queryDigest, const std::wstring& left, const std::wstring& right,
        const EvidenceBundle& a, const EvidenceBundle& b, const Decision& d, const std::wstring& clockOrder)
    {
        const auto& x = a.Receipt.Reference;
        const auto& y = b.Receipt.Reference;
        const auto id = L"relation:" + Hash(std::wstring(Policy) + L":" + queryDigest + L":" + left + L":" + right);
        if (id.size() != 73) { return {}; }
        return L"{\"id\":" + mcpjson::Quote(id) + L",\"left\":" + mcpjson::Quote(left) + L",\"right\":" + mcpjson::Quote(right) +
            L",\"kind\":\"temporal_candidate\",\"status\":" + mcpjson::Quote(d.Status) + L",\"policy\":" + mcpjson::Quote(Policy) +
            L",\"unfulfilled_requirements\":" + Strings(d.Missing) + L",\"contradictions\":" + Strings(d.Conflicts) +
            L",\"recorded_order\":" + mcpjson::Quote(d.Order) + L",\"recorded_gap_ms\":" + (d.ClockQualified ? N(d.Gap) : L"null") + clockOrder +
            L",\"similarity_only\":{\"same_address\":" + B(x.Address == y.Address) +
            L",\"same_mapping_generation_label\":" + B(x.Context.MappingGeneration != 0 && x.Context.MappingGeneration == y.Context.MappingGeneration) +
            L",\"same_pfn\":" + B(x.Context.PfnKnown && y.Context.PfnKnown && x.Context.Pfn == y.Context.Pfn) +
            L",\"same_recorded_page_hash\":" + B(!x.PageSha256.empty() && x.PageSha256 == y.PageSha256) +
            L"},\"mapping_lifetime_bound\":false,\"changed_between_established\":false,\"execution_established\":false,"
            L"\"write_established\":false,\"causality_established\":false,\"continuous_observation_established\":false,\"exact_wall_clock_gap_established\":false}";
    }
}

void TemporalFactStore::CheckCaptureConflicts()
{
    // A capture can produce several hop originals from one read session.
    // All verified parents for that key must agree on its clock and target.
    using CaptureKey = std::pair<std::wstring, std::wstring>;
    std::map<CaptureKey, std::vector<size_t>> captures;
    for (size_t i = 0; i < Rows.size(); ++i)
    {
        const auto& row = Rows[i];
        if (!row.Mapping.Statement.empty())
            { captures[{row.Bundle.Origin.CollectorScope, row.Bundle.Origin.CaptureId}].push_back(i); }
    }
    for (const auto& group : captures)
    {
        const auto& members = group.second;
        const auto& first = Rows[members.front()].Bundle;
        const auto& context = first.Receipt.Reference.Context;
        auto identity = context.Identity;
        for (const auto index : members)
        {
            const auto& b = Rows[index].Bundle;
            const auto& c = b.Receipt.Reference.Context;
            if (first.CaptureStartedMs != b.CaptureStartedMs || first.CaptureEndedMs != b.CaptureEndedMs ||
                first.CollectionId != b.CollectionId || first.Origin.NativeEpoch != b.Origin.NativeEpoch ||
                first.Origin.LocalBootId != b.Origin.LocalBootId || !identity.MergeAssertions(c.Identity) ||
                !SameAddressContract(context.AddressSpace, c.AddressSpace))
            {
                for (const auto member : members) { Rows[member].CaptureConflict = true; }
                break;
            }
        }
    }
}

bool TemporalFactStore::AllocationBasesConflict(const std::vector<Observation*>& members)
{
    std::set<uint64_t> bases;
    for (const auto* row : members)
    {
        const auto& ref = row->Bundle.Receipt.Reference;
        if (const auto base = CatalogReadAllocationBase(ref.Context, ref.Address & ~4095ull)) { bases.insert(base); }
        const auto& receipt = row->Mapping.Allocation;
        const auto& q = receipt.Sample;
        if (!row->CaptureConflict && !receipt.Statement.empty() && q.State == MEM_COMMIT)
        {
            // A separate query constrains the generation only between comparable, verified page reads.
            bool before = false, after = false;
            for (const auto* endpoint : members)
            {
                if (endpoint->CaptureConflict || !AllocationQueryCoversEvidencePage(endpoint->Bundle, endpoint->Mapping,
                    row->Bundle, row->Mapping)) { continue; }
                // The verifier stamps the reference after reading its bytes. Only the
                // capture start provides a lower bound for a subsequent page read.
                before |= endpoint->Bundle.Receipt.Reference.Context.MonotonicMs < q.BeginMs;
                after |= endpoint->Bundle.CaptureStartedMs > q.EndMs;
                if (before && after) { bases.insert(q.AllocationBase); break; }
            }
        }
        if (bases.size() > 1) { return true; }
    }
    return false;
}

void TemporalFactStore::IndexAllocationQueries()
{
    for (size_t i = 0; i < Rows.size(); ++i)
    {
        const auto& row = Rows[i];
        if (!row.CaptureConflict && !row.Mapping.KeyConflict && !row.Mapping.Allocation.Statement.empty())
            { AllocationQueries.push_back(i); }
    }
    std::sort(AllocationQueries.begin(), AllocationQueries.end(), [&](size_t x, size_t y)
    {
        const auto& a = Rows[x].Mapping.Allocation.Sample;
        const auto& b = Rows[y].Mapping.Allocation.Sample;
        return std::tie(a.BeginMs, a.EndMs, Rows[x].Id) < std::tie(b.BeginMs, b.EndMs, Rows[y].Id);
    });
}

std::wstring TemporalFactStore::MappingHistoryJson(const Observation& left, const Observation& right, bool comparableRange) const
{
    const auto& earlier = left.Bundle.CaptureStartedMs <= right.Bundle.CaptureStartedMs ? left : right;
    const auto& later = &earlier == &left ? right : left;
    const wchar_t* status = L"no_qualifying_query";
    bool uncommitted = false, freeRegion = false;
    std::wstring queries = L"[";
    if (left.CaptureConflict || right.CaptureConflict) { status = L"conflicting_capture_records"; }
    else if (!comparableRange) { status = L"endpoints_unqualified"; }
    else if (earlier.Bundle.CaptureEndedMs >= later.Bundle.CaptureStartedMs) { status = L"endpoint_order_unresolved"; }
    else
    {
        const auto& span = earlier.Bundle.Spans.at(earlier.Mapping.PageSpanIndex);
        for (const auto index : AllocationQueries)
        {
            const auto& row = Rows[index];
            const auto& receipt = row.Mapping.Allocation;
            const auto& sample = receipt.Sample;
            // The native call can be strictly inside the gap even when its
            // enclosing capture overlaps an endpoint. Equal ticks have no order.
            if (sample.BeginMs <= earlier.Bundle.CaptureEndedMs || sample.EndMs >= later.Bundle.CaptureStartedMs ||
                !AllocationQueryCoversEvidencePage(earlier.Bundle, earlier.Mapping, row.Bundle, row.Mapping)) { continue; }
            if (queries.size() > 1) { queries += L","; }
            queries += L"{\"observation_id\":" + mcpjson::Quote(row.Id) +
                L",\"allocation_receipt_sha256\":" + mcpjson::Quote(receipt.ReceiptSha256) +
                L",\"receipt_pointer\":\"/statement\",\"begin_tick\":" + N(sample.BeginMs) + L",\"end_tick\":" + N(sample.EndMs) +
                L",\"state\":" + N(sample.State) + L",\"overlap_base\":" + N(span.Address) +
                L",\"overlap_bytes\":" + N(span.RequestedBytes) + L"}";
            freeRegion |= sample.State == MEM_FREE;
            uncommitted |= sample.State == MEM_RESERVE || sample.State == MEM_FREE;
        }
        if (queries.size() > 1) { status = uncommitted ? L"interruption_observed" : L"committed_observed"; }
    }
    return L"{\"policy\":" + mcpjson::Quote(AllocationHistoryPolicy) + L",\"status\":" + mcpjson::Quote(status) + L",\"queries\":" + queries +
        L"],\"continuous_commitment_contradicted\":" + (uncommitted ? L"true" : L"null") +
        L",\"continuous_reservation_contradicted\":" + (freeRegion ? L"true" : L"null") + L"}";
}

TemporalFactStore LoadTemporalFactStore(const std::vector<std::wstring>& paths,
    const std::atomic<bool>* cancellation, uint64_t timeBudgetMs)
{
    return LoadTemporalFactStore(paths, cancellation, timeBudgetMs, {}, {});
}

TemporalFactStore LoadTemporalFactStore(const std::vector<std::wstring>& paths, const std::atomic<bool>* cancellation,
    uint64_t timeBudgetMs, const std::wstring& receiptDirectory)
{
    return LoadTemporalFactStore(paths, cancellation, timeBudgetMs, receiptDirectory, {});
}

TemporalFactStore LoadTemporalFactStore(const std::vector<std::wstring>& paths,
    const std::atomic<bool>* cancellation, uint64_t timeBudgetMs, const std::wstring& receiptDirectory,
    const std::wstring& arrivalDirectory)
{
    return LoadTemporalFactStoreWithReceipts(paths, cancellation, timeBudgetMs, {receiptDirectory, arrivalDirectory, {}});
}

std::wstring TemporalFactStore::ReadSetJson(const ReadSet& reads) const
{
    const auto companion = [](bool requested, const FileRead& file)
    {
        return requested ? evidence_time_receipt::InputReadJson(file.Read, evidence_time_receipt::MaximumBytes, file.Sha256)
                         : std::wstring(L"null");
    };
    return L"{\"bundle\":" + evidence_time_receipt::InputReadJson(reads.Bundle.Read, EvidenceBundleMaxJsonBytes, reads.Bundle.Sha256) +
        L",\"publication\":" + companion(PublicationTimes, reads.Publication) +
        L",\"arrival\":" + companion(ArrivalTimes, reads.Arrival) +
        L",\"event_clock\":" + companion(EventTimes, reads.Event) +
        L",\"etw_delivery\":" + companion(EtwDeliveries, reads.Delivery) +
        L",\"mapping\":" + companion(MappingGenerations, reads.Mapping) +
        L",\"allocation\":" + companion(AllocationBases, reads.Allocation) + L"}";
}

TemporalFactStore LoadTemporalFactStoreWithReceipts(const std::vector<std::wstring>& paths,
    const std::atomic<bool>* cancellation, uint64_t timeBudgetMs, const TemporalFactReceiptDirectories& directories)
{
    TemporalFactStore out;
    const bool publicationTimes = !directories.Publication.empty();
    out.PublicationTimes = publicationTimes;
    out.ArrivalTimes = !directories.Arrival.empty();
    out.EventTimes = !directories.Event.empty();
    out.EtwDeliveries = directories.EtwDeliveries;
    out.MappingGenerations = !directories.Mapping.empty();
    out.AllocationBases = directories.AllocationBases;
    out.Requested = paths.size();
    if (paths.size() < 2 || paths.size() > MaximumBundles || timeBudgetMs > 120000 ||
        (out.EtwDeliveries && !out.EventTimes) || (out.AllocationBases && !out.MappingGenerations))
    { out.State = L"invalid_input_scope"; return out; }
    if (directories.InputReads)
    {
        out.Reads.resize(paths.size());
    }
    const auto started = GetTickCount64();
    const auto stop = [&]()
    {
        if (cancellation != nullptr && cancellation->load()) { out.State = L"cancelled"; return true; }
        if (timeBudgetMs == 0 || GetTickCount64() - started >= timeBudgetMs) { out.State = L"input_budget_deferred"; return true; }
        return false;
    };
    size_t bytes = 0;
    std::set<std::wstring> observed;
    for (const auto& path : paths)
    {
        if (stop()) { out.Rows.clear(); return out; }
        TemporalFactStore::Observation row;
        size_t read = 0;
        row.Path = path;
        row.InputIndex = out.Rows.size();
        auto* reads = directories.InputReads ? &out.Reads.at(row.InputIndex) : nullptr;
        std::wstring legacyDigest;
        auto& byteDigest = reads ? reads->Bundle.Sha256 : legacyDigest;
        FILE_ID_INFO fileId{};
        if (!LoadEvidenceBundle(path, &row.Bundle, nullptr, &row.Digest, EvidenceBundleMaxJsonBytes, &read,
            reads || publicationTimes || out.ArrivalTimes || out.EventTimes || out.MappingGenerations ? &byteDigest : nullptr,
            publicationTimes ? &fileId : nullptr, reads ? &reads->Bundle.Read : nullptr) || !Digest(row.Digest))
        { out.State = L"input_unavailable_or_corrupt"; out.Issue = L"input:" + std::to_wstring(out.Rows.size()); out.Rows.clear(); return out; }
        bytes += read;
        if (bytes > MaximumBundles * EvidenceBundleMaxJsonBytes)
        { out.State = L"input_budget_deferred"; out.Rows.clear(); return out; }
        const auto canonical = EvidenceBundleJson(row.Bundle);
        if (canonical.empty()) { out.State = L"identity_hash_unavailable"; out.Rows.clear(); return out; }
        const auto payload = Raw(canonical, L"payload");
        row.OriginJson = Raw(payload, L"origin");
        row.ReferenceJson = Raw(Raw(payload, L"receipt"), L"reference");
        row.Id = L"observation:" + Hash(canonical);
        if (row.Id.size() != 76) { out.State = L"identity_hash_unavailable"; out.Rows.clear(); return out; }
        if (!observed.insert(row.Id).second)
        { out.State = L"duplicate_observation"; out.Rows.clear(); return out; }
        const auto loadReceipt = [](auto& result, TemporalFactStore::FileRead* file, auto load)
        {
            try
            {
                result = load(file ? &file->Read : nullptr);
            }
            catch (const std::exception&)
            {
                result.Status = L"receipt_unavailable";
                if (file && std::wstring_view(file->Read.Status) == L"not_attempted")
                {
                    file->Read.Fail(L"receipt_exception");
                }
            }
            if (file)
            {
                file->Sha256 = result.ReceiptSha256;
            }
        };
        if (publicationTimes)
        {
            if (stop()) { out.Rows.clear(); return out; }
            loadReceipt(row.Publication, reads ? &reads->Publication : nullptr, [&](SnapshotFileRead* observation)
            {
                return ReadEvidencePublication(directories.Publication, path, byteDigest, fileId, observation);
            });
        }
        if (out.ArrivalTimes)
        {
            if (stop()) { out.Rows.clear(); return out; }
            loadReceipt(row.Arrival, reads ? &reads->Arrival : nullptr, [&](SnapshotFileRead* observation)
            {
                return ReadEvidenceArrival(directories.Arrival, path, byteDigest, row.Bundle.Receipt, observation);
            });
        }
        if (out.EventTimes)
        {
            if (stop()) { out.Rows.clear(); return out; }
            loadReceipt(row.Event, reads ? &reads->Event : nullptr, [&](SnapshotFileRead* observation)
            {
                return ReadEvidenceEventTime(directories.Event, path, byteDigest, row.Bundle.Receipt, observation);
            });
        }
        if (out.EtwDeliveries)
        {
            if (stop()) { out.Rows.clear(); return out; }
            loadReceipt(row.Event.Delivery, reads ? &reads->Delivery : nullptr, [&](SnapshotFileRead* observation)
            {
                return ReadEvidenceEtwDelivery(directories.Event, path, byteDigest, row.Event, observation);
            });
            // A contradictory native header affects every use of this delivery
            // key in the input, including comparisons displayed on other pages.
            for (auto& prior : out.Rows)
            {
                if (EtwDeliveryHeadersConflict(row.Event, prior.Event))
                    { row.Event.Delivery.KeyConflict = prior.Event.Delivery.KeyConflict = true; }
            }
        }
        if (out.MappingGenerations)
        {
            if (stop()) { out.Rows.clear(); return out; }
            loadReceipt(row.Mapping, reads ? &reads->Mapping : nullptr, [&](SnapshotFileRead* observation)
            {
                return ReadEvidenceMapping(directories.Mapping, path, byteDigest, row.Bundle, observation);
            });
        }
        if (out.AllocationBases)
        {
            if (stop()) { out.Rows.clear(); return out; }
            loadReceipt(row.Mapping.Allocation, reads ? &reads->Allocation : nullptr, [&](SnapshotFileRead* observation)
            {
                return ReadEvidenceAllocation(directories.Mapping, path, byteDigest, row.Bundle, row.Mapping, observation);
            });
        }
        // A successful byte transfer without its digest must not give a
        // cursor the same identity as a different stream of equal size.
        if (reads)
        {
            for (const auto* file : {&reads->Bundle, &reads->Publication, &reads->Arrival, &reads->Event,
                &reads->Delivery, &reads->Mapping, &reads->Allocation})
            {
                const std::wstring_view status(file->Read.Status);
                if ((status == L"complete" || status == L"empty_file") && !Digest(file->Sha256))
                {
                    out.State = L"identity_hash_unavailable";
                    out.Issue = L"input:" + std::to_wstring(row.InputIndex);
                    out.Rows.clear();
                    return out;
                }
            }
        }
        out.Rows.push_back(std::move(row));
    }
    if (stop()) { out.Rows.clear(); return out; }
    std::sort(out.Rows.begin(), out.Rows.end(), [](const auto& a, const auto& b) { return a.Id < b.Id; });
    std::wstring identity = std::wstring(Policy) + L":";
    if (!out.Reads.empty())
    {
        identity += std::wstring(InputReadSchema) + L":";
    }
    if (publicationTimes) { identity += L"kn.evidence_publication.v1:"; }
    if (out.ArrivalTimes) { identity += L"kn.evidence_arrival.v1:"; }
    if (out.EventTimes) { identity += L"kn.evidence_event_time.v1:"; }
    if (out.EtwDeliveries) { identity += L"kn.evidence_etw_delivery.v1:"; }
    if (out.MappingGenerations)
    {
        identity += L"kn.evidence_mapping.v1:";
        if (out.AllocationBases)
        {
            identity += std::wstring(L"kn.evidence_allocation.v1:") + AllocationAssignmentPolicy + L":";
            out.CheckCaptureConflicts();
        }
        using CatalogKey = std::pair<std::wstring, uint64_t>;
        std::map<CatalogKey, std::vector<TemporalFactStore::Observation*>> assignments;
        for (auto& row : out.Rows)
        {
            if (!row.Mapping.Statement.empty())
                { assignments[{row.Bundle.Origin.CollectorScope, row.Bundle.Receipt.Reference.Context.MappingGeneration}].push_back(&row); }
        }
        for (const auto& group : assignments)
        {
            const auto& members = group.second;
            bool conflict = out.AllocationBases && TemporalFactStore::AllocationBasesConflict(members);
            for (size_t i = 0; i < members.size() && !conflict; ++i)
            {
                for (size_t j = i + 1; j < members.size() && !conflict; ++j)
                {
                    conflict = CatalogAssignmentsConflict(members[i]->Bundle, members[j]->Bundle);
                }
            }
            for (auto* row : members) { row->Mapping.KeyConflict = conflict; }
        }
        if (out.AllocationBases) { out.IndexAllocationQueries(); }
    }
    for (const auto& row : out.Rows)
    {
        identity += row.Id + L":" + row.Digest + L";";
        if (!out.Reads.empty())
        {
            // Canonical row order makes the cursor independent of argument order.
            identity += out.ReadSetJson(out.Reads.at(row.InputIndex)) + L";";
        }
        if (publicationTimes) { identity += row.Publication.Status + L":" + row.Publication.ReceiptSha256 + L";"; }
        if (out.ArrivalTimes) { identity += row.Arrival.Status + L":" + row.Arrival.ReceiptSha256 + L";"; }
        if (out.EventTimes) { identity += row.Event.Status + L":" + row.Event.ReceiptSha256 + L";"; }
        if (out.EtwDeliveries) { identity += row.Event.Delivery.Status + L":" + row.Event.Delivery.ReceiptSha256 + L";"; }
        if (out.MappingGenerations) { identity += row.Mapping.Status + L":" + row.Mapping.ReceiptSha256 + L";"; }
        if (out.AllocationBases) { identity += row.Mapping.Allocation.Status + L":" + row.Mapping.Allocation.ReceiptSha256 + L";"; }
    }
    out.Digest = Hash(identity);
    if (!Digest(out.Digest)) { out.State = L"identity_hash_unavailable"; out.Rows.clear(); return out; }
    out.State = L"materialized";
    return out;
}

TemporalFactPage QueryTemporalFacts(const TemporalFactStore& store, const TemporalFactQuery& query)
{
    TemporalFactPage out;
    if (store.State != L"materialized") { out.Status = store.State; return out; }
    if (query.Limit == 0 || query.Limit > 128 || query.MaximumGapMs > 300000 || query.TimeBudgetMs > 5000 || query.Cursor.size() > 180 ||
        (query.PageContent && !store.MappingGenerations))
    { out.Status = L"invalid_query"; return out; }
    const auto started = GetTickCount64();
    const auto stop = [&]()
    {
        if (query.Cancellation != nullptr && query.Cancellation->load()) { out.Status = L"cancelled"; return true; }
        if (query.TimeBudgetMs == 0 || GetTickCount64() - started >= query.TimeBudgetMs) { out.Status = L"query_budget_deferred"; return true; }
        return false;
    };
    if (stop()) { return out; }
    out.TotalPairs = store.Rows.size() * (store.Rows.size() - 1) / 2;
    std::wstring binding;
    if (query.ClockWitness)
    {
        const auto& w = *query.ClockWitness;
        if (!w.SignatureValid.value_or(false) || w.ClaimsJson.empty())
            { out.Status = L"clock_witness_rejected"; return out; }
        if (w.Brackets.size() != store.Rows.size()) { out.Status = L"clock_witness_membership_mismatch"; return out; }
        for (const auto& row : store.Rows)
        {
            const auto member = w.Brackets.find(row.Digest);
            if (member == w.Brackets.end()) { out.Status = L"clock_witness_membership_mismatch"; return out; }
            const auto& bracket = member->second;
            const auto& origin = row.Bundle.Origin;
            if (origin.Empty() || bracket.CollectorScope != origin.CollectorScope ||
                bracket.BootId != origin.LocalBootId || bracket.NativeEpoch != origin.NativeEpoch)
                { out.Status = L"clock_witness_source_mismatch"; return out; }
            if (bracket.Before.SourceMs >= row.Bundle.CaptureStartedMs || row.Bundle.CaptureEndedMs >= bracket.After.SourceMs)
                { out.Status = L"capture_outside_clock_bracket"; return out; }
        }
        out.ClockWitnessBound = true;
        binding = L":kn.capture_clock_witness.v1:" + w.KeySha256 + L":" + w.FileSha256;
    }
    if (query.PageContent) { binding += L":kn.observed_page_content.v1"; }
    if (store.AllocationBases) { binding += L":"; binding += AllocationHistoryPolicy; }
    out.QueryDigest = Hash(store.Digest + L":" + std::to_wstring(query.MaximumGapMs) + L":" + std::to_wstring(query.Limit) + binding);
    if (!Digest(out.QueryDigest)) { out.Status = L"identity_hash_unavailable"; return out; }
    const auto prefix = L"ktf1:" + store.Digest + L":" + out.QueryDigest + L":";
    if (!query.Cursor.empty())
    {
        uint64_t offset = 0;
        if (query.Cursor.rfind(prefix, 0) != 0 || !Number(L"{\"n\":" + mcpjson::Quote(query.Cursor.substr(prefix.size())) + L"}", L"n", &offset) ||
            query.Cursor.substr(prefix.size()) != std::to_wstring(offset) ||
            offset >= out.TotalPairs || offset % query.Limit != 0)
        { out.Status = L"stale_or_invalid_cursor"; return out; }
        out.Offset = static_cast<size_t>(offset);
    }
    size_t position = 0;
    std::wstring decisions = L"[";
    for (size_t i = 0; i < store.Rows.size(); ++i)
    {
        for (size_t j = i + 1; j < store.Rows.size(); ++j, ++position)
        {
            if (stop()) { out.Returned = out.Supported = 0; return out; }
            if (position < out.Offset || position - out.Offset >= query.Limit) { continue; }
            const auto& a = store.Rows[i];
            const auto& b = store.Rows[j];
            const auto decision = Join(a.Bundle, b.Bundle, query.MaximumGapMs);
            if (out.Returned != 0) { decisions += L","; }
            auto clockOrder = query.ClockWitness ? L",\"witnessed_capture_order\":" +
                WitnessedOrder(query.ClockWitness->Brackets.at(a.Digest), query.ClockWitness->Brackets.at(b.Digest)) : L"";
            if (store.PublicationTimes)
            {
                clockOrder += L",\"publication_order\":" + mcpjson::Quote(EvidencePublicationOrder(a.Publication, b.Publication));
            }
            if (store.ArrivalTimes) { clockOrder += L",\"arrival_order\":" + EvidenceArrivalOrderJson(a.Arrival, b.Arrival); }
            if (store.EventTimes) { clockOrder += L",\"event_clock_order\":" + EvidenceEventOrderJson(a.Event, b.Event); }
            if (store.EtwDeliveries) { clockOrder += L",\"etw_delivery_relation\":" + EvidenceEtwDeliveryRelationJson(a.Event, b.Event); }
            if (store.MappingGenerations)
            {
                bool comparableRange = false;
                const auto comparison = CompareEvidenceMappings(a.Bundle, a.Mapping, b.Bundle, b.Mapping, &comparableRange);
                clockOrder += L",\"mapping_comparison\":" + mcpjson::Quote(comparison);
                if (store.AllocationBases)
                {
                    const auto& x = a.Mapping.Allocation;
                    const auto& y = b.Mapping.Allocation;
                    const wchar_t* relation = L"unestablished";
                    if (comparableRange && !x.Statement.empty() && !y.Statement.empty())
                    {
                        if (x.Sample.State == MEM_FREE || y.Sample.State == MEM_FREE) { relation = L"free_region_observed"; }
                        else { relation = x.Sample.AllocationBase == y.Sample.AllocationBase ?
                            L"same_observed_allocation_base" : L"different_observed_allocation_bases"; }
                    }
                    clockOrder += L",\"allocation_comparison\":" + mcpjson::Quote(relation);
                    clockOrder += L",\"mapping_history\":" + store.MappingHistoryJson(a, b, comparableRange);
                }
                if (query.PageContent)
                {
                    std::wstring content = L"null";
                    if (comparableRange)
                    {
                        // Both indices refer to the exact verified spans in these immutable store rows.
                        const auto& first = a.Bundle.Spans.at(a.Mapping.PageSpanIndex);
                        const auto& second = b.Bundle.Spans.at(b.Mapping.PageSpanIndex);
                        content = L"{\"range_base\":" + N(first.Address) + L",\"compared_bytes\":" + N(first.Bytes.size()) +
                            L",\"left_span_pointer\":\"/payload/spans/" + std::to_wstring(a.Mapping.PageSpanIndex) +
                            L"\",\"right_span_pointer\":\"/payload/spans/" + std::to_wstring(b.Mapping.PageSpanIndex) + L"\"" +
                            ObservedByteDifferenceFields(first.Bytes, second.Bytes) + L"}";
                    }
                    clockOrder += L",\"page_content\":" + content;
                }
            }
            const auto json = DecisionJson(out.QueryDigest, a.Id, b.Id, a.Bundle, b.Bundle, decision, clockOrder);
            if (json.empty()) { out.Status = L"identity_hash_unavailable"; out.Returned = out.Supported = 0; return out; }
            decisions += json;
            ++out.Returned;
            if (decision.Status == L"supported") { ++out.Supported; }
        }
    }
    if (stop()) { out.Returned = out.Supported = 0; return out; }
    out.Decisions = decisions + L"]";
    if (out.Offset + out.Returned < out.TotalPairs) { out.NextCursor = prefix + std::to_wstring(out.Offset + out.Returned); }
    out.Status = L"ok";
    return out;
}

std::wstring TemporalFactsJson(const TemporalFactStore& store, const TemporalFactQuery& query, const TemporalFactPage& page)
{
    std::wstring witness;
    if (query.ClockWitness)
    {
        const auto& w = *query.ClockWitness;
        witness = L",\"clock_witness\":{\"scope\":\"capture_intervals_only\",\"status\":" + mcpjson::Quote(w.Status) +
            L",\"statement_sha256\":" + (w.FileSha256.empty() ? L"null" : mcpjson::Quote(w.FileSha256)) +
            L",\"trusted_key_sha256\":" + mcpjson::Quote(w.KeySha256) +
            L",\"signature_verified\":" + (w.SignatureValid ? B(*w.SignatureValid) : L"null") +
            L",\"all_captures_bound\":" + B(page.ClockWitnessBound) +
            L",\"claims\":" + (w.ClaimsJson.empty() ? L"null" : w.ClaimsJson) + L"}";
    }
    std::wstring inputReads;
    if (!store.Reads.empty())
    {
        inputReads = L",\"input_reads\":{\"schema\":" + mcpjson::Quote(InputReadSchema) +
            L",\"scope\":\"bundles_and_companions\",\"inputs\":[";
        for (size_t index = 0; index < store.Reads.size(); ++index)
        {
            if (index)
            {
                inputReads += L",";
            }
            inputReads += store.ReadSetJson(store.Reads[index]);
        }
        inputReads += L"]}";
    }
    std::wstring observations = L"[";
    for (const auto& row : store.Rows)
    {
        if (observations.size() > 1) { observations += L","; }
        const auto& context = row.Bundle.Receipt.Reference.Context;
        std::wstring interval;
        if (page.ClockWitnessBound)
        {
            const auto& bracket = query.ClockWitness->Brackets.at(row.Digest);
            interval = L",\"capture_witness_interval\":{\"earliest_qpc\":" + N(bracket.Before.Earliest()) +
                L",\"latest_qpc\":" + N(bracket.After.Latest()) + L"}";
        }
        observations += L"{\"id\":" + mcpjson::Quote(row.Id) + L",\"evidence_id\":" + mcpjson::Quote(L"bundle_payload:" + row.Digest) + interval +
            (store.Reads.empty() ? L"" : L",\"input_index\":" + N(row.InputIndex)) +
            L",\"source_path\":" + mcpjson::Quote(row.Path) + L",\"origin\":" + row.OriginJson +
            L",\"collection_id\":" + mcpjson::Quote(row.Bundle.CollectionId) + L",\"reference\":" + row.ReferenceJson +
            L",\"reference_representation\":\"normalized_legacy_compatible\"" +
            L",\"capture_begin_tick\":" + N(row.Bundle.CaptureStartedMs) + L",\"capture_end_tick\":" + N(row.Bundle.CaptureEndedMs) +
            L",\"event_filetime\":" + N(context.Timestamp) + L",\"event_tick\":" + N(context.MonotonicMs) +
            (store.MappingGenerations ? L",\"mapping_receipt_status\":" + mcpjson::Quote(row.Mapping.Status) +
                L",\"mapping_receipt_sha256\":" + (row.Mapping.ReceiptSha256.empty() ? L"null" : mcpjson::Quote(row.Mapping.ReceiptSha256)) +
                L",\"mapping_key_conflict\":" + B(row.Mapping.KeyConflict) +
                L",\"catalog_assignment\":" + (row.Mapping.Statement.empty() ? L"null" : row.Mapping.Statement) : L"") +
            (store.AllocationBases ? L",\"allocation_receipt_status\":" + mcpjson::Quote(row.Mapping.Allocation.Status) +
                L",\"capture_identity_conflict\":" + B(row.CaptureConflict) +
                L",\"reference_allocation_base\":" + (context.AllocationBase ? N(context.AllocationBase) : L"null") +
                L",\"allocation_receipt_sha256\":" + (row.Mapping.Allocation.ReceiptSha256.empty() ? L"null" : mcpjson::Quote(row.Mapping.Allocation.ReceiptSha256)) +
                L",\"allocation_observation\":" + (row.Mapping.Allocation.Statement.empty() ? L"null" : row.Mapping.Allocation.Statement) : L"") +
            (store.EventTimes ? L",\"reference_filetime\":" + N(row.Bundle.Receipt.Reference.ReferenceTimestamp) +
                L",\"event_clock_receipt_status\":" + mcpjson::Quote(row.Event.Status) +
                L",\"event_clock_receipt_sha256\":" + (row.Event.ReceiptSha256.empty() ? L"null" : mcpjson::Quote(row.Event.ReceiptSha256)) +
                L",\"event_clocks\":" + (row.Event.Statement.empty() ? L"null" : row.Event.Statement) : L"") +
            (store.EtwDeliveries ? L",\"etw_delivery_receipt_status\":" + mcpjson::Quote(row.Event.Delivery.Status) +
                L",\"etw_delivery_receipt_sha256\":" + (row.Event.Delivery.ReceiptSha256.empty() ? L"null" : mcpjson::Quote(row.Event.Delivery.ReceiptSha256)) +
                L",\"etw_delivery_key_conflict\":" + B(row.Event.Delivery.KeyConflict) +
                L",\"etw_delivery\":" + (row.Event.Delivery.Statement.empty() ? L"null" : row.Event.Delivery.Statement) : L"") +
            L",\"arrival_tick\":" + N(context.ArrivalMonotonicMs) + L",\"arrival_sequence\":" + N(context.ArrivalSequence) +
            (store.ArrivalTimes ? L",\"arrival_inferred\":" + B(row.Bundle.Receipt.ArrivalInferred) +
                L",\"arrival_basis\":" + mcpjson::Quote(row.Bundle.Receipt.ArrivalInferred ? L"index_fallback" :
                    row.Arrival.Statement.empty() ? L"supplied_tick" : L"local_admission_sample") +
                L",\"arrival_time\":" + (row.Arrival.Statement.empty() ? L"null" : row.Arrival.Statement) +
                L",\"arrival_receipt_status\":" + mcpjson::Quote(row.Arrival.Status) +
                L",\"arrival_receipt_sha256\":" + (row.Arrival.ReceiptSha256.empty() ? L"null" : mcpjson::Quote(row.Arrival.ReceiptSha256)) : L"") +
            L",\"publication_time\":" + (row.Publication.Statement.empty() ? L"null" : row.Publication.Statement) +
            (store.PublicationTimes ? L",\"publication_receipt_status\":" + mcpjson::Quote(row.Publication.Status) +
                L",\"publication_receipt_sha256\":" + (row.Publication.ReceiptSha256.empty() ? L"null" : mcpjson::Quote(row.Publication.ReceiptSha256)) : L"") +
            L",\"reference_consistent\":" + B(row.Bundle.ReferenceConsistent) +
            L",\"read_set_complete\":" + B(EvidenceReadSetComplete(row.Bundle)) + L",\"json_pointer\":\"/payload\"}";
    }
    observations += L"]";
    return L"{\"schema\":\"kn.temporal_facts.v1\",\"policy\":" + mcpjson::Quote(Policy) +
        (store.AllocationBases ? L",\"allocation_assignment_policy\":" + mcpjson::Quote(AllocationAssignmentPolicy) : L"") +
        L",\"status\":" + mcpjson::Quote(page.Status) + L",\"store_status\":" + mcpjson::Quote(store.State) +
        L",\"issue\":" + mcpjson::Quote(store.Issue) + L",\"store_digest\":" + mcpjson::Quote(store.Digest) +
        L",\"query_digest\":" + mcpjson::Quote(page.QueryDigest) + L",\"requested_inputs\":" + N(store.Requested) +
        L",\"accepted_inputs\":" + N(store.Rows.size()) + L",\"maximum_recorded_gap_ms\":" + N(query.MaximumGapMs) +
        L",\"offset\":" + N(page.Offset) + L",\"total_pairs\":" + N(page.TotalPairs) + L",\"returned_pairs\":" + N(page.Returned) +
        L",\"supported_candidates_in_page\":" + N(page.Supported) + L",\"next_cursor\":" + mcpjson::Quote(page.NextCursor) +
        inputReads + L",\"observations\":" + observations + L",\"decisions\":" + page.Decisions + witness +
        L",\"collector_authenticated\":false,\"target_coverage_established\":false,\"cross_collector_bridge_established\":false,"
        L"\"mapping_lifetime_bound\":false,\"causality_established\":false,\"current_state_established\":false,\"continuous_observation_established\":false,"
        L"\"query_scope\":\"explicit_bundle_membership\",\"time_scope\":\"historical_recorded_api_ticks\"}";
}
