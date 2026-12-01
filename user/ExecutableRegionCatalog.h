#pragma once

#include "ObservationModel.h"

#include <algorithm>
#include <list>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <vector>

struct ExecutableRegionObservation
{
    ObservationContext Context;
    ObservationRange Range;
    uint64_t BackingObject = 0;
    uint64_t PageSize = 0;
    bool Executable = false;
    bool Writable = false;
    bool CopyOnWrite = false;
    bool SessionUnverified = false;
    bool ImageMapping = false;
    std::wstring ContentSha256;
    uint64_t ContentBytes = 0;
};

struct ExecutableRegionMappingField
{
    bool Known = false;
    uint64_t Value = 0;
    uint64_t TickMs = 0;
    uint64_t Timestamp = 0;
    std::wstring Source;
    uint64_t QueryBeginMs = 0;

    bool Differs(uint64_t value) const { return Known && Value != value; }

    void Remember(uint64_t value, const ObservationContext& context)
    {
        Known = true;
        Value = value;
        TickMs = context.MonotonicMs;
        Timestamp = context.Timestamp;
        Source = context.Source;
        QueryBeginMs = 0;
    }
};

struct ExecutableRegionMappingEvidence
{
    ExecutableRegionMappingField Pfn;
    ExecutableRegionMappingField AllocationBase;
    ExecutableRegionMappingField BackingObject;
};

struct ExecutableRegionRecord
{
    uint64_t Generation = 0;
    uint64_t ReplacesGeneration = 0;
    uint64_t FirstSeenMs = 0;
    uint64_t LastSeenMs = 0;
    uint64_t RetiredAtMs = 0;
    ObservationRange RetiredRange;
    bool Active = true;
    ObservationIdentity IdentityAssertions;
    ExecutableRegionMappingEvidence Mapping;
    ExecutableRegionObservation Latest;
    std::map<std::wstring, ExecutableRegionObservation> Sources;
    std::set<std::wstring> DependencyGroups;
};

struct ExecutableRegionLink
{
    uint64_t FromGeneration = 0;
    uint64_t ToGeneration = 0;
    uint64_t TimestampMs = 0;
    uint64_t Slot = 0;
    uint64_t Target = 0;
    ObservationRelation Relation = ObservationRelation::Temporal;
    std::wstring Role;
    bool ExecutionObserved = false;
};

// Analysis-thread owned. A generation is an observation epoch, not an
// allocation timestamp. Unobserved unmap/remap cycles cannot be ruled out.
class ExecutableRegionCatalog
{
public:
    explicit ExecutableRegionCatalog(size_t capacity = 16384) : Capacity((std::max<size_t>)(1, capacity))
    {
    }
    explicit ExecutableRegionCatalog(std::wstring scope, size_t capacity = 16384) : ExecutableRegionCatalog(capacity)
    {
        if (ObservationMapping::CatalogId(scope)) { CatalogScope = std::move(scope); }
    }
    const std::wstring& Scope() const { return CatalogScope; }

    uint64_t Observe(const ExecutableRegionObservation& observation, bool* changed = nullptr,
        ExecutableRegionMappingEvidence* priorConflicts = nullptr)
    {
        if (priorConflicts != nullptr) { *priorConflicts = {}; }
        if (changed != nullptr)
        {
            *changed = false;
        }
        if (!observation.Executable || observation.Range.Size == 0 ||
            observation.Range.Address > UINT64_MAX - observation.Range.Size ||
            observation.Context.Identity.BootId.empty() ||
            (observation.Context.Identity.ProcessId != 0 && observation.Context.Identity.CreateTime == 0))
        {
            ++Rejected;
            return 0;
        }
        ObservationIdentity assertions = observation.Context.Identity;
        if (!MergeInstanceAssertions(assertions))
        {
            ++Rejected;
            ++IdentityConflicts;
            return 0;
        }
        ExecutableRegionRecord* previous = nullptr;
        const uint64_t observedMs = observation.Context.MonotonicMs;
        const auto instance = ByInstance.find(InstanceKey(assertions));
        if (instance != ByInstance.end())
        {
            for (const auto& gap : instance->second.Gaps)
            {
                if (observedMs <= gap.ThroughMs && gap.Range.Overlaps(observation.Range))
                {
                    ++StaleObservations;
                    return 0;
                }
            }
        }
        for (const auto generation : InstanceRecords(observation.Context.Identity))
        {
            auto& record = Records.at(generation);
            const auto& old = record.Latest;
            if (!old.Context.Identity.SameInstance(observation.Context.Identity) || !old.Range.Overlaps(observation.Range))
            {
                continue;
            }
            const bool onSplitTick = record.Active && record.ReplacesGeneration != 0 && observedMs == record.FirstSeenMs;
            const bool exact = old.Range.Address == observation.Range.Address && old.Range.Size == observation.Range.Size;
            const auto& base = record.Mapping.AllocationBase;
            const bool behindQuery = exact && record.Active &&
                (observedMs < base.TickMs || (observedMs == base.TickMs && base.QueryBeginMs &&
                    observation.Context.AllocationBase && base.Differs(observation.Context.AllocationBase)));
            if (onSplitTick || behindQuery || (record.Active && observedMs < record.LastSeenMs) ||
                (!record.Active && record.RetiredAtMs != 0 && observedMs <= record.RetiredAtMs &&
                    (!record.RetiredRange.Size || record.RetiredRange.Overlaps(observation.Range))))
            {
                ++StaleObservations;
                return 0;
            }
            if (record.Active && exact)
            {
                previous = &record;
            }
        }
        bool replacement = previous == nullptr;
        uint64_t replacesGeneration = 0;
        if (previous != nullptr)
        {
            const auto& old = previous->Latest;
            if (observedMs == previous->LastSeenMs && observation.Context.Timestamp != 0 &&
                old.Context.Timestamp != 0 && observation.Context.Timestamp < old.Context.Timestamp)
            {
                // Persistence can lag analysis. Old captures must not revive
                // a retired mapping or replace a newer observation epoch.
                ++StaleObservations;
                return 0;
            }
            const auto& mapping = previous->Mapping;
            const bool pfnChanged = observation.Context.PfnKnown && mapping.Pfn.Differs(observation.Context.Pfn);
            const bool baseChanged = observation.Context.AllocationBase != 0 &&
                mapping.AllocationBase.Differs(observation.Context.AllocationBase);
            const bool backingChanged = observation.BackingObject != 0 && mapping.BackingObject.Differs(observation.BackingObject);
            replacement = pfnChanged || baseChanged || backingChanged;
            if (replacement)
            {
                replacesGeneration = previous->Generation;
                if (priorConflicts != nullptr)
                {
                    if (pfnChanged) { priorConflicts->Pfn = mapping.Pfn; }
                    if (baseChanged) { priorConflicts->AllocationBase = mapping.AllocationBase; }
                    if (backingChanged) { priorConflicts->BackingObject = mapping.BackingObject; }
                }
                previous->Active = false;
                previous->RetiredAtMs = observation.Context.MonotonicMs;
            }
        }
        if (replacement)
        {
            if (Records.size() >= Capacity)
            {
                auto oldest = Records.find(LastSeenOrder.begin()->second);
                const auto key = InstanceKey(oldest->second.Latest.Context.Identity);
                auto bucket = ByInstance.find(key);
                bucket->second.Generations.erase(oldest->first);
                if (key != InstanceKey(observation.Context.Identity))
                {
                    if (bucket->second.Generations.empty()) { ByInstance.erase(bucket); }
                    else { bucket->second.TrimGaps(); }
                }
                LastSeenOrder.erase(LastSeenOrder.begin());
                Records.erase(oldest);
                ++Evicted;
            }
            ExecutableRegionRecord record;
            record.Generation = ++NextGeneration;
            record.ReplacesGeneration = replacesGeneration;
            record.FirstSeenMs = observation.Context.MonotonicMs;
            previous = &Records.emplace(record.Generation, std::move(record)).first->second;
        }
        if (changed != nullptr)
        {
            const auto source = previous->Sources.find(observation.Context.Source);
            const auto* lastSource = source != previous->Sources.end() ? &source->second : nullptr;
            *changed = replacement || previous->Latest.Writable != observation.Writable ||
                previous->Latest.CopyOnWrite != observation.CopyOnWrite ||
                previous->Latest.Context.Ownership != observation.Context.Ownership ||
                lastSource == nullptr || lastSource->Context.PfnKnown != observation.Context.PfnKnown ||
                (lastSource->Context.AllocationBase != 0) != (observation.Context.AllocationBase != 0) ||
                (lastSource->BackingObject != 0) != (observation.BackingObject != 0);
        }
        LastSeenOrder.erase({previous->LastSeenMs, previous->Generation});
        previous->LastSeenMs = observation.Context.MonotonicMs;
        previous->IdentityAssertions = std::move(assertions);
        // Only this exact range supplies mapping constraints. A containing
        // source may describe another page, and a sparse sample owns no PFN.
        auto& mapping = previous->Mapping;
        if (observation.Context.PfnKnown) { mapping.Pfn.Remember(observation.Context.Pfn, observation.Context); }
        if (observation.Context.AllocationBase != 0)
        {
            mapping.AllocationBase.Remember(observation.Context.AllocationBase, observation.Context);
        }
        if (observation.BackingObject != 0) { mapping.BackingObject.Remember(observation.BackingObject, observation.Context); }
        previous->Latest = observation;
        previous->Latest.Context.MappingGeneration = previous->Generation;
        previous->Latest.Context.Mapping = {CatalogScope, observation.Range};
        ByInstance[InstanceKey(observation.Context.Identity)].Generations.insert(previous->Generation);
        LastSeenOrder.insert({previous->LastSeenMs, previous->Generation});
        for (const auto generation : InstanceRecords(observation.Context.Identity))
        {
            auto& containing = Records.at(generation);
            if (containing.Generation == previous->Generation || !containing.Active ||
                !containing.Latest.Context.Identity.SameInstance(observation.Context.Identity) ||
                containing.LastSeenMs > previous->LastSeenMs || previous->LastSeenMs - containing.LastSeenMs > 1000)
            {
                continue;
            }
            const auto& range = containing.Latest.Range;
            if (range.Contains(observation.Range.Address) &&
                observation.Range.Size <= range.Size - (observation.Range.Address - range.Address) &&
                previous->Sources.size() < 16)
            {
                previous->Sources[L"containing:" + containing.Latest.Context.Source] = containing.Latest;
                previous->DependencyGroups.insert(containing.Latest.Context.DependencyGroup);
            }
        }
        // Keep source observations separately: VAD and PTE are not independent
        // evidence of execution, and an older source never supplies current PFNs.
        if (previous->Sources.size() < 16 || previous->Sources.count(observation.Context.Source) != 0)
        {
            previous->Sources[observation.Context.Source] = previous->Latest;
            previous->DependencyGroups.insert(observation.Context.DependencyGroup);
        }
        return previous->Generation;
    }

    const ExecutableRegionRecord* Find(const ObservationIdentity& identity, uint64_t address, uint64_t nowMs,
        uint64_t referenceMs = 0) const
    {
        if (referenceMs > nowMs) { return nullptr; }
        const ExecutableRegionRecord* result = nullptr;
        for (const auto generation : InstanceRecords(identity))
        {
            const auto& record = Records.at(generation);
            if ((!record.Active && referenceMs == 0) || !record.IdentityAssertions.CompatibleWith(identity) ||
                !record.Latest.Range.Contains(address)) { continue; }
            // A newer containing range can win the current lookup. It cannot
            // order an earlier reference across a retained split at this address.
            if (referenceMs != 0 && record.ReplacesGeneration != 0 &&
                referenceMs <= record.FirstSeenMs && record.FirstSeenMs <= nowMs) { return nullptr; }
            if (record.Active && nowMs >= record.LastSeenMs &&
                nowMs - record.LastSeenMs <= 30000 &&
                (result == nullptr || record.LastSeenMs > result->LastSeenMs ||
                    (record.LastSeenMs == result->LastSeenMs && record.Latest.Range.Size < result->Latest.Range.Size)))
            {
                result = &record;
            }
        }
        if (result != nullptr && referenceMs != 0 && result->FirstSeenMs > referenceMs) { return nullptr; }
        return result;
    }

    // A committed allocation query has no page bytes or execution observation of its own.
    // Keep its measured base and clock separate from Latest, Sources and the byte-read timestamp.
    void ObserveCommittedBase(const ObservationIdentity& identity, const ObservationRange& page, uint64_t base,
        uint64_t beginMs, uint64_t endMs)
    {
        if (!beginMs || endMs < beginMs || !base || base > page.Address || page.Size != 4096 ||
            (base & 4095) || (page.Address & 4095) || !identity.HasCanonicalKey()) { return; }
        auto assertions = identity;
        if (!MergeInstanceAssertions(assertions)) { return; }
        for (const auto generation : InstanceRecords(identity))
        {
            auto& record = Records.at(generation);
            const auto& range = record.Latest.Range;
            if (!record.Active || record.FirstSeenMs > beginMs || range.Address != page.Address || range.Size != page.Size) { continue; }
            auto& known = record.Mapping.AllocationBase;
            if (known.Differs(base)) { RetireRange(identity, page, endMs); }
            else if (record.LastSeenMs <= beginMs && known.TickMs <= beginMs)
            {
                known = {true, base, endMs, 0, L"VirtualQueryEx", beginMs};
            }
            return;
        }
    }

    void RetireRange(const ObservationIdentity& identity, const ObservationRange& range, uint64_t nowMs = 0)
    {
        if (range.Size == 0 || range.Address > UINT64_MAX - range.Size || !identity.HasCanonicalKey())
        {
            return;
        }
        const auto instance = ByInstance.find(InstanceKey(identity));
        if (instance == ByInstance.end()) { return; }
        ObservationIdentity assertions = identity;
        if (!MergeInstanceAssertions(assertions)) { return; }
        bool tracked = false;
        for (const auto generation : instance->second.Generations)
        {
            auto& record = Records.at(generation);
            const auto& old = record.Latest.Range;
            if (!old.Overlaps(range)) { continue; }
            tracked = true;
            // A delayed query cannot end a generation first seen after the call.
            if (!record.Active || (nowMs && record.FirstSeenMs > nowMs)) { continue; }
            record.Active = false;
            record.RetiredAtMs = (std::max)({nowMs, record.LastSeenMs, record.Mapping.AllocationBase.TickMs});
            const auto start = (std::max)(old.Address, range.Address);
            record.RetiredRange = {start, (std::min)(old.Address + old.Size, range.Address + range.Size) - start};
            if (nowMs && record.RetiredAtMs > nowMs)
            {
                // Preserve the later cutoff for this intersection if the retired record is evicted.
                instance->second.RememberGap(record.RetiredRange, record.RetiredAtMs);
            }
        }
        if (nowMs && (tracked || std::any_of(instance->second.Gaps.begin(), instance->second.Gaps.end(),
            [&](const Gap& gap) { return gap.Range.Overlaps(range); })))
        {
            instance->second.RememberGap(range, nowMs);
        }
    }

    bool LinkAddress(const ObservationIdentity& identity, uint64_t slot, uint64_t target,
        const std::wstring& role, uint64_t nowMs, ExecutableRegionLink* output = nullptr, uint64_t referenceMs = 0)
    {
        const auto destination = Find(identity, target, nowMs, referenceMs);
        if (destination == nullptr)
        {
            return false;
        }
        const auto source = Find(identity, slot, nowMs, referenceMs);
        ExecutableRegionLink link;
        link.FromGeneration = source != nullptr ? source->Generation : 0;
        link.ToGeneration = destination->Generation;
        link.TimestampMs = nowMs;
        link.Slot = slot;
        link.Target = target;
        link.Relation = ObservationRelation::Address;
        link.Role = role;
        if (Links.size() >= 4096)
        {
            Links.erase(Links.begin());
            ++LinksEvicted;
        }
        Links.push_back(link);
        if (output != nullptr)
        {
            *output = link;
        }
        return true;
    }

    static ObservationRelation Correlate(const ExecutableRegionRecord& a, const ExecutableRegionRecord& b)
    {
        const auto& x = a.Latest;
        const auto& y = b.Latest;
        const uint64_t age = a.LastSeenMs > b.LastSeenMs ? a.LastSeenMs - b.LastSeenMs : b.LastSeenMs - a.LastSeenMs;
        const bool sameBoot = !x.Context.Identity.BootId.empty() && x.Context.Identity.BootId == y.Context.Identity.BootId;
        const bool sameContent = x.ContentSha256.size() == 64 && x.ContentSha256 == y.ContentSha256 &&
            x.ContentBytes != 0 && x.ContentBytes == y.ContentBytes;
        if (a.Active && b.Active && sameBoot && age <= 1000 && sameContent)
        {
            if (x.Context.PfnKnown && y.Context.PfnKnown && x.Context.Pfn == y.Context.Pfn &&
                x.ContentBytes == 4096 && (x.Range.Address & 4095) == 0 && (y.Range.Address & 4095) == 0)
            {
                return ObservationRelation::PhysicalPage;
            }
            return ObservationRelation::Content;
        }
        return ObservationRelation::Temporal;
    }

    const std::map<uint64_t, ExecutableRegionRecord>& Snapshot() const
    {
        return Records;
    }

    uint64_t Evicted = 0;
    uint64_t Rejected = 0;
    uint64_t StaleObservations = 0;
    uint64_t IdentityConflicts = 0;
    uint64_t LinksEvicted = 0;

private:
    using ProcessKey = ObservationIdentity::Key;
    struct Gap
    {
        ObservationRange Range;
        uint64_t ThroughMs;
    };
    struct InstanceHistory
    {
        std::set<uint64_t> Generations;
        std::list<Gap> Gaps;

        void RememberGap(const ObservationRange& range, uint64_t throughMs)
        {
            for (auto& gap : Gaps)
            {
                if (gap.Range.Address == range.Address && gap.Range.Size == range.Size)
                {
                    gap.ThroughMs = (std::max)(gap.ThroughMs, throughMs);
                    return;
                }
            }
            Gaps.push_back({range, throughMs});
            TrimGaps();
        }

        void TrimGaps()
        {
            if (Gaps.size() > Generations.size())
            {
                // These bounds only withhold late input. Under pressure, cover
                // both oldest gaps instead of allowing a retired page to revive.
                const auto earlier = [](const Gap& a, const Gap& b) { return a.ThroughMs < b.ThroughMs; };
                const auto oldest = std::min_element(Gaps.begin(), Gaps.end(), earlier);
                const auto range = oldest->Range;
                Gaps.erase(oldest);
                auto& next = *std::min_element(Gaps.begin(), Gaps.end(), earlier);
                const auto start = (std::min)(range.Address, next.Range.Address);
                const auto end = (std::max)(range.Address + range.Size, next.Range.Address + next.Range.Size);
                next.Range = {start, end - start};
            }
        }
    };
    static ProcessKey InstanceKey(const ObservationIdentity& identity)
    {
        return identity.CanonicalKey();
    }
    const std::set<uint64_t>& InstanceRecords(const ObservationIdentity& identity) const
    {
        static const std::set<uint64_t> empty;
        const auto found = ByInstance.find(InstanceKey(identity));
        return found == ByInstance.end() ? empty : found->second.Generations;
    }
    bool MergeInstanceAssertions(ObservationIdentity& assertions) const
    {
        for (const auto generation : InstanceRecords(assertions))
        {
            if (!assertions.MergeAssertions(Records.at(generation).IdentityAssertions)) { return false; }
        }
        return true;
    }
    size_t Capacity;
    std::wstring CatalogScope;
    uint64_t NextGeneration = 0;
    std::map<uint64_t, ExecutableRegionRecord> Records;
    std::map<ProcessKey, InstanceHistory> ByInstance;
    // Same timestamp ties keep the original lowest-generation eviction order.
    std::set<std::pair<uint64_t, uint64_t>> LastSeenOrder;
    std::vector<ExecutableRegionLink> Links;
};

inline bool ExecutableRegionCatalogSelfTest()
{
    ExecutableRegionCatalog catalog(4);
    ExecutableRegionObservation region;
    region.Context.Identity.BootId = L"test_boot";
    region.Context.Identity.ProcessId = 45;
    region.Context.Identity.CreateTime = 100;
    region.Context.Source = L"pte";
    region.Context.DependencyGroup = L"page_tables";
    region.Context.MonotonicMs = 20;
    region.Context.PfnKnown = true;
    region.Context.Pfn = 12;
    region.Range = {0x1000, 4096};
    region.Executable = true;
    region.CopyOnWrite = true;
    region.SessionUnverified = true;
    bool changed = false;
    const uint64_t first = catalog.Observe(region, &changed);
    bool ok = first != 0 && changed && catalog.Snapshot().at(first).Latest.Context.Ownership == CodeOwnership::Unknown;
    const auto identity = region.Context.Identity;
    ExecutableRegionLink link;
    ok = ok && catalog.LinkAddress(identity, 0x8000, 0x1200, L"vtable", 21, &link) &&
        link.ToGeneration == first && !link.ExecutionObserved;
    region.Context.Pfn = 13;
    const uint64_t remap = catalog.Observe(region);
    ok = ok && remap != first && !catalog.Snapshot().at(first).Active;
    region.Context.Identity.CreateTime = 101;
    const uint64_t reuse = catalog.Observe(region);
    ok = ok && reuse != remap && catalog.Find(identity, 0x1200, 21)->Generation == remap;
    catalog.RetireRange(identity, region.Range);
    ok = ok && catalog.Find(identity, 0x1200, 21) == nullptr;
    region.ContentSha256 = std::wstring(64, L'a');
    region.ContentBytes = 4096;
    catalog.Observe(region);
    auto a = catalog.Snapshot().at(reuse);
    auto b = a;
    b.Latest.Context.Identity.ProcessId = 0;
    ok = ok && ExecutableRegionCatalog::Correlate(a, b) == ObservationRelation::PhysicalPage;
    b.Latest.ContentSha256[0] = L'b';
    ok = ok && ExecutableRegionCatalog::Correlate(a, b) == ObservationRelation::Temporal;
    b = a;
    b.LastSeenMs += 1001;
    ok = ok && ExecutableRegionCatalog::Correlate(a, b) == ObservationRelation::Temporal;
    for (uint64_t i = 0; i < 8; ++i)
    {
        region.Range.Address += 4096;
        catalog.Observe(region);
    }
    ok = ok && catalog.Evicted != 0 && catalog.Snapshot().size() == 4;
    ExecutableRegionCatalog ordered;
    region.Range = {0x10000, 0x4000};
    region.Context.MonotonicMs = 1000;
    const uint64_t current = ordered.Observe(region);
    region.Context.MonotonicMs = 900;
    const uint64_t delayed = ordered.Observe(region);
    ok = ok && delayed == 0 && ordered.Snapshot().at(current).Active &&
        ordered.Find(region.Context.Identity, 0x11000, 1001)->Generation == current;
    ordered.RetireRange(region.Context.Identity, {0x11000, 0x1000}, 1001);
    ok = ok && ordered.Find(region.Context.Identity, 0x11000, 1001) == nullptr;
    region.Range = {0x11000, 0x1000};
    ok = ok && ordered.Observe(region) == 0;
    region.Context.MonotonicMs = 1002;
    const uint64_t fresh = ordered.Observe(region);
    ok = ok && fresh != 0 && ordered.Find(region.Context.Identity, 0x11000, 1002)->Generation == fresh;
    ok = ok && !ordered.LinkAddress(region.Context.Identity, 0, 0x11000, L"stale_reference", 1003, nullptr, 1000);
    ExecutableRegionCatalog nested;
    region.Range = {0x20000, 4096};
    region.Context.MonotonicMs = 1000;
    nested.Observe(region);
    region.Range.Size = 16384;
    region.Context.MonotonicMs = 2000;
    const uint64_t containing = nested.Observe(region);
    ok = ok && nested.Find(region.Context.Identity, 0x20000, 2001)->Generation == containing;
    region.Range.Size = 4096;
    region.Context.MonotonicMs = 1500;
    ok = ok && nested.Observe(region) == 0;
    ExecutableRegionCatalog indexed(3);
    region.Context.MonotonicMs = 3000;
    region.Context.Identity = identity;
    const auto firstIndexed = indexed.Observe(region);
    region.Context.Identity.ProcessId += 1;
    const auto otherIndexed = indexed.Observe(region);
    region.Context.Identity.CreateTime += 1;
    indexed.Observe(region);
    // Refresh the oldest record, then force an eviction at the same timestamp.
    region.Context.Identity = identity;
    region.Context.MonotonicMs = 3001;
    ok = ok && indexed.Observe(region) == firstIndexed;
    region.Context.Identity.BootId = L"next_boot";
    indexed.Observe(region);
    ok = ok && indexed.Snapshot().count(otherIndexed) == 0 && indexed.Snapshot().count(firstIndexed) == 1;
    indexed.RetireRange(identity, region.Range, 3002);
    ok = ok && indexed.Find(identity, region.Range.Address, 3002) == nullptr;
    region.Context.Identity = identity;
    region.Context.Identity.ProcessId = 0;
    region.Context.MonotonicMs = 3003;
    const auto kernelIndexed = indexed.Observe(region);
    region.Context.Identity.CreateTime += 99;
    ok = ok && indexed.Observe(region) == kernelIndexed;
    auto qualifier = region.Context.Identity;
    qualifier.Eprocess = 0xFFFF800000001000ull;
    ok = ok && indexed.Find(qualifier, region.Range.Address, 3003) != nullptr;
    return ok;
}
