#pragma once

#include "../user/ExecutableRegionCatalog.h"

inline bool RegionRetirementSelfTest()
{
    ExecutableRegionCatalog catalog;
    ExecutableRegionObservation row;
    row.Context.Identity = {L"catalog-test", 42, 1};
    row.Context.Identity.Eprocess = 123;
    row.Executable = true;
    const auto& identity = row.Context.Identity;
    const ObservationRange outer{0x10000, 0x4000}, neighbor{0x10000, 4096}, page{0x11000, 4096}, third{0x12000, 4096};
    const auto observe = [&](const ObservationRange& range, uint64_t tick)
    {
        row.Range = range;
        row.Context.MonotonicMs = tick;
        return catalog.Observe(row);
    };
    const auto broad = observe(outer, 5);
    const auto beside = observe(neighbor, 6);
    const auto first = observe(page, 7);
    ExecutableRegionLink saved;
    if (!broad || !beside || !first || !catalog.LinkAddress(identity, neighbor.Address, page.Address, L"saved", 7, &saved)) { return false; }
    auto wrong = identity;
    ++wrong.Eprocess;
    catalog.RetireRange(wrong, outer, 10);
    ++wrong.CreateTime;
    catalog.RetireRange(wrong, outer, 11);
    if (!catalog.Snapshot().at(broad).Active || !catalog.Snapshot().at(first).Active) { return false; }
    catalog.RetireRange(identity, page, 12);
    if (catalog.Snapshot().at(broad).Active || catalog.Snapshot().at(first).Active ||
        !catalog.Snapshot().at(beside).Active || saved.FromGeneration != beside || saved.ToGeneration != first ||
        catalog.Find(identity, page.Address, 12) || observe(neighbor, 10) != beside || observe(page, 12)) { return false; }
    const auto next = observe(page, 13);
    if (!next || next == first || observe(page, 16) != next ||
        catalog.LinkAddress(identity, 0, page.Address, L"old", 16, nullptr, 11)) { return false; }
    catalog.RetireRange(identity, page, 12);
    if (!catalog.Snapshot().at(next).Active || catalog.Snapshot().at(first).RetiredAtMs != 12) { return false; }
    // Repeated negative samples can cover only part of an already retired aggregate.
    catalog.RetireRange(identity, third, 20);
    catalog.RetireRange(identity, third, 24);
    if (observe(third, 23) || observe(third, 24) || !observe(third, 25) ||
        observe(neighbor, 22) != beside || observe(page, 22) != next) { return false; }
    // The delayed result falls inside a previously published observation epoch.
    catalog.RetireRange(identity, page, 17);
    if (catalog.Snapshot().at(next).Active || catalog.Snapshot().at(next).RetiredAtMs != 22 ||
        observe(page, 22) || saved.ToGeneration != first) { return false; }
    const auto fresh = observe(page, 23);
    if (!fresh || fresh == next || !catalog.LinkAddress(identity, 0, page.Address, L"fresh", 24, nullptr, 23)) { return false; }

    ExecutableRegionCatalog bounded(1);
    row.Range = outer;
    row.Context.MonotonicMs = 1;
    if (!bounded.Observe(row)) { return false; }
    bounded.RetireRange(identity, neighbor, 10);
    bounded.RetireRange(identity, page, 20);
    bounded.RetireRange(identity, third, 30);
    row.Range = page;
    row.Context.MonotonicMs = 19;
    if (bounded.Observe(row)) { return false; }
    row.Range = {outer.Address + 3 * 4096, 4096};
    if (!bounded.Observe(row) || bounded.Snapshot().size() != 1) { return false; }
    bounded.RetireRange(identity, page, 35);
    row.Range = page;
    row.Context.MonotonicMs = 34;
    if (bounded.Observe(row)) { return false; }
    row.Context.MonotonicMs = 36;
    if (!bounded.Observe(row)) { return false; }

    // A delayed conflicting base closes the page through the latest verified query.
    // A neighboring observation may evict the retired record before a delayed read arrives.
    ExecutableRegionCatalog delayed(1);
    row.Context.MonotonicMs = 10;
    const auto original = delayed.Observe(row);
    if (!original) { return false; }
    delayed.ObserveCommittedBase(identity, page, neighbor.Address, 30, 31);
    delayed.ObserveCommittedBase(identity, page, page.Address, 15, 20);
    if (delayed.Snapshot().at(original).Active || delayed.Snapshot().at(original).RetiredAtMs != 31) { return false; }
    row.Range = neighbor;
    row.Context.MonotonicMs = 40;
    if (!delayed.Observe(row) || delayed.Snapshot().count(original)) { return false; }
    row.Range = page;
    for (const auto tick : {25ull, 31ull})
    {
        row.Context.MonotonicMs = tick;
        if (delayed.Observe(row)) { return false; }
    }
    row.Context.MonotonicMs = 32;
    return delayed.Observe(row) != 0;
}

inline bool SparseRegionGenerationSelfTest()
{
    if (!RegionRetirementSelfTest()) { return false; }
    ExecutableRegionObservation sample;
    sample.Context.Identity.BootId = L"catalog-test";
    sample.Context.Identity.ProcessId = 42;
    sample.Context.Identity.CreateTime = 1;
    sample.Range = {0x4000, 4096};
    sample.Executable = true;
    sample.ContentSha256.assign(64, L'a');
    sample.ContentBytes = 4096;
    const auto identity = sample.Context.Identity;
    for (unsigned field = 0; field != 3; ++field)
    {
        ExecutableRegionCatalog catalog;
        auto row = sample;
        row.Context.Source = L"same";
        row.Context.MonotonicMs = 1;
        row.Context.PfnKnown = field == 0;
        row.Context.AllocationBase = field == 1 ? 0x3000 : 0;
        row.BackingObject = field == 2 ? 81 : 0;
        bool changed = false;
        const auto first = catalog.Observe(row, &changed);
        if (!first || !changed) { return false; }
        row.Context.MonotonicMs = 2;
        row.Context.PfnKnown = false;
        row.Context.AllocationBase = row.BackingObject = 0;
        if (catalog.Observe(row, &changed) != first || !changed) { return false; }
        row.Context.Pfn = 999;
        if (catalog.Observe(row, &changed) != first || changed) { return false; }
    }
    for (unsigned mask = 0; mask != 8; ++mask)
    {
        ExecutableRegionCatalog catalog(mask == 7 ? 1 : 4);
        auto row = sample;
        const auto observe = [&](uint64_t tick, const std::wstring& source)
        {
            row.Context.MonotonicMs = tick;
            row.Context.Timestamp = tick * 100;
            row.Context.Source = source;
            return catalog.Observe(row);
        };
        row.Context.PfnKnown = true; // Zero is an observed PFN.
        const auto first = observe(10, L"pte");
        row.Context.PfnKnown = false;
        row.Context.Pfn = 999; // Ignore the numeric slot when the flag is clear.
        row.Context.AllocationBase = 0x3000;
        if (!first || observe(11, L"query") != first) { return false; }
        row.Context.AllocationBase = 0;
        row.BackingObject = 81;
        if (observe(12, L"vad") != first) { return false; }
        row.BackingObject = 0;
        if (observe(13, L"pte") != first) { return false; }
        for (uint64_t tick = 14; tick < 32; ++tick)
        {
            if (observe(tick, std::to_wstring(tick)) != first) { return false; }
        }
        const auto& gap = catalog.Snapshot().at(first);
        if (gap.Latest.Context.PfnKnown || gap.Latest.Context.AllocationBase || gap.Latest.BackingObject ||
            gap.Sources.size() != 16 || gap.Sources.at(L"pte").Context.PfnKnown) { return false; }
        auto peer = gap;
        peer.Latest.Context.Pfn = 0;
        peer.Latest.Context.PfnKnown = true;
        if (ExecutableRegionCatalog::Correlate(gap, peer) != ObservationRelation::Content) { return false; }
        ExecutableRegionLink historical;
        if (!catalog.LinkAddress(identity, 0, 0x4000, L"saved", 32, &historical, 32)) { return false; }

        row.Context.PfnKnown = mask == 0 || (mask & 1) != 0;
        row.Context.Pfn = (mask & 1) ? 17 : 0;
        row.Context.AllocationBase = (mask & 2) ? 0x2000 : (mask == 0 ? 0x3000 : 0);
        row.BackingObject = (mask & 4) ? 82 : (mask == 0 ? 81 : 0);
        row.Context.Source = L"final";
        row.Context.MonotonicMs = 40;
        row.Context.Timestamp = 4000;
        ExecutableRegionMappingEvidence prior;
        const auto current = catalog.Observe(row, nullptr, &prior);
        if (!current || (current != first) != (mask != 0) || historical.ToGeneration != first ||
            prior.Pfn.Known != ((mask & 1) != 0) || prior.AllocationBase.Known != ((mask & 2) != 0) ||
            prior.BackingObject.Known != ((mask & 4) != 0)) { return false; }
        if (!mask) { continue; }
        if ((prior.Pfn.Known && (prior.Pfn.Value != 0 || prior.Pfn.TickMs != 10 || prior.Pfn.Source != L"pte")) ||
            (prior.AllocationBase.Known && (prior.AllocationBase.Value != 0x3000 || prior.AllocationBase.TickMs != 11)) ||
            (prior.BackingObject.Known && (prior.BackingObject.Value != 81 || prior.BackingObject.TickMs != 12)) ||
            catalog.Snapshot().at(current).ReplacesGeneration != first ||
            catalog.LinkAddress(identity, 0, 0x4000, L"delayed", 41, nullptr, 32) ||
            catalog.LinkAddress(identity, 0, 0x4000, L"same_tick", 41, nullptr, 40) ||
            !catalog.LinkAddress(identity, 0, 0x4000, L"verified", 40) ||
            catalog.Observe(row, nullptr, &prior) != 0 || prior.Pfn.Known || prior.AllocationBase.Known ||
            prior.BackingObject.Known) { return false; }
        // Fields absent at the split start with no predecessor constraints.
        row.Context.PfnKnown = true;
        row.Context.Pfn = 17;
        row.Context.AllocationBase = 0x2000;
        row.BackingObject = 82;
        if (observe(41, L"more") != current ||
            !catalog.LinkAddress(identity, 0, 0x4000, L"later", 42, nullptr, 41)) { return false; }
    }

    ExecutableRegionCatalog nested;
    auto outer = sample;
    outer.Range = {0x3000, 8192};
    outer.Context.Source = L"outer";
    outer.Context.PfnKnown = true;
    outer.Context.Pfn = 21;
    outer.Context.MonotonicMs = 10;
    const auto parent = nested.Observe(outer);
    sample.Context.MonotonicMs = 11;
    const auto child = nested.Observe(sample);
    if (!child || child == parent || nested.Snapshot().at(child).Sources.count(L"containing:outer") == 0) { return false; }
    sample.Context.PfnKnown = true;
    sample.Context.Pfn = 22;
    sample.Context.MonotonicMs = 12;
    if (nested.Observe(sample) != child || !nested.Snapshot().at(parent).Active) { return false; }
    sample.Context.PfnKnown = false;
    sample.Context.MonotonicMs = 13;
    if (nested.Observe(sample) != child) { return false; }
    sample.Context.PfnKnown = true;
    sample.Context.Pfn = 23;
    sample.Context.MonotonicMs = 14;
    const auto successor = nested.Observe(sample);
    outer.Context.MonotonicMs = 15;
    if (!successor || successor == child || nested.Observe(outer) != parent) { return false; }
    ExecutableRegionLink link;
    return !nested.LinkAddress(identity, 0x3000, 0x4000, L"old_target", 16, nullptr, 13) &&
        !nested.LinkAddress(identity, 0x3000, 0x4000, L"future", 16, nullptr, 17) &&
        nested.LinkAddress(identity, 0x4000, 0x3000, L"old_slot", 16, &link, 13) &&
        link.FromGeneration == 0 && link.ToGeneration == parent &&
        nested.LinkAddress(identity, 0x3000, 0x4000, L"fresh", 16, &link) && link.ToGeneration == parent;
}
