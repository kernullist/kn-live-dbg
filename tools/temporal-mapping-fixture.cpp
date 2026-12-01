#include "../user/EvidenceMapping.h"
#include "../user/EvidenceBundle.h"
#include "../user/KmonHuntingJson.h"
#include "../user/ObservationWindows.h"
#include "../user/AnalystSnapshot.h"

#include <filesystem>
#include <iostream>
#include <memory>

namespace
{
    struct Release
    {
        void operator()(void* p) const { VirtualFree(p, 0, MEM_RELEASE); }
    };

    bool FillPage(void* address)
    {
        auto* page = static_cast<uint8_t*>(VirtualAlloc(address, 4096, MEM_COMMIT, PAGE_READWRITE));
        if (page != address || !page) { return false; }
        for (size_t i = 0; i < 4096; ++i) { page[i] = static_cast<uint8_t>(i); }
        DWORD previous = 0;
        return VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &previous) != FALSE;
    }

    bool SetPagePattern(void* address, int label)
    {
        DWORD previous = 0;
        if (!VirtualProtect(address, 4096, PAGE_READWRITE, &previous) || previous != PAGE_EXECUTE_READ) { return false; }
        auto* marker = static_cast<uint8_t*>(address);
        for (size_t i = 0; i < 4096; ++i)
        {
            bool different = false;
            switch (label)
            {
            case 12: break;
            case 13: case 14: different = i == 127 || i == 2333 || i == 2334; break;
            case 15: different = i < 2 || i == 4095; break;
            case 16: different = true; break;
            default: different = label % 2 == 1 && i % 2 == 0; break;
            }
            marker[i] = static_cast<uint8_t>(i ^ static_cast<size_t>(different));
        }
        return VirtualProtect(address, 4096, previous, &previous) != FALSE;
    }

    bool CheckFreeQueryBounds(const ExecutableRegionObservation& read, const CatalogAllocationSample& native)
    {
        ExecutableRegionCatalog catalog;
        const auto generation = catalog.Observe(read);
        if (!generation || native.State != MEM_FREE || read.Context.MonotonicMs >= native.BeginMs) { return false; }
        const auto withheld = [&](CatalogAllocationSample query)
        {
            ExecutableRegionCatalog trial;
            const auto saved = trial.Observe(read);
            if (!saved) { return false; }
            FinishCatalogPageRead(trial, read, 0, {}, read.Range.Address, query);
            return trial.Snapshot().at(saved).Active;
        };
        auto query = native;
        ++query.ProcessId;
        if (!withheld(query)) { return false; }
        query = native;
        ++query.ProcessCreated;
        if (!withheld(query)) { return false; }
        query = native;
        query.EndMs = query.BeginMs - 1;
        if (!withheld(query)) { return false; }
        query = native;
        query.BeginMs = query.EndMs = read.Context.MonotonicMs - 1;
        if (!withheld(query)) { return false; }
        query = native;
        query.QueryAddress += 4096;
        if (!withheld(query)) { return false; }
        query = native;
        query.RegionBase = UINT64_MAX - 4095;
        if (!withheld(query)) { return false; }
        query = native;
        --query.RegionBytes;
        if (!withheld(query)) { return false; }
        query = native;
        query.AllocationBase = native.QueryAddress;
        if (!withheld(query)) { return false; }
        query = native;
        query.State = MEM_RESERVE;
        if (!withheld(query)) { return false; }
        query = native;
        query.State = MEM_COMMIT;
        query.AllocationBase = native.QueryAddress;
        if (!withheld(query)) { return false; }
        query = native;
        query.BeginMs = query.EndMs = read.Context.MonotonicMs;
        const auto absent = FinishCatalogPageRead(catalog, read, generation, {}, read.Range.Address, query);
        return absent.CaptureId.empty() && !catalog.Snapshot().at(generation).Active &&
            catalog.Snapshot().at(generation).RetiredAtMs == query.EndMs;
    }

    bool CheckCommittedQueryBounds(ExecutableRegionObservation read, const CatalogAllocationSample& native)
    {
        ExecutableRegionCatalog catalog;
        read.Context.MonotonicMs = 10;
        read.Context.AllocationBase = 0;
        const auto generation = catalog.Observe(read);
        if (!generation || !native.AllocationBase || native.AllocationBase >= read.Range.Address) { return false; }
        const auto& record = catalog.Snapshot().at(generation);
        const auto& field = record.Mapping.AllocationBase;
        auto foreign = read.Context.Identity;
        ++foreign.CreateTime;
        catalog.ObserveCommittedBase(foreign, read.Range, native.AllocationBase, 11, 13);
        catalog.ObserveCommittedBase(read.Context.Identity, {read.Range.Address + 4096, 4096}, native.AllocationBase, 11, 13);
        catalog.ObserveCommittedBase(read.Context.Identity, read.Range, native.AllocationBase, 9, 12);
        if (field.Known) { return false; }
        catalog.ObserveCommittedBase(read.Context.Identity, read.Range, native.AllocationBase, 11, 13);
        if (!field.Known || field.Value != native.AllocationBase || field.Source != L"VirtualQueryEx" ||
            field.QueryBeginMs != 11 || field.TickMs != 13 || field.Timestamp || record.LastSeenMs != 10 ||
            record.Latest.Context.AllocationBase || record.Sources.size() != 1) { return false; }
        read.Context.AllocationBase = read.Range.Address;
        for (const auto tick : {12ull, 13ull})
        {
            read.Context.MonotonicMs = tick;
            if (catalog.Observe(read) || !record.Active) { return false; }
        }
        read.Context.MonotonicMs = 14;
        ExecutableRegionMappingEvidence previous;
        const auto next = catalog.Observe(read, nullptr, &previous);
        if (!next || next == generation || record.Active || previous.AllocationBase.QueryBeginMs != 11 ||
            previous.AllocationBase.TickMs != 13 || previous.AllocationBase.Value != native.AllocationBase) { return false; }
        catalog.ObserveCommittedBase(read.Context.Identity, read.Range, native.AllocationBase, 11, 13);
        return catalog.Snapshot().at(next).Active && !catalog.Snapshot().at(next).Mapping.AllocationBase.QueryBeginMs;
    }
}

int WriteMappingFixtures(const std::filesystem::path& root, const std::wstring& mode)
{
    const bool pageContent = mode == L"--write-page-content";
    const bool history = mode == L"--write-mapping-history";
    const bool queryOrder = mode == L"--write-allocation-order";
    const bool allocationCases = mode == L"--write-allocation-bases" || history || queryOrder;
    SYSTEM_INFO machine{};
    GetSystemInfo(&machine);
    const auto granularity = machine.dwAllocationGranularity;
    if (machine.dwPageSize != 4096 || granularity < 8192) { return 1; }
    std::unique_ptr<void, Release> allocation(VirtualAlloc(nullptr, 2ull * granularity, MEM_RESERVE, PAGE_NOACCESS));
    if (!allocation) { return 1; }
    auto page = reinterpret_cast<uintptr_t>(allocation.get()) + granularity;
    if (!FillPage(reinterpret_cast<void*>(page))) { return 1; }
    const auto identity = ObserveProcessIdentity(GetCurrentProcessId(), GetCurrentProcess());
    const auto receipts = (root / L"case-mapping-generations").wstring();
    std::filesystem::create_directories(root / L"cases");
    ExecutableRegionCatalog first(NewEvidenceScope()), restarted(NewEvidenceScope());
    // Deliberate duplicate catalog identity is used only for the contradictory input.
    ExecutableRegionCatalog collision(first.Scope());
    KmonHuntIndex firstIndex, restartIndex, collisionIndex;
    uint64_t last = 0;
    const auto record = [&](int label, ExecutableRegionCatalog& catalog, uintptr_t address)
    {
        while (GetTickCount64() <= last) { Sleep(1); }
        EvidenceBundle b;
        b.Acquisition = L"local_user_reader";
        b.CollectionId = catalog.Scope();
        b.Origin = {catalog.Scope(), NewEvidenceScope(), identity.BootId, label == 10 ? 2u : 0u};
        b.CaptureStartedMs = GetTickCount64();
        b.ReferenceConsistent = true;
        MEMORY_BASIC_INFORMATION mbi{};
        const auto ptr = reinterpret_cast<const void*>(address);
        std::vector<uint8_t> bytes(4096);
        SIZE_T read = 0;
        uint64_t begin = GetTickCount64();
        if (VirtualQueryEx(GetCurrentProcess(), ptr, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.Protect != PAGE_EXECUTE_READ) { return false; }
        uint64_t end = GetTickCount64();
        const auto referenceBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        if (!ReadProcessMemory(GetCurrentProcess(), ptr, bytes.data(), bytes.size(), &read) || read != bytes.size()) { return false; }
        const auto readTick = GetTickCount64();
        const auto readFileTime = ObservationFileTime();
        const bool interrupted = allocationCases && (label == 14 || label == 15 || label == 18 || label == 20);
        if (interrupted)
        {
            while (GetTickCount64() <= readTick) { Sleep(1); }
            if (label == 14)
            {
                if (!VirtualFree(allocation.get(), 4096, MEM_DECOMMIT)) { return false; }
            }
            else { allocation.reset(); }
            if (label == 18 || label == 20)
            {
                allocation.reset(VirtualAlloc(reinterpret_cast<void*>(page), granularity, MEM_RESERVE, PAGE_NOACCESS));
                if (reinterpret_cast<uintptr_t>(allocation.get()) != page) { return false; }
                if (label == 20 && !FillPage(allocation.get())) { return false; }
            }
        }
        if (allocationCases)
        {
            while (GetTickCount64() <= readTick) { Sleep(1); }
            begin = GetTickCount64();
            if (VirtualQueryEx(GetCurrentProcess(), ptr, &mbi, sizeof(mbi)) != sizeof(mbi)) { return false; }
            end = GetTickCount64();
            const DWORD expectedState = label == 15 ? MEM_FREE : (label == 14 || label == 18) ? MEM_RESERVE : MEM_COMMIT;
            if (mbi.State != expectedState) { return false; }
        }
        if (interrupted && label != 20)
        {
            if (label == 15) { allocation.reset(VirtualAlloc(reinterpret_cast<void*>(page), granularity, MEM_RESERVE, PAGE_NOACCESS)); }
            if (reinterpret_cast<uintptr_t>(allocation.get()) != page || !FillPage(allocation.get())) { return false; }
        }
        const auto allocationSample = allocationCases && label == 13 ? CatalogAllocationSample{} :
            CaptureCatalogAllocation(GetCurrentProcess(), address, mbi, begin, end);
        KmonHuntReference ref;
        ref.Context.Identity = identity;
        // The ordinary mapping/content fixtures use the query that prepared their original reference.
        // Allocation-order controls deliberately omit that known value on the three live catalog reads.
        const bool reportReadBase = queryOrder ? (label == 23 || label == 24) : (!allocationCases || interrupted);
        if (reportReadBase) { ref.Context.AllocationBase = referenceBase; }
        ref.Context.AddressSpace = AddressSpaceDescriptor::FromPagingLevels(4); // Explicit fixture address contract.
        if (label == 11) { ref.Context.AddressSpace = {}; }
        if (label == 8) { ref.Context.Identity.SessionKnown = false; ref.Context.Identity.SessionId = 0; }
        ref.Context.Source = ref.Role = L"owned_mapping_sample";
        ref.Context.DependencyGroup = L"mapping_metadata";
        ref.Context.Ownership = CodeOwnership::UnownedExecutable;
        ref.Context.MonotonicMs = readTick;
        ref.Context.Timestamp = ref.ReferenceTimestamp = readFileTime;
        ref.Address = ref.Root = address + static_cast<unsigned>(label);
        ref.PageSha256 = ContentHash::Bytes(bytes);
        ref.PageComparable = KmonComparablePage(bytes);
        ExecutableRegionObservation pageSample;
        pageSample.Context = ref.Context;
        pageSample.Context.AllocationBase = CatalogReadAllocationBase(ref.Context, address);
        pageSample.Range = {address, bytes.size()};
        pageSample.Executable = true;
        pageSample.ContentBytes = bytes.size();
        pageSample.ContentSha256 = ref.PageSha256;
        const auto generation = catalog.Observe(pageSample);
        if (!generation) { return false; }
        const auto& entry = catalog.Snapshot().at(generation);
        ref.Context.MappingGeneration = generation;
        ref.Context.Mapping = entry.Latest.Context.Mapping;
        if (allocationCases && label == 15 && !CheckFreeQueryBounds(pageSample, allocationSample)) { return false; }
        if (queryOrder && label == 19 && !CheckCommittedQueryBounds(pageSample, allocationSample)) { return false; }
        const auto sample = FinishCatalogPageRead(catalog, pageSample, generation, b.Origin.CaptureId, ref.Address, allocationSample);
        auto& index = &catalog == &first ? firstIndex : &catalog == &restarted ? restartIndex : collisionIndex;
        if (!ref.Context.Mapping.AssignedPage(ref.Address) || !index.Observe(ref, GetTickCount64(), &b.Receipt)) { return false; }
        if (pageContent && label >= 12 && label % 2)
        {
            std::vector<uint8_t> head(8);
            if (!ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(ref.Address), head.data(),
                head.size(), &read) || read != head.size()) { return false; }
            b.Spans.push_back({ref.Address, head.size(), L"target_head", L"valid", std::move(head)});
        }
        b.Spans.push_back({address, bytes.size(), L"target_page", L"valid", bytes});
        last = b.CaptureEndedMs = GetTickCount64();
        if (label == 6) { b.Origin = {}; }
        const auto issue = label == 5 ? IssuedEvidenceMapping{} : IssueEvidenceMapping(sample, b);
        const bool bound = label != 5 && label != 6;
        if (issue.Facts.empty() == bound) { return false; }

        const auto path = (root / L"cases" / (std::to_wstring(label) + L".kncase")).wstring();
        ObservationFilePublication original;
        if (!SaveEvidenceBundle(path, b, nullptr, &original)) { return false; }
        size_t size = 0;
        AllocationPublication supplemental;
        supplemental.Budget = allocationCases && label == 17 ? 0 : 12288;
        const std::wstring status = SaveEvidenceMapping(receipts, path, original.BytesSha256, b, issue, 12288, size, &supplemental);
        if (bound ? (status != L"recorded" || size == 0) : (status != L"no_matching_catalog_sample" || size)) { return false; }
        if (label == 1)
        {
            size_t extra = 1;
            const auto save = [&](const EvidenceBundle& copy, size_t budget)
                { return std::wstring(SaveEvidenceMapping(receipts, path, original.BytesSha256, copy, issue, budget, extra)); };
            auto copy = b;
            copy.Spans[0].Bytes.back() ^= 1;
            if (!IssueEvidenceMapping(sample, copy).Facts.empty() || save(copy, 12288) != L"no_matching_catalog_sample" || extra) { return false; }
            copy = b;
            copy.Spans.push_back(copy.Spans.front());
            if (!IssueEvidenceMapping(sample, copy).Facts.empty()) { return false; }
            copy = b;
            copy.Spans.push_back({ref.Address, 1, L"target_head", L"valid", {0xff}});
            if (!IssueEvidenceMapping(sample, copy).Facts.empty() || save(copy, 12288) != L"no_matching_catalog_sample" || extra) { return false; }
            copy = b;
            copy.Origin.CaptureId = NewEvidenceScope();
            if (!IssueEvidenceMapping(sample, copy).Facts.empty() || save(copy, 12288) != L"no_matching_catalog_sample" || extra) { return false; }
            copy = b;
            ++copy.Receipt.Reference.Context.ArrivalSequence;
            if (save(copy, 12288) != L"no_matching_catalog_sample" || extra || save(b, 1) != L"receipt_budget_exhausted" ||
                extra || save(b, 0) != L"receipt_budget_exhausted" || extra || save(b, 12288) != L"receipt_write_failed" || extra) { return false; }
            if (KmonHuntReferenceJson(ref).find(L"mapping_catalog_scope") == std::wstring::npos ||
                EvidenceBundleJson(b).find(L"mapping_catalog_scope") != std::wstring::npos) { return false; }
            auto incorrect = sample;
            ++incorrect.Allocation.ProcessCreated;
            if (IssueEvidenceMapping(incorrect, b).Allocation.State) { return false; }
            incorrect = sample;
            incorrect.Page.Context.AllocationBase += 4096;
            if (IssueEvidenceMapping(incorrect, b).Allocation.State) { return false; }
            if (allocationCases)
            {
                for (const bool collision : {false, true})
                {
                    const auto trial = root / (collision ? L"occupied" : L"tiny-budget");
                    std::filesystem::create_directories(trial);
                    const auto child = EvidenceAllocationPath(trial.wstring(), path);
                    if (collision && !SaveObservationJson(child, L"{}", nullptr)) { return false; }
                    AllocationPublication optional;
                    optional.Budget = collision ? 12288 : 1;
                    size_t parentBytes = 0;
                    if (std::wstring(SaveEvidenceMapping(trial.wstring(), path, original.BytesSha256, b, issue, 12288, parentBytes, &optional)) != L"recorded" ||
                        !parentBytes || optional.Bytes || std::wstring(optional.Status) != (collision ? L"receipt_write_failed" : L"receipt_budget_exhausted") ||
                        ReadEvidenceMapping(trial.wstring(), path, original.BytesSha256, b).Status != L"bound") { return false; }
                    if (collision)
                    {
                        std::wstring retained;
                        if (!ReadAnalystSnapshot(child, &retained, nullptr) || retained != L"{}") { return false; }
                    }
                    else if (std::filesystem::exists(child)) { return false; }
                }
            }
        }
        const auto nativeBase = mbi.State == MEM_FREE ? 0 : reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        std::wcout << label << L' ' << nativeBase << L' ' << address << L' ' << catalog.Scope() << L' '
            << generation << L' ' << size;
        if (allocationCases)
        {
            std::wcout << L' ' << reinterpret_cast<uintptr_t>(mbi.BaseAddress) << L' ' << mbi.RegionSize << L' ' << mbi.State << L' '
                << begin << L' ' << end << L' ' << supplemental.Status << L' ' << supplemental.Bytes;
        }
        if (queryOrder)
        {
            const auto& retained = catalog.Snapshot().at(generation);
            std::wcout << L' ' << referenceBase << L' ' << ref.Context.AllocationBase << L' ' << sample.Page.Context.AllocationBase
                << L' ' << readTick << L' ' << retained.Active << L' ' << retained.Mapping.AllocationBase.TickMs
                << L' ' << retained.Mapping.AllocationBase.QueryBeginMs << L' ' << retained.Mapping.AllocationBase.Timestamp;
        }
        std::wcout << L'\n';
        return true;
    };
    if (queryOrder)
    {
        // Colliding catalogs provide two genuine reference bases under the same key.
        ExecutableRegionCatalog reused(first.Scope());
        return record(23, collision, page) && record(19, first, page) && record(20, first, page) &&
            record(21, first, page) && record(24, reused, page) && record(25, reused, page) ? 0 : 1;
    }
    if (!record(1, first, page) || !record(2, first, page)) { return 1; }
    if (allocationCases)
    {
        if (!record(18, first, page)) { return 1; }
    }
    else
    {
        allocation.reset();
        allocation.reset(VirtualAlloc(reinterpret_cast<void*>(page), granularity, MEM_RESERVE, PAGE_NOACCESS));
        if (reinterpret_cast<uintptr_t>(allocation.get()) != page || !FillPage(allocation.get())) { return 1; }
    }
    if (!FillPage(reinterpret_cast<void*>(page + 4096)) || !record(3, first, page)) { return 1; }
    if (!record(4, restarted, page) || !record(5, restarted, page) || !record(6, restarted, page) ||
        !record(7, first, page + 4096) || !record(8, first, page) || !record(9, collision, page + 4096) ||
        !record(10, first, page) || !record(11, first, page)) { return 1; }
    if (pageContent)
    {
        for (int label = 12; label < 44; ++label)
        {
            if (!SetPagePattern(allocation.get(), label) || !record(label, first, page)) { return 1; }
        }
    }
    if (allocationCases)
    {
        for (int label = 12; label <= 17; ++label) { if (!record(label, first, page)) { return 1; } }
        // The earlier free query was issued on the first page and its returned
        // native region also covered this neighboring page.
        if (history && (!FillPage(reinterpret_cast<void*>(page + 4096)) || !record(22, first, page + 4096))) { return 1; }
        allocation.reset(VirtualAlloc(nullptr, 2ull * granularity, MEM_RESERVE, PAGE_NOACCESS));
        if (!allocation) { return 1; }
        page = reinterpret_cast<uintptr_t>(allocation.get()) + granularity;
        if (!FillPage(reinterpret_cast<void*>(page)) || !record(19, restarted, page) ||
            !record(20, restarted, page) || !record(21, restarted, page)) { return 1; }
    }
    return 0;
}
