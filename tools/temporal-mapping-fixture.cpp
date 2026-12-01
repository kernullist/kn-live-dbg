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
}

int WriteMappingFixtures(const std::filesystem::path& root, bool pageContent)
{
    SYSTEM_INFO machine{};
    GetSystemInfo(&machine);
    const auto granularity = machine.dwAllocationGranularity;
    if (machine.dwPageSize != 4096 || granularity < 8192) { return 1; }
    std::unique_ptr<void, Release> allocation(VirtualAlloc(nullptr, 2ull * granularity, MEM_RESERVE, PAGE_NOACCESS));
    if (!allocation) { return 1; }
    const auto page = reinterpret_cast<uintptr_t>(allocation.get()) + granularity;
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
        if (VirtualQueryEx(GetCurrentProcess(), ptr, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.Protect != PAGE_EXECUTE_READ ||
            !ReadProcessMemory(GetCurrentProcess(), ptr, bytes.data(), bytes.size(), &read) || read != bytes.size()) { return false; }
        KmonHuntReference ref;
        ref.Context.Identity = identity;
        ref.Context.AddressSpace = AddressSpaceDescriptor::FromPagingLevels(4); // Explicit fixture address contract.
        if (label == 11) { ref.Context.AddressSpace = {}; }
        if (label == 8) { ref.Context.Identity.SessionKnown = false; ref.Context.Identity.SessionId = 0; }
        ref.Context.Source = ref.Role = L"owned_mapping_sample";
        ref.Context.DependencyGroup = L"mapping_metadata";
        ref.Context.Ownership = CodeOwnership::UnownedExecutable;
        ref.Context.MonotonicMs = last = GetTickCount64();
        ref.Context.Timestamp = ref.ReferenceTimestamp = ObservationFileTime();
        ref.Address = ref.Root = address + static_cast<unsigned>(label);
        ref.PageSha256 = ContentHash::Bytes(bytes);
        ref.PageComparable = KmonComparablePage(bytes);
        ExecutableRegionObservation pageSample;
        pageSample.Context = ref.Context;
        pageSample.Context.AllocationBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        pageSample.Range = {address, bytes.size()};
        pageSample.Executable = true;
        pageSample.ContentBytes = bytes.size();
        pageSample.ContentSha256 = ref.PageSha256;
        const auto generation = catalog.Observe(pageSample);
        if (!generation) { return false; }
        const auto& entry = catalog.Snapshot().at(generation);
        const auto sample = CaptureCatalogPage(entry, b.Origin.CaptureId, ref.Address);
        ref.Context.MappingGeneration = generation;
        ref.Context.Mapping = entry.Latest.Context.Mapping;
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
        b.CaptureEndedMs = GetTickCount64();
        if (label == 6) { b.Origin = {}; }
        const auto issue = label == 5 ? IssuedEvidenceMapping{} : IssueEvidenceMapping(sample, b);
        const bool bound = label != 5 && label != 6;
        if (issue.Facts.empty() == bound) { return false; }

        const auto path = (root / L"cases" / (std::to_wstring(label) + L".kncase")).wstring();
        ObservationFilePublication original;
        if (!SaveEvidenceBundle(path, b, nullptr, &original)) { return false; }
        size_t size = 0;
        const std::wstring status = SaveEvidenceMapping(receipts, path, original.BytesSha256, b, issue, 12288, size);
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
        }
        std::wcout << label << L' ' << pageSample.Context.AllocationBase << L' ' << address << L' ' << catalog.Scope() << L' '
            << generation << L' ' << size << L'\n';
        return true;
    };
    if (!record(1, first, page) || !record(2, first, page)) { return 1; }
    allocation.reset();
    allocation.reset(VirtualAlloc(reinterpret_cast<void*>(page), granularity, MEM_RESERVE, PAGE_NOACCESS));
    if (reinterpret_cast<uintptr_t>(allocation.get()) != page || !FillPage(allocation.get()) ||
        !FillPage(reinterpret_cast<void*>(page + 4096)) || !record(3, first, page)) { return 1; }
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
    return 0;
}
