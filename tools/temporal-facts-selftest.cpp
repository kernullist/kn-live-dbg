#include "../user/TemporalFactStore.h"
#include "../user/McpJson.h"
#include "../user/ObservationWindows.h"
#include <array>
#include <filesystem>
#include <iostream>
#include <memory>

int WriteEventClockFixtures(const wchar_t* directory, const wchar_t* first, const wchar_t* firstProvider,
    const wchar_t* second, const wchar_t* secondProvider);
int WriteEtwDeliveryFixtures(const wchar_t* directory, const wchar_t* path, const wchar_t* provider);
int WriteMappingFixtures(const std::filesystem::path& root, const std::wstring& mode);

namespace
{
    EvidenceBundle Fixture(uint64_t ordinal)
    {
        EvidenceBundle b;
        b.Acquisition = L"local_user_reader";
        b.CollectionId = L"synthetic_collection";
        b.Origin = {std::wstring(32, L'a'), std::wstring(31, L'b') + std::to_wstring(ordinal), std::wstring(32, L'c'), 7};
        b.CaptureStartedMs = 100 + ordinal * 20;
        b.CaptureEndedMs = b.CaptureStartedMs + 10;
        b.ReferenceConsistent = true;
        auto& r = b.Receipt.Reference;
        r.Id = ordinal;
        r.Context.Identity.BootId = b.Origin.LocalBootId;
        r.Context.Identity.ProcessId = 55;
        r.Context.Identity.CreateTime = 50;
        r.Context.MonotonicMs = b.CaptureStartedMs;
        r.Context.ArrivalMonotonicMs = 1000 - ordinal;
        r.Context.ArrivalSequence = 10 - ordinal;
        r.Context.Source = L"owned_synthetic_clock_fixture";
        r.Context.DependencyGroup = L"fixture_memory";
        r.Context.MappingGeneration = 42;
        r.Context.PfnKnown = true;
        r.Context.Pfn = 99;
        r.Address = r.Root = 0x11000;
        r.Role = L"tls_callback";
        r.SlotStable = true;
        b.Receipt.Disposition = L"current";
        b.Spans.push_back({r.Address, 32, L"target_head", L"valid", std::vector<uint8_t>(32, 0x90)});
        return b;
    }

    int WriteArrivalFixtures(const std::filesystem::path& cases, const std::wstring& receipts)
    {
        KmonHuntIndex index;
        for (unsigned i = 1; i <= 36; ++i)
        {
            if (i == 33) { index = KmonHuntIndex{}; }
            const unsigned label = i <= 32 ? 33 - i : i;
            const auto path = (cases / (std::to_wstring(label) + L".kncase")).wstring();
            auto bundle = Fixture(1);
            bundle.Acquisition = L"synthetic_fixture";
            bundle.Origin = {};
            auto input = bundle.Receipt.Reference;
            input.Id = 0;
            input.ReferenceTimestamp = label;
            input.Context.Ownership = CodeOwnership::UnownedExecutable;
            input.Context.MonotonicMs = GetTickCount64() + (i == 36 ? 60000 : 0);
            input.Context.Source = L"synthetic_reference_native_admission";
            IssuedEvidenceArrival sample;
            LARGE_INTEGER lo{}, hi{};
            if (!QueryPerformanceCounter(&lo)) { return 1; }
            if (i == 34 || i == 35)
                { index.Observe(input, i == 35 ? 0 : GetTickCount64(), &bundle.Receipt); }
            else { ObserveEvidenceArrival(index, input, bundle.Receipt, sample); }
            if (!QueryPerformanceCounter(&hi) || bundle.Receipt.Disposition.empty()) { return 1; }
            ObservationFilePublication publication;
            if (!SaveEvidenceBundle(path, bundle, nullptr, &publication)) { return 1; }
            size_t written = 0;
            const std::wstring status = SaveEvidenceArrival(receipts, path, publication.BytesSha256, bundle.Receipt, sample, 12288, written);
            std::wcout << label << L' ' << lo.QuadPart << L' ' << hi.QuadPart << L' ' << status << L' ' << written << L'\n';
            if (i == 1)
            {
                size_t extra = 1;
                const auto save = [&](const KmonHuntReceipt& receipt, size_t budget)
                    { return std::wstring(SaveEvidenceArrival(receipts, path, publication.BytesSha256, receipt, sample, budget, extra)); };
                auto mismatched = bundle.Receipt;
                ++mismatched.Reference.Context.ArrivalSequence;
                if (save(mismatched, 12288) != L"no_matching_admission_sample" || extra ||
                    save(bundle.Receipt, 0) != L"receipt_budget_exhausted" || extra ||
                    save(bundle.Receipt, 1) != L"receipt_budget_exhausted" || extra ||
                    save(bundle.Receipt, 12288) != L"receipt_write_failed" || extra) { return 1; }
                mismatched = bundle.Receipt;
                ++mismatched.Reference.ReferenceTimestamp;
                if (save(mismatched, 12288) != L"no_matching_admission_sample" || extra) { return 1; }
                input.Role.clear();
                if (ObserveEvidenceArrival(index, input, mismatched, sample) || !mismatched.Disposition.empty() || sample.Sequence) { return 1; }
            }
        }
        return 0;
    }

    int CaptureOwnedMarker(const std::wstring& path, uint64_t preceding)
    {
        const auto now = GetTickCount64();
        if (preceding > now) { return 2; }
        while (GetTickCount64() == preceding) { Sleep(1); }
        EvidenceBundle b = Fixture(1);
        b.Origin = {NewEvidenceScope(), NewEvidenceScope(), ObservationBootId(), 0};
        b.CollectionId = b.Origin.CollectorScope;
        auto& r = b.Receipt.Reference;
        FILETIME birth{}, exit{}, kernel{}, user{};
        if (!GetProcessTimes(GetCurrentProcess(), &birth, &exit, &kernel, &user)) { return 1; }
        r.Context.Identity.BootId = b.Origin.LocalBootId;
        r.Context.Identity.ProcessId = GetCurrentProcessId();
        r.Context.Identity.CreateTime = (uint64_t(birth.dwHighDateTime) << 32) | birth.dwLowDateTime;
        r.Context.Source = L"owned_clock_fixture";
        r.Context.PfnKnown = false;
        r.Context.Pfn = r.Context.MappingGeneration = 0;
        r.Role = L"owned_clock_marker";
        r.SlotStable = false;
        std::array<uint8_t, 32> marker{};
        for (size_t i = 0; i < marker.size(); ++i) { marker[i] = static_cast<uint8_t>(i); }
        r.Address = r.Root = reinterpret_cast<uintptr_t>(marker.data());
        auto& span = b.Spans.front();
        span.Address = r.Address;
        LARGE_INTEGER lo{}, hi{};
        SIZE_T read = 0;
        b.CaptureStartedMs = GetTickCount64();
        if (!QueryPerformanceCounter(&lo) || !ReadProcessMemory(GetCurrentProcess(), marker.data(), span.Bytes.data(),
            marker.size(), &read) || read != marker.size() || !QueryPerformanceCounter(&hi)) { return 1; }
        b.CaptureEndedMs = GetTickCount64();
        r.Context.MonotonicMs = b.CaptureStartedMs;
        r.Context.ArrivalMonotonicMs = b.CaptureEndedMs;
        ObservationFilePublication publication;
        size_t bytes = 0;
        const auto receipts = (std::filesystem::path(path).parent_path() / L"receipts").wstring();
        if (!SaveEvidenceBundle(path, b, nullptr, &publication) ||
            std::wstring(SaveEvidencePublication(receipts, path, publication, 12288, bytes)) != L"recorded") { return 1; }
        std::cout << lo.QuadPart << ' ' << hi.QuadPart << '\n';
        return 0;
    }
}

int wmain(int argc, wchar_t** argv)
{
    const std::wstring mode = argc >= 2 ? argv[1] : L"";
    if (argc == 4 && mode == L"--write-allocation-bases" && std::wstring_view(argv[3]) == L"--wait-for-image-capture")
    {
        if (WriteMappingFixtures(argv[2], mode)) { return 1; }
        std::cout << "KMON_QUERY_READY" << std::endl;
        std::string ack;
        return std::getline(std::cin, ack) && ack == "done" ? 0 : 1;
    }
    if (argc == 3 && (mode == L"--write-mappings" || mode == L"--write-page-content" ||
        mode == L"--write-allocation-bases" || mode == L"--write-mapping-history" || mode == L"--write-allocation-order"))
        { return WriteMappingFixtures(argv[2], argv[1]); }
    const bool lockedInputs = mode == L"--read-locked-inputs";
    const bool readAllocations = mode == L"--read-allocation-bases" || mode == L"--read-locked-allocation-bases" || lockedInputs;
    if (argc >= 5 && (readAllocations || mode == L"--read-page-content" || mode == L"--read-locked-page-content"))
    {
        TemporalFactReceiptDirectories directories;
        directories.Mapping = argv[2];
        directories.AllocationBases = readAllocations;
        directories.InputReads = lockedInputs;
        const std::vector<std::wstring> paths(argv + 3, argv + argc);
        const auto store = LoadTemporalFactStoreWithReceipts(paths, nullptr, 5000, directories);
        std::vector<std::unique_ptr<void, decltype(&CloseHandle)>> locks;
        if (mode == L"--read-locked-page-content" || mode == L"--read-locked-allocation-bases" || lockedInputs)
        {
            for (const auto& original : paths)
            {
                std::vector<std::wstring> files{original, EvidenceMappingPath(directories.Mapping, original)};
                if (readAllocations) { files.push_back(EvidenceAllocationPath(directories.Mapping, original)); }
                for (const auto& path : files)
                {
                    const auto handle = CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (handle == INVALID_HANDLE_VALUE) { return 1; }
                    locks.emplace_back(handle, &CloseHandle);
                }
            }
            if (LoadTemporalFactStoreWithReceipts(paths, nullptr, 5000, directories).Status() == L"materialized") { return 1; }
        }
        TemporalFactQuery query;
        query.PageContent = !readAllocations;
        const auto page = QueryTemporalFacts(store, query);
        std::cout << mcpjson::WideToUtf8(TemporalFactsJson(store, query, page)) << '\n';
        return page.Status == L"ok" ? 0 : 1;
    }
    if (argc == 7 && std::wstring(argv[1]) == L"--write-event-clocks")
        { return WriteEventClockFixtures(argv[2], argv[3], argv[4], argv[5], argv[6]); }
    if (argc == 5 && std::wstring(argv[1]) == L"--write-etw-deliveries")
        { return WriteEtwDeliveryFixtures(argv[2], argv[3], argv[4]); }
    if (argc >= 5 && (std::wstring(argv[1]) == L"--read-event-clocks" || std::wstring(argv[1]) == L"--read-etw-deliveries"))
    {
        const auto store = LoadTemporalFactStoreWithReceipts(std::vector<std::wstring>(argv + 3, argv + argc), nullptr, 5000,
            {{}, {}, argv[2], std::wstring(argv[1]) == L"--read-etw-deliveries"});
        const auto page = QueryTemporalFacts(store, {});
        std::cout << mcpjson::WideToUtf8(TemporalFactsJson(store, {}, page)) << '\n';
        return page.Status == L"ok" ? 0 : 1;
    }
    if (argc == 4 && std::wstring(argv[1]) == L"--write-arrivals") { return WriteArrivalFixtures(argv[2], argv[3]); }
    if (argc >= 5 && std::wstring(argv[1]) == L"--read-arrivals")
    {
        const auto store = LoadTemporalFactStore(std::vector<std::wstring>(argv + 3, argv + argc), nullptr, 5000, {}, argv[2]);
        const auto page = QueryTemporalFacts(store, {});
        std::cout << mcpjson::WideToUtf8(TemporalFactsJson(store, {}, page)) << '\n';
        return page.Status == L"ok" ? 0 : 1;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--arrival-epochs")
    {
        KmonHuntIndex original;
        auto copy = original;
        auto moved = std::move(copy);
        const auto previous = original.Epoch();
        original = KmonHuntIndex{};
        return original.Epoch() != previous && moved.Epoch() != previous && copy.Epoch() != previous &&
            copy.Epoch() != moved.Epoch() && moved.Epoch() != original.Epoch() && original.Epoch() != copy.Epoch() ? 0 : 1;
    }
    if (argc >= 5 && std::wstring(argv[1]) == L"--read-publications")
    {
        const auto store = LoadTemporalFactStore(std::vector<std::wstring>(argv + 3, argv + argc), nullptr, 5000, argv[2]);
        const auto page = QueryTemporalFacts(store, {});
        std::cout << mcpjson::WideToUtf8(TemporalFactsJson(store, {}, page)) << '\n';
        return page.Status == L"ok" ? 0 : 1;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--publication-bounds")
    {
        EvidencePublicationTime a, b;
        a.Statement = b.Statement = L"synthetic interval";
        a.Publisher = b.Publisher = L"fixture";
        a.BootId = b.BootId = L"boot";
        a.Frequency = b.Frequency = 1000;
        for (uint64_t origin : {uint64_t{1}, static_cast<uint64_t>(INT64_MAX) - 15})
        {
            for (uint64_t gap = 0; gap <= 3; ++gap)
            {
                a.Begin = origin; a.End = origin + 5;
                b.Begin = a.End + gap; b.End = origin + 15;
                if (EvidencePublicationOrder(a, b) != (gap <= 2 ? L"indeterminate_within_bounds" : L"left_before_right") ||
                    EvidencePublicationOrder(b, a) != (gap <= 2 ? L"indeterminate_within_bounds" : L"right_before_left")) { return 1; }
            }
        }
        ++b.Frequency;
        if (EvidencePublicationOrder(a, b) != L"different_publisher_clock") { return 1; }
        b.Frequency = a.Frequency;
        b.BootId = L"other boot";
        return EvidencePublicationOrder(a, b) == L"different_publisher_clock" ? 0 : 1;
    }
    if (argc == 5 && std::wstring(argv[1]) == L"--publish-times")
    {
        const auto budget = static_cast<size_t>(std::stoull(argv[4]));
        for (unsigned i = 3; i > 0; --i)
        {
            const auto path = (std::filesystem::path(argv[2]) / (std::to_wstring(i) + L".kncase")).wstring();
            ObservationFilePublication publication;
            LARGE_INTEGER before{}, after{};
            if (!QueryPerformanceCounter(&before) || !SaveEvidenceBundle(path, Fixture(i), nullptr, &publication) ||
                !QueryPerformanceCounter(&after)) { return 1; }
            size_t written = 0;
            const auto status = SaveEvidencePublication(argv[3], path, publication, budget, written);
            std::wcout << i << L' ' << before.QuadPart << L' ' << after.QuadPart << L' ' << status << L' ' << written << L'\n';
        }
        return 0;
    }
    if (argc == 4 && std::wstring(argv[1]) == L"--clock-capture")
        { return CaptureOwnedMarker(argv[2], std::stoull(argv[3])); }
    if (argc == 3 && std::wstring(argv[1]) == L"--fixtures")
    {
        for (uint64_t i = 1; i <= 3; ++i)
        {
            if (!SaveEvidenceBundle((std::filesystem::path(argv[2]) / (std::to_wstring(i) + L".kncase")).wstring(), Fixture(i), nullptr)) { return 1; }
        }
        return 0;
    }
    if (argc == 3 && std::wstring(argv[1]) == L"--parse")
    {
        EvidenceBundle b;
        return LoadEvidenceBundle(argv[2], &b, nullptr) ? 0 : 1;
    }
    if (argc >= 4 && (mode == L"--cancel-load" || mode == L"--cancel-query" || mode == L"--zero-load-budget" ||
        mode == L"--cancel-inputs" || mode == L"--zero-inputs"))
    {
        const std::wstring action = argv[1];
        std::atomic<bool> cancel{true};
        TemporalFactReceiptDirectories directories;
        directories.InputReads = mode == L"--cancel-inputs" || mode == L"--zero-inputs";
        const auto store = LoadTemporalFactStoreWithReceipts(std::vector<std::wstring>(argv + 2, argv + argc),
            mode == L"--cancel-load" || mode == L"--cancel-inputs" ? &cancel : nullptr,
            mode == L"--zero-load-budget" || mode == L"--zero-inputs" ? 0 : 5000, directories);
        TemporalFactQuery query;
        if (action == L"--cancel-query") { query.Cancellation = &cancel; query.TimeBudgetMs = 0; }
        const auto page = QueryTemporalFacts(store, query);
        std::cout << mcpjson::WideToUtf8(TemporalFactsJson(store, query, page)) << '\n';
        return 0;
    }
    if (argc < 8 || std::wstring(argv[1]) != L"--query") { return 2; }
    TemporalFactQuery query;
    query.MaximumGapMs = std::stoull(argv[2]);
    query.Limit = static_cast<size_t>(std::stoull(argv[3]));
    query.Cursor = argv[4];
    query.TimeBudgetMs = std::stoull(argv[5]);
    const std::vector<std::wstring> paths(argv + 6, argv + argc);
    const auto store = LoadTemporalFactStore(paths);
    const auto page = QueryTemporalFacts(store, query);
    std::cout << mcpjson::WideToUtf8(TemporalFactsJson(store, query, page)) << '\n';
    return page.Status == L"ok" ? 0 : 1;
}
