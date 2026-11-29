#include "../user/TemporalFactStore.h"
#include "../user/McpJson.h"
#include "../user/ObservationWindows.h"
#include <array>
#include <filesystem>
#include <iostream>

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
    if (argc >= 4 && (std::wstring(argv[1]) == L"--cancel-load" || std::wstring(argv[1]) == L"--cancel-query" ||
        std::wstring(argv[1]) == L"--zero-load-budget"))
    {
        const std::wstring action = argv[1];
        std::atomic<bool> cancel{true};
        const auto store = LoadTemporalFactStore(std::vector<std::wstring>(argv + 2, argv + argc),
            action == L"--cancel-load" ? &cancel : nullptr, action == L"--zero-load-budget" ? 0 : 5000);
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
