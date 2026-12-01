// The saved-file controls below feed constructed boundary records to the evaluator in memory.
// Only the collector's real marker is written to the private ETL.
#include "../user/EtlImageLifetime.cpp"
#include "../user/ObservationWindows.h"
#include "../user/ProcessImageCapture.h"
#include <objbase.h>
#include <iostream>
#include <stdexcept>

namespace
{
    void Require(bool condition, const char* message) { if (!condition) { throw std::runtime_error(message); } }
    void PairControls()
    {
        Inputs first, second;
        Evaluation a{{first}}, b{{second}};
        for (auto* e : {&a, &b})
        {
            e->Range.Issue = nullptr;
            e->Range.Target = {23, 100};
            e->Range.Bytes = {1};
            e->Range.Length = 1;
            e->Range.Frequency = 10000000;
            e->Replay.Statement.TargetJson = L"\"target\"";
            e->Replay.Statement.BootJson = L"\"boot\"";
        }
        a.Replay.Recipe = L"first";
        b.Replay.Recipe = L"second";
        a.Range.Support = {10, 20};
        b.Range.Support = {22, 30};
        Require(!Relate(a, b).Issue && Relate(a, b).LeftFirst && !Relate(b, a).Issue && !Relate(b, a).LeftFirst,
            "two-tick order in either direction");
        const auto expect = [&](const wchar_t* issue) {
            const auto d = Relate(a, b);
            Require(d.Issue && std::wstring_view(d.Issue) == issue, "pair decision");
        };
        for (auto tick : {19, 20, 21}) { b.Range.Support.Start = tick; expect(L"read_order_unresolved"); }
        b.Range.Support.Start = 22;
        ++b.Range.Frequency; expect(L"qpc_frequencies_differ"); --b.Range.Frequency;
        ++b.Range.Rva; expect(L"image_ranges_differ"); --b.Range.Rva;
        ++b.Range.Length; expect(L"image_ranges_differ"); --b.Range.Length;
        b.Range.Space.PointerBytes = 4; expect(L"address_space_shapes_differ"); b.Range.Space.PointerBytes = 8;
        ++b.Range.Target.Birth; expect(L"process_generations_differ"); --b.Range.Target.Birth;
        b.Replay.Recipe = a.Replay.Recipe; expect(L"same_original_observation"); b.Replay.Recipe = L"second";
        b.Replay.Statement.SessionJson = L"\"other\""; expect(L"recording_session_conflict"); b.Replay.Trace = L"other";
        b.Replay.Statement.BootJson = L"\"new-boot\""; expect(L"controller_targets_or_boots_differ");
        b.Replay.Statement.BootJson = L"null"; expect(L"controller_target_or_boot_missing");
        b.Range.Issue = L"source_unavailable"; expect(L"endpoint_unqualified");

        Inputs intermediate;
        Evaluation m{{intermediate}};
        m.Replay.Statement = a.Replay.Statement;
        m.Replay.Recipe = L"middle";
        m.Replay.Trace = L"own-middle-trace";
        m.Mapping.Target = a.Range.Target;
        m.Mapping.Length = a.Range.Length;
        m.Mapping.Frequency = a.Range.Frequency;
        m.Mapping.Issue = nullptr;
        b.Range.Issue = nullptr;
        b.Replay.Statement = a.Replay.Statement;
        b.Range.Support = {40, 50};
        m.Mapping.Capture = {22, 38};
        ProcessMappingQuery initial{};
        initial.State = MEM_COMMIT; initial.Type = MEM_IMAGE;
        initial.AllocationBase = a.Range.Base = b.Range.Base = m.Mapping.Base = 4096;
        m.Mapping.Samples.push_back({L"query", initial, 0, 1});
        const auto bound = BindIntermediate(a, b, m);
        Require(!bound.Issue, "strictly interior native mapping window");
        const auto expectGap = [&](const wchar_t* issue) {
            const auto result = BindIntermediate(a, b, m);
            Require(result.Issue && std::wstring_view(result.Issue) == issue, "intermediate observation gate");
        };
        for (const auto window : {image_loader::Interval{20, 38}, {21, 38}, {22, 39}, {22, 40}, {9, 15}, {51, 60}})
        {
            m.Mapping.Capture = window;
            expectGap(L"intermediate_capture_not_strictly_between_reads");
        }
        m.Mapping.Capture = {22, 38};
        ++m.Mapping.Target.Birth;
        expectGap(L"process_generations_differ");
        --m.Mapping.Target.Birth;
        m.Replay.Trace = b.Replay.Trace;
        m.Replay.Statement.SessionJson = L"other";
        expectGap(L"recording_session_conflict");
        m.Replay.Statement = a.Replay.Statement;
        m.Replay.Statement.BootJson = L"elsewhere";
        expectGap(L"controller_targets_or_boots_differ");
        m.Replay.Statement = a.Replay.Statement;
        m.Mapping.Samples.front().Query.AllocationBase = 0;
        expectGap(L"intermediate_image_allocation_base_unavailable");
        m.Mapping.Samples.push_back({L"known", initial, 0, 1});
        expectGap(L"intermediate_image_allocation_base_unavailable");
        m.Mapping.Samples.back().Query.State = MEM_RESERVE;
        Require(!BindIntermediate(a, b, m).Issue, "a known interruption survives another unknown image base");

        m.Mapping.Length = 64;
        m.Mapping.Base = 4096;
        ProcessMappingQuery freePage;
        freePage.State = MEM_FREE;
        m.Mapping.Samples = {{L"one", freePage, 0, 32}, {L"two", freePage, 32, 32}};
        auto history = MappingHistoryJson(m.Mapping, bound);
        Require(history.find(L"\"continuous_reservation_contradicted\":true") != std::wstring::npos &&
            history.find(L"\"whole_range_free_in_one_query\":false") != std::wstring::npos, "separate queries never make an atomic range");
        for (const auto type : {MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE})
        {
            m.Mapping.Samples.resize(1);
            auto& q = m.Mapping.Samples[0].Query;
            q.State = MEM_COMMIT; q.Type = type; q.AllocationBase = m.Mapping.Base;
            Require(m.Mapping.ContradictsCommittedImage(q) == (type != MEM_IMAGE), "committed view kind");
            ++q.AllocationBase;
            history = MappingHistoryJson(m.Mapping, bound);
            Require(m.Mapping.ContradictsCommittedImage(q) && history.find(L"\"continuous_committed_image_contradicted\":true") != std::wstring::npos &&
                history.find(L"\"continuous_reservation_contradicted\":false") != std::wstring::npos, "other allocation or view");
        }

        ImageVerificationRecipe recipe;
        ImageRecipeRead read{100, 2};
        read.Result.State = ObservationReadState::Complete;
        read.Result.Spans.push_back({100, 2, ObservationReadState::Complete, {1, 2}});
        recipe.Reads = {read, read};
        std::vector<uint8_t> bytes;
        Require(ConsistentImageRecipeBytes(recipe, 100, 2, &bytes) && bytes == read.Result.Spans.front().Bytes,
            "matching original range bytes");
        recipe.Reads.back().Result.Spans.front().Bytes[1] = 3;
        Require(!ConsistentImageRecipeBytes(recipe, 100, 2, &bytes), "overlapping read contradiction");
        recipe.Reads.back().Result.Spans.front().Bytes.resize(1);
        Require(!ConsistentImageRecipeBytes(recipe, 100, 2, &bytes), "short retained span");
    }

    void MappingControls()
    {
        ImageVerificationRecipe recipe;
        recipe.ImageBase = 0x1000;
        recipe.Rva = 0xff0;
        recipe.Length = 32;
        recipe.SourceId = L"owned-fixture";
        recipe.ReadSet.Reads.emplace_back();
        const std::wstring pin = L"fixture";
        Scan scan{recipe, pin};
        ProcessMappingQuery free{};
        free.Address = free.RegionBase = 0x1000;
        free.RegionBytes = 0x1000;
        free.ReturnedBytes = ProcessMappingQueryBytes;
        free.State = MEM_FREE;
        ProcessMappingObservation observation;
        observation.SourceId = recipe.SourceId;
        observation.IdentityRevalidated = true;
        observation.Status = L"query_failed";
        observation.Queries = {free, ProcessMappingQuery{}};
        auto& before = recipe.Mappings.Reads.emplace_back().Before;
        before = observation;
        auto& after = recipe.Mappings.Reads.front().After;
        after = observation;
        after.IdentityRevalidated = false;
        ProcessMappingQuery reserve = free;
        reserve.Address = reserve.RegionBase = reserve.AllocationBase = 0x2000;
        reserve.State = MEM_RESERVE;
        reserve.Type = MEM_PRIVATE;
        auto& final = recipe.Mappings.Final.emplace_back();
        final = observation;
        final.Status = L"complete";
        final.Queries = {reserve};
        const auto sample = [&] {
            MappingWindow w;
            ObserveMappingWindow(scan, L"process_generation_unavailable", w);
            return w;
        };
        auto w = sample();
        Require(!w.Issue && w.Samples.size() == 2 && w.Samples[0].Offset == 0 && w.Samples[0].Length == 16 &&
            w.Samples[1].Offset == 16 && w.Samples[1].Length == 16, "query coverage crosses the requested range boundary");
        Require(w.Samples[0].Pointer == L"/payload/recipe/payload/mapping_set/reads/0/before/queries/0" &&
            w.Samples[1].Pointer == L"/payload/recipe/payload/mapping_set/final/0/queries/0", "original completed query prefix");
        before.SourceId = L"other";
        final.Queries[0].RegionBytes = UINT64_MAX;
        Require(sample().Samples.empty() && sample().Issue, "foreign source and overflow");
        before.SourceId = recipe.SourceId;
        before.Queries[0].RegionBytes -= 16;
        Require(sample().Samples.empty(), "half-open region ending exactly at the requested range");
        before.Queries[0] = free;
        before.Queries[0].ReturnedBytes = ProcessMappingQueryBytes - 1;
        Require(sample().Samples.empty(), "short native response is not a mapping observation");
        before.Queries[0] = free;
        scan.Processes.push_back({});
        Require(sample().Issue != nullptr, "incomplete process evidence cannot use the private marker exception");
        MappingWindow disputed;
        ObserveMappingWindow(scan, L"loader_identity_conflict", disputed);
        Require(disputed.Issue && disputed.Samples.empty(), "contradictory loader evidence");
    }
    struct Properties
    {
        EVENT_TRACE_PROPERTIES Value{};
        wchar_t Name[1025]{}, File[1025]{};
        Properties()
        {
            Value.Wnode.BufferSize = sizeof(*this);
            Value.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            Value.Wnode.ClientContext = 1;
            Value.LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL | EVENT_TRACE_PRIVATE_LOGGER_MODE | EVENT_TRACE_PRIVATE_IN_PROC;
            Value.LoggerNameOffset = offsetof(Properties, Name);
            Value.LogFileNameOffset = offsetof(Properties, File);
        }
    };
    int PrivateCapture(const wchar_t* path, const wchar_t* session, const std::vector<std::wstring>& args)
    {
        Properties open, close;
        if (wcscpy_s(open.File, path) ||
            FAILED(session ? IIDFromString(session, &open.Value.Wnode.Guid) : CoCreateGuid(&open.Value.Wnode.Guid))) { return 1; }
        close.Value.Wnode.Guid = open.Value.Wnode.Guid;
        const auto name = L"KnLiveDbg-private-loader-" + std::to_wstring(GetCurrentProcessId());
        REGHANDLE registered = 0;
        if (EventRegister(&image_loader::Provider, nullptr, nullptr, &registered) != ERROR_SUCCESS) { return 1; }
        TRACEHANDLE trace = 0;
        ULONG status = StartTraceW(&trace, name.c_str(), &open.Value);
        int result = 1;
        if (status == ERROR_SUCCESS)
        {
            status = EnableTraceEx2(trace, &image_loader::Provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, 1, 0, 5000, nullptr);
            if (!status)
            {
                try { result = RunProcessImageCaptureCommand(args); }
                catch (...) { result = 1; }
            }
            const auto stop = ControlTraceW(trace, nullptr, &close.Value, EVENT_TRACE_CONTROL_STOP);
            if (stop != ERROR_SUCCESS) { status = stop; }
        }
        EventUnregister(registered);
        if (status) { std::cerr << "private trace status " << status << '\n'; }
        return status == ERROR_SUCCESS ? result : 1;
    }
    struct Row
    {
        int64_t Tick;
        GUID ProviderId;
        uint16_t Id;
        uint8_t Version;
        uint32_t HeaderPid;
        std::vector<uint8_t> Bytes;
        uint8_t Level = image_loader::Completed.Level;
    };
    template<class T> void Append(std::vector<uint8_t>& dest, T value)
    {
        const auto* data = reinterpret_cast<const uint8_t*>(&value);
        dest.insert(dest.end(), data, data + sizeof(value));
    }
    Row ProcessRow(int64_t tick, bool start, const Identity& identity)
    {
        Row r{tick, KernelProcess, static_cast<uint16_t>(start ? 1 : 2), static_cast<uint8_t>(start ? 5 : 2), 4, {}};
        Append(r.Bytes, identity.Pid); Append(r.Bytes, uint64_t{17}); Append(r.Bytes, identity.Birth);
        return r;
    }
    Row ImageRow(int64_t tick, bool load, const Scan& s)
    {
        Row r{tick, KernelProcess, static_cast<uint16_t>(load ? 5 : 6), 0, 4, {}};
        Append(r.Bytes, s.Recipe.ImageBase); Append(r.Bytes, uint64_t{0x100000});
        Append(r.Bytes, s.Target.Pid); Append(r.Bytes, uint32_t{17}); Append(r.Bytes, uint32_t{20});
        Append(r.Bytes, s.Recipe.ImageBase);
        for (const wchar_t unit : L"owned.dll") { Append(r.Bytes, unit); }
        return r;
    }

    void Controls(const wchar_t* etl, const wchar_t* capture, const std::wstring& pin)
    {
        DirectImageReplayEvidence evidence;
        const auto replay = ReplayImageRecipe(capture, false, nullptr, &evidence);
        Require(replay.Status == L"replayed" && replay.RecipeSha256 == pin, "original replay or pin");
        Scan actual{evidence.Recipe, pin};
        Require(Identities(actual), "process identity");
        etl_profile::SavedEtlInput input;
        TRACE_LOGFILE_HEADER header{};
        Require(input.Open(etl) && !ReadTrace(input, actual, header) && actual.Markers == 1, "read private marker");
        Outcome missing;
        Require(std::wstring(Assess(actual, header, missing)) == L"process_generation_unavailable" && missing.ReadWindowValidated,
            "valid private marker without process boundaries");
        const auto& w = actual.Window;
        const auto finish = actual.Marker.Tick + 1'000'000;
        std::vector<Row> rows{
            ProcessRow(w.Capture.Start - 1'000'000, true, actual.Target),
            ProcessRow(w.Capture.Start - 100'000, true, actual.Collector),
            ImageRow(w.Capture.Start - 1000, true, actual), ImageRow(w.Capture.End + 1000, false, actual),
            ProcessRow(finish, false, actual.Collector), ProcessRow(finish + 1000, false, actual.Target)};
        const auto* bytes = reinterpret_cast<const uint8_t*>(&w);
        rows.push_back({actual.Marker.Tick, image_loader::Provider, 1, 1, actual.Collector.Pid,
            {bytes, bytes + offsetof(image_loader::Window, Reads) + evidence.Recipe.Reads.size() * sizeof(image_loader::Interval)}});
        const auto check = [&](std::vector<Row> selected, const wchar_t* expected, bool gap = false, bool privateMode = false) {
            Scan candidate{evidence.Recipe, pin};
            Require(Identities(candidate), "candidate identity");
            std::stable_sort(selected.begin(), selected.end(), [](const Row& a, const Row& b) { return a.Tick < b.Tick; });
            for (const auto& row : selected)
            {
                EVENT_RECORD event{};
                event.EventHeader.ProviderId = row.ProviderId;
                event.EventHeader.ProcessId = row.HeaderPid;
                event.EventHeader.Flags = EVENT_HEADER_FLAG_64_BIT_HEADER;
                event.EventHeader.TimeStamp.QuadPart = row.Tick;
                event.EventHeader.EventDescriptor.Id = row.Id;
                event.EventHeader.EventDescriptor.Version = row.Version;
                event.EventHeader.EventDescriptor.Level = row.Level;
                event.EventHeader.EventDescriptor.Keyword = IsEqualGUID(row.ProviderId, image_loader::Provider) ? 1 : 0;
                event.UserData = const_cast<uint8_t*>(row.Bytes.data());
                event.UserDataLength = static_cast<USHORT>(row.Bytes.size());
                event.BufferContext.LoggerId = actual.Marker.Logger;
                Observe(candidate, event);
            }
            candidate.Buffers = actual.Buffers;
            auto h = header;
            if (!privateMode) { h.LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL; }
            if (gap) { ++h.EventsLost; }
            Outcome out;
            const auto issue = Assess(candidate, h, out);
            if (std::wstring(issue) != expected) { std::wcerr << expected << L" returned " << issue << L'\n'; }
            Require(std::wstring(issue) == expected, "lifetime disposition");
            Require(out.Qualified == (std::wstring(expected) == L"recorded_loader_interval"), "interval promotion");
            if (std::wstring(expected) == L"unsupported_or_malformed_record" || std::wstring(expected) == L"read_clock_conflict" || gap)
                { Require(!out.ReadWindowValidated, "invalid evidence cannot bind a read window"); }
        };
        check(rows, L"recorded_loader_interval");
        check(rows, L"kernel_events_in_private_session", false, true);
        check(rows, L"trace_coverage_gap", true);
        auto changed = rows;
        changed.erase(changed.begin() + 3);
        check(changed, L"loader_boundaries_unavailable");
        changed = rows;
        changed.push_back(rows.back());
        check(changed, L"ambiguous_capture_marker");
        changed = rows;
        changed.back().Bytes.front() ^= 1;
        check(changed, L"capture_marker_missing");
        changed = rows;
        changed.back().Level = 0;
        check(changed, L"unsupported_or_malformed_record");
        changed = rows;
        changed[4] = ProcessRow(finish, false, {actual.Collector.Pid, actual.Collector.Birth + 1});
        check(changed, L"process_generation_unavailable");
        changed = rows;
        changed.push_back(ProcessRow(w.Capture.Start + 1, true, {actual.Target.Pid, actual.Target.Birth + 1}));
        check(changed, L"process_generation_unavailable");
        changed = rows;
        changed[3].Bytes[16 + 4] ^= 1; // checksum on the unload row
        check(changed, L"conflicting_loader_transitions");
        changed = rows;
        changed[2].Version = 42;
        check(changed, L"unsupported_or_malformed_record");
        changed = rows;
        const auto& first = w.Reads.front();
        Require(first.End - first.Start > 4, "actual raw read interval");
        changed.push_back(ImageRow(first.Start + 1, false, actual));
        changed.push_back(ImageRow(first.End - 1, true, actual));
        check(changed, L"loader_transition_in_capture");
        changed = rows;
        changed[2].Tick = w.Capture.Start;
        check(changed, L"loader_boundary_coincident");
        --changed[2].Tick;
        check(changed, L"loader_boundary_coincident");
        changed = rows;
        const auto after = w.Capture.End + 100;
        std::memcpy(changed.back().Bytes.data() + offsetof(image_loader::Window, Reads), &after, sizeof(after));
        check(changed, L"read_clock_conflict");
        std::cout << "Genuine collector marker and 15 in-memory disposition controls passed.\n";
    }
}

int wmain(int argc, wchar_t** argv)
{
    try
    {
        if (argc == 2 && std::wstring(argv[1]) == L"--pair-controls") { PairControls(); MappingControls(); return 0; }
        if (argc == 2 && std::wstring(argv[1]) == L"--boot-id")
        {
            const auto& boot = ObservationBootId();
            if (boot.size() != 32) { return 1; }
            std::wcout << boot << L'\n';
            return 0;
        }
        if (argc > 3 && std::wstring(argv[1]) == L"--private") { return PrivateCapture(argv[2], nullptr, {argv + 3, argv + argc}); }
        if (argc > 4 && std::wstring(argv[1]) == L"--private-session") { return PrivateCapture(argv[3], argv[2], {argv + 4, argv + argc}); }
        if (argc == 5 && std::wstring(argv[1]) == L"--controls") { Controls(argv[2], argv[3], argv[4]); return 0; }
        return 2;
    }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
