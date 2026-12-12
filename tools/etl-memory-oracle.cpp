// Independent test reader. Resolve memory counters through registered Windows TDH field names.
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <array>
#include <cstdio>
#include <cstring>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "tdh.lib")

namespace
{
    constexpr GUID Memory = {0xd1d93ef7, 0xe1f2, 0x4f45, {0x99, 0x43, 0x03, 0xd2, 0x45, 0xfe, 0x6c, 0x00}};
    constexpr GUID PageFault = {0x3d6fa8d3, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};

    struct Counts
    {
        unsigned events = 0, selected = 0;
        ULONG error = ERROR_SUCCESS;
    };

    template<typename T>
    ULONG Property(PEVENT_RECORD event, PCWSTR name, T& value, ULONG index = ULONG_MAX)
    {
        PROPERTY_DATA_DESCRIPTOR field{};
        field.PropertyName = reinterpret_cast<ULONGLONG>(name);
        field.ArrayIndex = index;
        ULONG bytes = 0;
        const auto result = TdhGetPropertySize(event, 0, nullptr, 1, &field, &bytes);
        if (result != ERROR_SUCCESS) return result;
        if (bytes != sizeof(value)) return ERROR_INVALID_DATA;
        return TdhGetProperty(event, 0, nullptr, 1, &field, bytes, reinterpret_cast<PBYTE>(&value));
    }

    void WINAPI Observe(PEVENT_RECORD event)
    {
        auto& state = *static_cast<Counts*>(event->UserContext);
        ++state.events;
        const auto& h = event->EventHeader;
        bool manifest = IsEqualGUID(h.ProviderId, Memory) && h.EventDescriptor.Id == 1;
        bool classic = IsEqualGUID(h.ProviderId, PageFault) && h.EventDescriptor.Opcode == 112;
        if (state.error || (!manifest && !classic)) return;
        std::array<ULONGLONG, 26> pages{};
        if (++state.selected > 512 || !event->UserData || !(h.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) ||
            (manifest ? h.EventDescriptor.Version != 1 || event->UserDataLength != 209
                      : h.EventDescriptor.Version != 3 || event->UserDataLength != sizeof(pages)))
        {
            state.error = ERROR_INVALID_DATA;
            return;
        }
        if (manifest)
        {
            BYTE levels = 0;
            state.error = Property(event, L"PriorityLevels", levels);
            if (state.error) return;
            if (levels != 8) { state.error = ERROR_INVALID_DATA; return; }
            constexpr PCWSTR names[] = {L"ZeroPageCount", L"FreePageCount", L"ModifiedPageCount",
                L"ModifiedNoWritePageCount", L"BadPageCount", L"ModifiedPageCountPageFile",
                L"PagedPoolPageCount", L"NonPagedPoolPageCount", L"MdlPageCount", L"CommitPageCount"};
            for (unsigned n = 0; n < 10 && !state.error; ++n)
                state.error = Property(event, names[n], pages[n < 5 ? n : n + 16]);
            for (ULONG i = 0; i < levels && !state.error; ++i)
            {
                state.error = Property(event, L"StandbyPageCounts", pages[5+i], i);
                if (!state.error) state.error = Property(event, L"RepurposedPageCounts", pages[13+i], i);
            }
            if (state.error) return;
        }
        else std::memcpy(pages.data(), event->UserData, sizeof(pages));
        std::printf("{\"record_ordinal\":%u,\"memory_record\":%u,\"logger_id\":%u,\"raw_qpc\":%lld,\"code\":%u,\"pages\":[",
            state.events, state.selected, static_cast<unsigned>(event->BufferContext.LoggerId), h.TimeStamp.QuadPart,
            manifest ? 1u : 112u);
        for (size_t i = 0; i < pages.size(); ++i) std::printf("%s%llu", i ? "," : "", pages[i]);
        std::puts("]}");
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 2) return 2;
    Counts state{};
    EVENT_TRACE_LOGFILEW log{};
    log.LogFileName = argv[1];
    log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    log.EventRecordCallback = Observe;
    log.Context = &state;
    auto handle = OpenTraceW(&log);
    if (handle == INVALID_PROCESSTRACE_HANDLE) return 1;
    const auto status = ProcessTrace(&handle, 1, nullptr, nullptr);
    CloseTrace(handle);
    if (status || state.error || log.LogfileHeader.EventsLost || log.LogfileHeader.BuffersLost)
    {
        std::fprintf(stderr, "ETW %lu TDH %lu at row %u\n", status, state.error, state.selected);
        return 1;
    }
    std::printf("{\"records_seen\":%u,\"clock_type\":%lu,\"frequency\":%lld}\n", state.events,
        log.LogfileHeader.ReservedFlags, log.LogfileHeader.PerfFreq.QuadPart);
    return std::ferror(stdout) ? 1 : 0;
}
