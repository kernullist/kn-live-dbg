// Read original graphics runtime calls, display event clocks and study markers from a saved ETL.
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>

namespace
{
    constexpr GUID Dxgi{0xca11c036,0x0102,0x4a2d,{0xa6,0xad,0xf0,0x3c,0xfe,0xd5,0xd3,0xc9}};
    constexpr GUID D3d9{0x783aca0a,0x790e,0x4d7f,{0x84,0x51,0xaa,0x85,0x05,0x11,0xc6,0xb9}};
    constexpr GUID DxgKrnl{0x802ec45a,0x1e99,0x4b83,{0x99,0x20,0x87,0xc9,0x82,0x77,0xba,0x9d}};
    constexpr GUID Marker{0xb5b71b6b,0xec44,0x4cc0,{0x90,0x65,0x24,0x43,0x99,0x53,0x01,0x16}};

    struct Capture
    {
        ULONG Pid{};
        unsigned Rows{};
        bool Limited{};

        bool Admit()
        {
            if (Rows >= 500000) { Limited = true; return false; }
            ++Rows;
            return true;
        }
    };

    bool Property(EVENT_RECORD* event, PCWSTR name, uint64_t& value, bool pointer = false)
    {
        PROPERTY_DATA_DESCRIPTOR descriptor{};
        descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name);
        descriptor.ArrayIndex = ULONG_MAX;
        ULONG size{};
        if (TdhGetPropertySize(event, 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS ||
            (size != 4 && !(pointer && size == 8))) { return false; }
        value = 0;
        return TdhGetProperty(event, 0, nullptr, 1, &descriptor, size, reinterpret_cast<BYTE*>(&value)) == ERROR_SUCCESS;
    }

    void ReadMarker(EVENT_RECORD* event, Capture& capture)
    {
        const size_t size = event->UserDataLength;
        wchar_t value[160]{};
        if (!capture.Admit()) { return; }
        if (event->EventHeader.EventDescriptor.Id != 0 || !(event->EventHeader.Flags & EVENT_HEADER_FLAG_STRING_ONLY) ||
            !event->UserData || size < 2 || size > sizeof(value) || size % sizeof(wchar_t)) { std::puts("invalid-marker"); return; }
        std::memcpy(value, event->UserData, size);
        if (value[size / sizeof(wchar_t) - 1] != 0 ||
            std::wcsspn(value, L"0123456789abcdefghijklmnopqrstuvwxyz|-") + 1 != size / sizeof(wchar_t))
        { std::puts("invalid-marker"); return; }
        std::printf("marker,%lld,%ls\n", event->EventHeader.TimeStamp.QuadPart, value);
    }

    void WINAPI ReadEvent(EVENT_RECORD* event)
    {
        auto& capture = *static_cast<Capture*>(event->UserContext);
        const auto& header = event->EventHeader;
        const auto& code = header.EventDescriptor;
        if (IsEqualGUID(header.ProviderId, Marker)) { ReadMarker(event, capture); return; }
        if (IsEqualGUID(header.ProviderId, DxgKrnl))
        {
            // These are raw clock witnesses. PresentMon supplies the frame association.
            const bool sync = (code.Id == 17 || code.Id == 273 || code.Id == 382) && code.Opcode == 0;
            const bool flip = (code.Id == 116 || code.Id == 259) && code.Opcode == 0;
            const bool packet = code.Id == 180 && code.Opcode == 2;
            if ((sync || flip || packet) && event->UserDataLength && capture.Admit())
            {
                std::printf("endpoint,%u,%lld\n", code.Id, header.TimeStamp.QuadPart);
            }
            return;
        }
        if (header.ProcessId != capture.Pid) { return; }
        const bool dxgi = IsEqualGUID(header.ProviderId, Dxgi);
        const bool d3d9 = IsEqualGUID(header.ProviderId, D3d9);
        const bool begin = (dxgi && (code.Id == 42 || code.Id == 55)) || (d3d9 && code.Id == 1);
        const bool end = (dxgi && (code.Id == 43 || code.Id == 56)) || (d3d9 && code.Id == 2);
        if ((!begin && !end) || !capture.Admit()) { return; }
        uint64_t chain{}, flags{}, result{};
        const bool decoded = begin
            ? code.Opcode == 1 && Property(event, dxgi ? L"pIDXGISwapChain" : L"pSwapchain", chain, true) && Property(event, L"Flags", flags)
            : code.Opcode == 2 && Property(event, L"Result", result);
        std::printf("call,%s,%u,%lu,%lld,%llu,%llu,%llu,%u\n", dxgi ? "DXGI" : "D3D9", code.Id,
                    header.ThreadId, header.TimeStamp.QuadPart, chain, flags, result, static_cast<unsigned>(decoded));
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 3 || !*argv[2] || std::wcsspn(argv[2], L"0123456789") != std::wcslen(argv[2])) { return 2; }
    errno = 0;
    const auto pid = std::wcstoull(argv[2], nullptr, 10);
    if (errno || pid <= 4 || pid > MAXDWORD) { return 2; }
    // Deny writes and deletion until OpenTrace has finished reopening this path.
    // This also rejects a redirected output handle or hard link to the ETL.
    const auto input = CreateFileW(argv[1], GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (input == INVALID_HANDLE_VALUE) { return 2; }
    Capture capture{static_cast<ULONG>(pid)};
    EVENT_TRACE_LOGFILEW log{};
    log.LogFileName = argv[1];
    log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    log.EventRecordCallback = ReadEvent;
    log.Context = &capture;
    auto trace = OpenTraceW(&log);
    if (trace == INVALID_PROCESSTRACE_HANDLE) { CloseHandle(input); return 1; }
    const auto status = ProcessTrace(&trace, 1, nullptr, nullptr);
    const auto closed = CloseTrace(trace);
    const auto& header = log.LogfileHeader;
    std::printf("clock,%lu,%lld,%lu,%lu,%u\n", header.ReservedFlags, header.PerfFreq.QuadPart,
                header.EventsLost, header.BuffersLost, static_cast<unsigned>(capture.Limited));
    CloseHandle(input);
    return status != ERROR_SUCCESS || closed != ERROR_SUCCESS || std::fflush(stdout) || std::ferror(stdout);
}
