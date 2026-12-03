// The file oracle uses Windows TDH property names independently of the native platform decoder.
#include "../user/EtlPlatform.h"
#include "../user/SavedEtlCapability.h"
#include "../user/ContentHash.h"
#include <tdh.h>
#include <cstdio>
#include <iostream>

#pragma comment(lib, "tdh.lib")
#pragma comment(lib, "advapi32.lib")

namespace
{
    const GUID Header = {0x68fdd900, 0x4a3e, 0x11d1, {0x84,0xf4,0x00,0x00,0xf8,0x04,0x64,0xe3}};
    const GUID Config = {0x01853a65, 0x418f, 0x4f36, {0xae,0xfc,0xdc,0x0f,0x1d,0x2f,0xd2,0x35}};
    struct Cursor { ULONG ordinal = 0; bool failed = false; };

    void WINAPI Original(PEVENT_RECORD e)
    {
        auto& cursor = *static_cast<Cursor*>(e->UserContext);
        ++cursor.ordinal;
        const auto& h = e->EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        const wchar_t* const* fields = nullptr;
        static const wchar_t* const trace[] = {L"Version", L"ProviderVersion", L"NumberOfProcessors", L"PointerSize", nullptr};
        static const wchar_t* const cpu[] = {L"ProcessorArchitecture", L"ProcessorLevel", L"ProcessorRevision", L"NumberOfProcessors", L"PageSize", L"PaeEnabled", L"NxEnabled", nullptr};
        static const wchar_t* const ci[] = {L"CodeIntegrityInfo", nullptr};
        static const wchar_t* const proc[] = {L"ProcessorIndex", L"FeatureSet", nullptr};
        static const wchar_t* const virt[] = {L"VbsEnabled", L"HvciEnabled", L"HyperVisorEnabled", nullptr};
        static const wchar_t* const boot[] = {L"FirmwareType", L"SecureBootEnabled", L"SecureBootCapable", nullptr};
        if (IsEqualGUID(h.ProviderId, Header) && op == 0) { fields = trace; }
        if (IsEqualGUID(h.ProviderId, Config))
        {
            if (op == 10) { fields = cpu; }
            if (op == 29) { fields = ci; }
            if (op == 35) { fields = proc; }
            if (op == 36) { fields = virt; }
            if (op == 37) { fields = boot; }
        }
        if (!fields) { return; }
        ContentHash hash;
        if (!hash.Add(static_cast<const BYTE*>(e->UserData), e->UserDataLength)) { cursor.failed = true; return; }
        std::wcout << cursor.ordinal << L' ' << static_cast<unsigned>(op) << L' ' << e->BufferContext.LoggerId << L' ' <<
            e->UserDataLength << L' ' << hash.Finish();
        for (; *fields; ++fields)
        {
            PROPERTY_DATA_DESCRIPTOR prop{};
            prop.PropertyName = reinterpret_cast<ULONGLONG>(*fields);
            prop.ArrayIndex = ULONG_MAX;
            ULONG size = 0;
            ULONGLONG value = 0;
            if (TdhGetPropertySize(e, 0, nullptr, 1, &prop, &size) || size == 0 || size > sizeof(value) ||
                TdhGetProperty(e, 0, nullptr, 1, &prop, size, reinterpret_cast<PBYTE>(&value)))
            { cursor.failed = true; break; }
            std::wcout << L' ' << *fields << L'=' << value;
        }
        std::wcout << L'\n';
    }

    void Row(etl_platform::Scan& scan, ULONG ordinal, bool header, UCHAR op, void* data, USHORT length,
        USHORT logger = 8, UCHAR version = 2, USHORT flags = EVENT_HEADER_FLAG_64_BIT_HEADER)
    {
        EVENT_RECORD e{};
        e.EventHeader.ProviderId = header ? Header : Config;
        e.EventHeader.EventDescriptor.Opcode = op;
        e.EventHeader.EventDescriptor.Version = version;
        e.EventHeader.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER | flags;
        e.BufferContext.LoggerId = logger;
        e.UserData = data;
        e.UserDataLength = length;
        scan.Observe(e, ordinal);
    }

    void Cases()
    {
        for (std::wstring name : {L"short", L"version", L"boolean", L"late_conflict", L"other_logger", L"disagree_api",
            L"duplicate_header", L"budget", L"loss", L"width32", L"width_flags", L"unplaced", L"mixed_features"})
        {
            etl_platform::Scan scan;
            TRACE_LOGFILE_HEADER api{};
            api.Version = 10;
            api.ProviderVersion = 10000;
            api.PointerSize = name == L"width32" ? 4 : 8;
            api.NumberOfProcessors = 2;
            TRACE_LOGFILE_HEADER64 header{};
            header.Version = api.Version;
            header.ProviderVersion = api.ProviderVersion;
            header.PointerSize = api.PointerSize;
            header.NumberOfProcessors = api.NumberOfProcessors;
            const USHORT width = api.PointerSize == 8 ? EVENT_HEADER_FLAG_64_BIT_HEADER : EVENT_HEADER_FLAG_32_BIT_HEADER;
            Row(scan, 1, true, 0, &header, api.PointerSize == 8 ? sizeof(header) : sizeof(TRACE_LOGFILE_HEADER32), 8, 2, width);
            if (name == L"duplicate_header") { Row(scan, 2, true, 0, &header, sizeof(header)); }
            if (name == L"disagree_api") { ++api.ProviderVersion; }
            BYTE virt[4] = {1,0,1,0};
            if (name == L"boolean") { virt[0] = 3; }
            Row(scan, 3, false, 36, virt, name == L"short" ? 3 : 4, name == L"other_logger" ? 9 : 8,
                name == L"version" ? 1 : 2, name == L"width_flags" ? EVENT_HEADER_FLAG_32_BIT_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER : width);
            if (name == L"late_conflict" || name == L"budget")
            {
                const ULONG last = name == L"budget" ? 8200 : 350;
                for (ULONG row = 4; row <= last; ++row)
                {
                    if (row == last) { virt[1] = 1; }
                    Row(scan, row, false, 36, virt, sizeof(virt));
                }
            }
            if (name == L"unplaced" || name == L"mixed_features")
            {
                ULONG p[107]{};
                p[1] = 7;
                Row(scan, 4, false, 35, p, sizeof(p));
                p[0] = name == L"unplaced" ? 256 : 1;
                p[1] = 8;
                Row(scan, 5, false, 35, p, sizeof(p));
            }
            EtlCapabilityCoverage coverage;
            coverage.Accounting = etl_profile::BufferAccounting::Matched;
            if (name == L"loss") { coverage.EventsLost = 1; }
            bool complete = false;
            std::wcout << name << L' ' << scan.SourceJson(L"fixture", api, coverage, complete) << L'\n';
        }
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 1) { Cases(); return 0; }
    if (argc != 2) { return 2; }
    Cursor cursor;
    EVENT_TRACE_LOGFILEW log{};
    log.LogFileName = argv[1];
    log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    log.EventRecordCallback = Original;
    log.Context = &cursor;
    auto trace = OpenTraceW(&log);
    if (trace == INVALID_PROCESSTRACE_HANDLE) { return 1; }
    const auto status = ProcessTrace(&trace, 1, nullptr, nullptr);
    CloseTrace(trace);
    return status || cursor.failed ? 1 : 0;
}
