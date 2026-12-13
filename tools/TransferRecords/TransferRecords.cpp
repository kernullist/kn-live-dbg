// Private, bounded projection of one saved ETL for process-level I/O timing.
#include "TransferFields.h"
#include "../../user/ContentHash.h"
#include "../../user/EtlCaptureSettings.h"
#include "../../user/EtlProcessEvidence.h"
#include <evntrace.h>
#include <iostream>
#include <map>
#include <tuple>
#pragma comment(lib, "advapi32.lib")

namespace
{
    using namespace etl_profile;
    constexpr unsigned Page = 1024;
    struct Row
    {
        const wchar_t* kind;
        uint32_t record, pid, value;
        int64_t timestamp;
        uint16_t logger, length;
        uint8_t opcode, version, width;
    };

    struct Selection
    {
        std::vector<Row> rows;
        std::map<std::tuple<uint16_t, uint32_t, uint64_t>, uint32_t> first;
        uint32_t records = 0, buffers = 0, losses = 0, after = 0;
        uint32_t processes = 0, transfers = 0, unsupportedProcesses = 0, unsupportedTransfers = 0;
        bool exceeded = false;

        void Add(const EVENT_RECORD& e, const wchar_t* kind, uint32_t pid, uint32_t value, uint8_t width)
        {
            if (processes + transfers <= after || rows.size() == Page) { return; }
            const auto& d = e.EventHeader.EventDescriptor;
            rows.push_back({kind, records, pid, value, e.EventHeader.TimeStamp.QuadPart, e.BufferContext.LoggerId,
                e.UserDataLength, d.Opcode, d.Version, width});
        }

        void Read(const EVENT_RECORD& e)
        {
            if (records == MaxEventRecords) { exceeded = true; return; }
            ++records;
            if (LossMarker(e.EventHeader)) { ++losses; }
            Transfer t;
            const auto match = DecodeTransfer(e, t);
            if (match == Match::Decoded)
            {
                ++transfers;
                Add(e, t.tcp ? L"tcp" : L"udp", t.pid, t.bytes, t.width);
                return;
            }
            if (match == Match::Unsupported) { ++unsupportedTransfers; return; }
            ProcessEvent p;
            const auto process = DecodeProcess(e, records, p);
            if (process == Match::Unsupported) { ++unsupportedProcesses; }
            if (process != Match::Decoded) { return; }
            if (processes == MaxProcessEvents) { exceeded = true; return; }
            ++processes;
            uint32_t label = 0;
            if (p.key) { label = first.emplace(std::make_tuple(p.logger, p.pid, p.key), records).first->second; }
            Add(e, L"process", p.pid, label, p.width);
        }
    };

    void WINAPI Observe(PEVENT_RECORD e)
    {
        auto& s = *static_cast<Selection*>(e->UserContext);
        if (s.exceeded) { return; }
        try { s.Read(*e); }
        catch (const std::bad_alloc&) { s.exceeded = true; }
    }

    ULONG WINAPI Buffer(PEVENT_TRACE_LOGFILEW log)
    {
        auto& s = *static_cast<Selection*>(log->Context);
        ++s.buffers;
        return !s.exceeded;
    }

    bool Scan(std::wstring& path, Selection& s, EVENT_TRACE_LOGFILEW& log)
    {
        log.LogFileName = path.data();
        log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
        log.EventRecordCallback = Observe;
        log.BufferCallback = Buffer;
        log.Context = &s;
        auto trace = OpenTraceW(&log);
        if (trace == INVALID_PROCESSTRACE_HANDLE) { return false; }
        const auto rc = ProcessTrace(&trace, 1, nullptr, nullptr);
        CloseTrace(trace);
        return rc == ERROR_SUCCESS && !s.exceeded;
    }

    void Write(const Row& r)
    {
        std::wcout << L"{\"stream\":\"" << r.kind << L"\",\"record_ordinal\":" << r.record
            << L",\"raw_timestamp\":\"" << r.timestamp << L"\",\"logger_id\":" << r.logger
            << L",\"pid\":" << r.pid << L",\"opcode\":" << unsigned(r.opcode)
            << L",\"version\":" << unsigned(r.version) << L",\"pointer_bytes\":" << unsigned(r.width)
            << L",\"payload_bytes\":" << r.length;
        if (std::wstring_view(r.kind) == L"process")
        { std::wcout << L",\"key_record\":" << (r.value ? std::to_wstring(r.value) : L"null"); }
        else { std::wcout << L",\"transfer_bytes\":" << r.value; }
        std::wcout << L'}';
    }

    int Run(int argc, wchar_t** argv)
    {
        const auto output = GetFileType(GetStdHandle(STD_OUTPUT_HANDLE));
        if (argc != 4 || (output != FILE_TYPE_PIPE && output != FILE_TYPE_DISK)) { return 2; }
        Selection s;
        const std::wstring_view cursor = argv[3];
        if (cursor.empty() || cursor.size() > 7 || (cursor.size() > 1 && cursor.front() == L'0')) { return 2; }
        for (const auto c : cursor)
        {
            if (c < L'0' || c > L'9') { return 2; }
            s.after = 10 * s.after + static_cast<uint32_t>(c - L'0');
        }
        if (s.after > MaxEventRecords || s.after % Page) { return 2; }
        s.rows.reserve(Page);
        const std::wstring pin = argv[2];
        if (pin.size() != 64 || pin.find_first_not_of(L"0123456789abcdef") != std::wstring::npos) { return 2; }
        const HANDLE raw = CreateFileW(argv[1], GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (raw == INVALID_HANDLE_VALUE) { return 1; }
        const std::unique_ptr<void, decltype(&CloseHandle)> held(raw, &CloseHandle);
        FILE_ATTRIBUTE_TAG_INFO tag{};
        LARGE_INTEGER bytes{};
        if (GetFileType(raw) != FILE_TYPE_DISK || !GetFileInformationByHandleEx(raw, FileAttributeTagInfo, &tag, sizeof(tag)) ||
            (tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) || !GetFileSizeEx(raw, &bytes) ||
            bytes.QuadPart <= 0 || static_cast<uint64_t>(bytes.QuadPart) > etl_profile::MaxFileBytes) { return 1; }
        std::wstring path(32768, L'\0');
        const auto length = GetFinalPathNameByHandleW(raw, path.data(), static_cast<DWORD>(path.size()), VOLUME_NAME_GUID);
        if (!length || length >= path.size()) { return 1; }
        path.resize(length);
        ContentHash hash;
        std::vector<uint8_t> block(65536);
        DWORD used;
        do
        {
            if (!ReadFile(raw, block.data(), static_cast<DWORD>(block.size()), &used, nullptr) ||
                (used && !hash.Add(block.data(), used))) { return 1; }
        } while (used);
        if (hash.Finish() != pin) { return 1; }
        EVENT_TRACE_LOGFILEW log{};
        if (!Scan(path, s, log)) { return 1; }
        const auto& h = log.LogfileHeader;
        const auto coverage = etl_profile::AccountBuffers(h.LogFileMode, h.BuffersWritten, s.buffers);
        const auto count = s.processes + s.transfers;
        if (s.after && s.after >= count) { return 2; }
        const bool complete = coverage == BufferAccounting::Matched && !s.losses && !h.EventsLost && !h.BuffersLost &&
            !s.unsupportedProcesses && !s.unsupportedTransfers && h.ReservedFlags == 1 && h.PerfFreq.QuadPart > 0;
        std::wcout << L"{\"schema\":\"kn.etl_transfer_records.v1\",\"status\":\"" << (complete ? L"read" : L"partial")
            << L"\",\"source_sha256\":\"" << pin << L"\",\"source_bytes\":" << bytes.QuadPart
            << L",\"tcp_provider\":\"9a280ac0-c8e0-11d1-84e2-00c04fb998a2\",\"udp_provider\":\"bf3a50c5-a9c9-4988-a005-2df0b7c80f80\""
            << L",\"process_provider\":\"3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c\""
            << L",\"clock_type\":" << h.ReservedFlags << L",\"frequency\":\"" << h.PerfFreq.QuadPart << L"\""
            << L",\"pointer_bytes\":" << h.PointerSize << L",\"processors\":" << h.NumberOfProcessors
            << L",\"start_filetime\":\"" << h.StartTime.QuadPart << L"\",\"end_filetime\":\"" << h.EndTime.QuadPart
            << L"\",\"log_mode\":" << h.LogFileMode << L",\"events_lost\":" << h.EventsLost << L",\"buffers_lost\":" << h.BuffersLost
            << L",\"buffers_written\":" << h.BuffersWritten << L",\"records_seen\":" << s.records << L",\"buffers_processed\":" << s.buffers
            << L",\"buffer_comparison\":\"" << BufferComparisonName(coverage) << L"\",\"loss_marker_records\":" << s.losses
            << L",\"process_marks\":" << s.processes << L",\"transfer_marks\":" << s.transfers
            << L",\"unsupported_process_marks\":" << s.unsupportedProcesses << L",\"unsupported_transfer_marks\":" << s.unsupportedTransfers
            << L",\"after\":" << s.after << L",\"next_after\":" << (count > s.after+Page ? std::to_wstring(s.after+Page) : L"null")
            << L",\"activity_marks\":[";
        bool first = true;
        for (const auto& row : s.rows) { if (!first) { std::wcout << L','; } first = false; Write(row); }
        std::wcout << L"]}\n";
        return std::wcout.good() && complete ? 0 : 1;
    }
}

int wmain(int argc, wchar_t** argv)
{
    try { return Run(argc, argv); }
    catch (const std::bad_alloc&) { return 1; }
}
