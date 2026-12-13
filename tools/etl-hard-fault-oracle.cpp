// Test reader. Windows TDH resolves properties by their registered names.
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <bcrypt.h>
#include <objbase.h>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <map>
#include <new>
#include <tuple>
#include <unordered_map>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "tdh.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ole32.lib")

namespace
{
    constexpr GUID PageFault = {0x3d6fa8d3, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
    constexpr GUID Thread = {0x3d6fa8d1, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
    constexpr GUID Process = {0x3d6fa8d0, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
    constexpr GUID PerfInfo = {0xce1dbfb4, 0x137e, 0x4da6, {0x87, 0xb0, 0x3f, 0x59, 0xaa, 0x10, 0x2c, 0xbc}};
    constexpr GUID DiskIo = {0x3d6fa8d4, 0xfe05, 0x11d0, {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
    constexpr GUID FileIo = {0x90cbdc39, 0x4a3e, 0x11d1, {0x84, 0xf4, 0x00, 0x00, 0xf8, 0x04, 0x64, 0xe3}};
    constexpr GUID Handoff = {0x4dc673b7, 0xfb3f, 0x4099, {0x95, 0x2a, 0x37, 0xda, 0xc2, 0x7c, 0xf1, 0x94}};
    struct Counts
    {
        unsigned records = 0, faults = 0, diskRows = 0;
        ULONG error = 0;
        bool scheduler = false, activities = false, payloads = false, interrupts = false, disk = false, faultIo = false;
        bool commands = false, processLifetimes = false, switchFormats = false, schedulerIndex = false;
        bool processBoundaries = false, transfers = false;
        std::map<std::pair<ULONG, ULONGLONG>, unsigned> firstKey;
        struct Layout { unsigned count = 0, sampled = 0, readable = 0xfff, prefix = 0xfff; };
        std::map<std::tuple<USHORT, UCHAR, USHORT, USHORT>, Layout> formats;
        unsigned first = 0, last = 0;
        std::unordered_map<uint64_t, unsigned> firstPacket, firstObject;
    };

    template<typename T>
    bool Property(PEVENT_RECORD e, Counts& counts, PCWSTR name, T& value)
    {
        PROPERTY_DATA_DESCRIPTOR field{};
        field.PropertyName = reinterpret_cast<ULONGLONG>(name);
        field.ArrayIndex = ULONG_MAX;
        ULONG size = 0;
        counts.error = TdhGetPropertySize(e, 0, nullptr, 1, &field, &size);
        if (!counts.error && size != sizeof(T)) { counts.error = ERROR_INVALID_DATA; }
        if (!counts.error) { counts.error = TdhGetProperty(e, 0, nullptr, 1, &field, size, reinterpret_cast<PBYTE>(&value)); }
        return counts.error == ERROR_SUCCESS;
    }

    // Independent short ordinal window. Resolve every admitted source record in the window,
    // including operations other than the ones ultimately reported by the table query.
    void OperationWindow(PEVENT_RECORD e, Counts& c)
    {
        if (c.error || c.records < c.first || c.records > c.last) { return; }
        const auto& h = e->EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        const bool file = IsEqualGUID(h.ProviderId, FileIo) != 0;
        const bool disk = IsEqualGUID(h.ProviderId, DiskIo) != 0;
        if (c.faultIo && IsEqualGUID(h.ProviderId, PageFault) && op == 32)
        {
            // Read the original v2 payload independently of the production TDH field lookups.
            const unsigned width = h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER ? 4 : 8;
            if (h.EventDescriptor.Id || h.EventDescriptor.Version != 2 || !e->UserData || e->UserDataLength != 24+2*width)
            { c.error = ERROR_INVALID_DATA; return; }
            const auto* bytes = static_cast<const uint8_t*>(e->UserData);
            int64_t initial;
            uint64_t offset, object = 0;
            uint32_t tid, count;
            std::memcpy(&initial, bytes, 8);
            std::memcpy(&offset, bytes+8, 8);
            std::memcpy(&object, bytes+16+width, width);
            std::memcpy(&tid, bytes+16+2*width, 4);
            std::memcpy(&count, bytes+20+2*width, 4);
            try
            {
                auto label = object ? c.firstObject.emplace(object, c.records).first->second : 0;
                std::printf("{\"record\":%u,\"op\":32,\"tick\":%lld,\"initial\":%lld,\"tid\":%u,\"object\":%u,\"offset\":%llu,\"size\":%u}\n",
                    c.records, h.TimeStamp.QuadPart, initial, tid, label, offset, count);
            }
            catch (const std::bad_alloc&) { c.error = ERROR_NOT_ENOUGH_MEMORY; }
            return;
        }
        if (!(file && (op == 67 || op == 68 || op == 73 || op == 76)) && !(disk && op >= 10 && op <= 15)) { return; }
        if (h.EventDescriptor.Id != 0 || h.EventDescriptor.Version != 3) { c.error = ERROR_INVALID_DATA; return; }
        const bool narrow = (h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
        auto pointer = [&](PCWSTR name, uint64_t& v) {
            if (!narrow) { return Property(e, c, name, v); }
            uint32_t p = 0;
            if (!Property(e, c, name, p)) { return false; }
            v = p;
            return true;
        };
        uint64_t packet = 0, object = 0, offset = 0, extra = 0;
        uint32_t tid = 0, flags = 0, size = 0, status = 0;
        if (!pointer(file ? L"IrpPtr" : L"Irp", packet)) { return; }
        if (op == 76)
        {
            if (!pointer(L"ExtraInfo", extra) || !Property(e, c, L"NtStatus", status)) { return; }
        }
        else
        {
            if (!Property(e, c, file ? L"TTID" : L"IssuingThreadId", tid)) { return; }
            if ((file || op == 10 || op == 11) && !pointer(L"FileObject", object)) { return; }
            if ((op == 67 || op == 68) && (!Property(e, c, L"IoFlags", flags) || !Property(e, c, L"IoSize", size) ||
                !Property(e, c, L"Offset", offset))) { return; }
            if (c.faultIo && disk && (op == 10 || op == 11) && !Property(e, c, L"TransferSize", size)) { return; }
        }
        try
        {
            unsigned p = packet ? c.firstPacket.emplace(packet, c.records).first->second : 0;
            unsigned o = object ? c.firstObject.emplace(object, c.records).first->second : 0;
            std::printf("{\"record\":%u,\"op\":%u,\"tick\":%lld,\"tid\":%u,\"packet\":%u,\"object\":%u,"
                "\"offset\":%llu,\"size\":%u,\"flags\":%u,\"status\":%u,\"extra\":%llu}\n",
                c.records, static_cast<unsigned>(op), h.TimeStamp.QuadPart, tid, p, o, offset, size, flags, status, extra);
        }
        catch (const std::bad_alloc&) { c.error = ERROR_NOT_ENOUGH_MEMORY; }
    }

    void DiskRecord(PEVENT_RECORD e, Counts& counts)
    {
        const auto& h = e->EventHeader;
        const auto& d = h.EventDescriptor;
        if (counts.error || !IsEqualGUID(h.ProviderId, DiskIo) || d.Id != 0 || d.Opcode < 10 || d.Opcode > 15) { return; }
        PROPERTY_DATA_DESCRIPTOR irp{};
        irp.PropertyName = reinterpret_cast<ULONGLONG>(L"Irp");
        irp.ArrayIndex = ULONG_MAX;
        ULONG width = 0;
        counts.error = TdhGetPropertySize(e, 0, nullptr, 1, &irp, &width);
        if (counts.error) { return; }
        if ((width != 4 && width != 8) || (d.Version != 2 && d.Version != 3)) { counts.error = ERROR_INVALID_DATA; return; }
        uint64_t packet = 0, response = 0;
        counts.error = TdhGetProperty(e, 0, nullptr, 1, &irp, width, reinterpret_cast<PBYTE>(&packet));
        uint32_t tid = 0, disk = 0, bytes = 0;
        const bool transfer = d.Opcode == 10 || d.Opcode == 11;
        if (counts.error || (d.Version == 3 && !Property(e, counts, L"IssuingThreadId", tid)) ||
            (transfer && !Property(e, counts, L"TransferSize", bytes)) ||
            ((transfer || d.Opcode == 14) && (!Property(e, counts, L"DiskNumber", disk) || !Property(e, counts, L"HighResResponseTime", response)))) { return; }
        ++counts.diskRows;
        unsigned first = 0;
        try { if (packet) { first = counts.firstPacket.emplace(packet, counts.diskRows).first->second; } }
        catch (const std::bad_alloc&) { counts.error = ERROR_NOT_ENOUGH_MEMORY; return; }
        std::printf("{\"record_ordinal\":%u,\"disk_ordinal\":%u,\"packet_first_ordinal\":%u,\"opcode\":%u,\"version\":%u,"
            "\"pointer_bytes\":%lu,\"logger_id\":%u,\"cpu\":%u,\"issuing_tid\":%u,\"raw_timestamp\":\"%lld\","
            "\"disk\":%u,\"bytes\":%u,\"response_ticks\":\"%llu\"}\n",
            counts.records, counts.diskRows, first, static_cast<unsigned>(d.Opcode), static_cast<unsigned>(d.Version), width,
            static_cast<unsigned>(e->BufferContext.LoggerId), static_cast<unsigned>(GetEventProcessorIndex(e)), tid, h.TimeStamp.QuadPart, disk, bytes, response);
    }

    void Scheduler(PEVENT_RECORD e, Counts& counts)
    {
        const auto& h = e->EventHeader;
        const auto op = h.EventDescriptor.Opcode, version = h.EventDescriptor.Version;
        uint32_t tid = 0, other = 0;
        if (op == 36 && version >= 2 && version <= 4)
        {
            int8_t state = 0, reason = 0;
            if (!Property(e, counts, L"NewThreadId", tid) || !Property(e, counts, L"OldThreadId", other) ||
                !Property(e, counts, L"OldThreadState", state) || !Property(e, counts, L"OldThreadWaitReason", reason)) { return; }
            std::printf("{\"new_thread_id\":%u,\"old_thread_id\":%u,\"old_state\":%d,\"old_wait_reason\":%d", tid, other, state, reason);
        }
        else if (op == 36 && version == 5 && counts.schedulerIndex)
        {
            if (e->UserDataLength != 28 || !e->UserData) { counts.error = ERROR_INVALID_DATA; return; }
            std::printf("{\"raw_payload_hex\":\"");
            const auto* bytes = static_cast<const UCHAR*>(e->UserData);
            for (USHORT i = 0; i < e->UserDataLength; ++i) { std::printf("%02x", static_cast<unsigned>(bytes[i])); }
            std::putchar('"');
        }
        else if (op == 50 && version == 2)
        {
            uint8_t flags = 0;
            if (!Property(e, counts, L"TThreadId", tid) || !Property(e, counts, L"Flag", flags)) { return; }
            int8_t reason = 0, increment = 0, reserved = 0;
            if (!Property(e, counts, L"AdjustReason", reason) || !Property(e, counts, L"AdjustIncrement", increment) ||
                !Property(e, counts, L"Reserved", reserved)) { return; }
            std::printf("{\"payload_tid\":%u,\"ready_flags\":%u,\"adjust_reason\":%d,\"adjust_increment\":%d,"
                "\"reserved_field\":%d,\"header_thread_id\":%lu,\"header_process_id\":%lu,\"header_flags\":%u",
                tid, static_cast<unsigned>(flags), reason, increment, reserved, h.ThreadId, h.ProcessId, static_cast<unsigned>(h.Flags));
        }
        else if (op >= 1 && op <= 4 && version == 3)
        {
            if (!Property(e, counts, L"TThreadId", tid) || !Property(e, counts, L"ProcessId", other)) { return; }
            std::printf("{\"payload_tid\":%u,\"payload_pid\":%u", tid, other);
        }
        else { return; }
        std::printf(",\"record_ordinal\":%u,\"raw_timestamp\":\"%lld\",\"cpu\":%u,\"logger_id\":%u,\"opcode\":%u,\"version\":%u}\n",
            counts.records, h.TimeStamp.QuadPart, static_cast<unsigned>(GetEventProcessorIndex(e)),
            static_cast<unsigned>(e->BufferContext.LoggerId), static_cast<unsigned>(op), static_cast<unsigned>(version));
    }

    void ProcessCommand(PEVENT_RECORD event, Counts& counts)
    {
        const auto& h = event->EventHeader;
        if (counts.error || !IsEqualGUID(h.ProviderId, Process) || h.EventDescriptor.Opcode != 1 ||
            h.EventDescriptor.Version < 2 || h.EventDescriptor.Version > 4) { return; }
        ULONG pid = 0;
        if (!Property(event, counts, L"ProcessId", pid)) { return; }
        PROPERTY_DATA_DESCRIPTOR descriptor{};
        descriptor.PropertyName = reinterpret_cast<ULONGLONG>(L"CommandLine");
        descriptor.ArrayIndex = ULONG_MAX;
        ULONG length = 0;
        counts.error = TdhGetPropertySize(event, 0, nullptr, 1, &descriptor, &length);
        if (counts.error || length <= 2) { return; }
        std::array<BYTE, 65536> buffer;
        if (length > buffer.size() || length % 2) { counts.error = ERROR_INVALID_DATA; return; }
        counts.error = TdhGetProperty(event, 0, nullptr, 1, &descriptor, length, buffer.data());
        if (counts.error) { return; }
        if (buffer[length-2] || buffer[length-1]) { counts.error = ERROR_INVALID_DATA; return; }
        std::array<BYTE, 32> hash{};
        if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, buffer.data(), length-2, hash.data(), static_cast<ULONG>(hash.size())) < 0)
        { counts.error = ERROR_INVALID_DATA; return; }
        std::printf("{\"record_ordinal\":%u,\"payload_pid\":%lu,\"command_utf16le_sha256\":\"", counts.records, pid);
        for (auto b : hash) { std::printf("%02x", b); }
        std::puts("\"}");
    }

    // Describe the format without retaining thread IDs, payloads or timestamps.
    void ObserveSwitchFormat(PEVENT_RECORD e, Counts& counts)
    {
        const auto& h = e->EventHeader;
        if (counts.error || !IsEqualGUID(h.ProviderId, Thread) || h.EventDescriptor.Opcode != 36) { return; }
        auto& format = counts.formats[{h.EventDescriptor.Id, h.EventDescriptor.Version, e->UserDataLength, h.Flags}];
        if (counts.formats.size() > 32) { counts.error = ERROR_INVALID_DATA; return; }
        ++format.count;
        if (format.sampled >= 8) { return; }
        ++format.sampled;
        PCWSTR names[]{L"NewThreadId", L"OldThreadId", L"NewThreadPriority", L"OldThreadPriority", L"PreviousCState",
            L"SpareByte", L"OldThreadWaitReason", h.EventDescriptor.Version == 2 ? L"OldThreadWaitMode" : L"ThreadFlags",
            L"OldThreadState", L"OldThreadWaitIdealProcessor", L"NewThreadWaitTime", L"Reserved"};
        constexpr ULONG sizes[]{4, 4, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4};
        ULONG offset = 0;
        for (unsigned i = 0; i < std::size(names); ++i)
        {
            PROPERTY_DATA_DESCRIPTOR prop{};
            prop.PropertyName = reinterpret_cast<ULONGLONG>(names[i]);
            prop.ArrayIndex = ULONG_MAX;
            ULONG length = 0;
            BYTE bytes[4]{};
            const bool read = TdhGetPropertySize(e, 0, nullptr, 1, &prop, &length) == ERROR_SUCCESS &&
                length == sizes[i] && TdhGetProperty(e, 0, nullptr, 1, &prop, length, bytes) == ERROR_SUCCESS;
            if (!read) { format.readable &= ~(1u << i); }
            if (!read || !e->UserData || e->UserDataLength < offset + length ||
                std::memcmp(static_cast<const BYTE*>(e->UserData) + offset, bytes, length))
            { format.prefix &= ~(1u << i); }
            offset += sizes[i];
        }
    }

    void WINAPI Observe(PEVENT_RECORD event)
    {
        auto& counts = *static_cast<Counts*>(event->UserContext);
        ++counts.records;
        const auto& h = event->EventHeader;
        const auto& d = h.EventDescriptor;
        if (counts.switchFormats) { ObserveSwitchFormat(event, counts); return; }
        if (counts.transfers)
        {
            constexpr GUID tcp = {0x9a280ac0, 0xc8e0, 0x11d1, {0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2}};
            constexpr GUID udp = {0xbf3a50c5, 0xa9c9, 0x4988, {0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80}};
            if (counts.error || (!IsEqualGUID(h.ProviderId, tcp) && !IsEqualGUID(h.ProviderId, udp)) ||
                (d.Opcode != 10 && d.Opcode != 11 && d.Opcode != 26 && d.Opcode != 27)) { return; }
            ULONG pid = 0, bytes = 0;
            if (!Property(event, counts, L"PID", pid) || !Property(event, counts, L"size", bytes)) { return; }
            std::printf("{\"stream\":\"%s\",\"record_ordinal\":%u,\"raw_timestamp\":\"%lld\",\"pid\":%lu,"
                "\"logger_id\":%u,\"opcode\":%u,\"version\":%u,\"transfer_bytes\":%lu,\"payload_bytes\":%u,\"pointer_bytes\":%u}\n",
                IsEqualGUID(h.ProviderId, tcp) ? "tcp" : "udp", counts.records, h.TimeStamp.QuadPart, pid,
                unsigned(event->BufferContext.LoggerId), unsigned(d.Opcode), unsigned(d.Version), bytes,
                unsigned(event->UserDataLength), (h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4u : 8u);
            return;
        }
        if (counts.processBoundaries)
        {
            if (counts.error || !IsEqualGUID(h.ProviderId, Process) || d.Id != 0 ||
                ((d.Opcode < 1 || d.Opcode > 4) && d.Opcode != 39)) { return; }
            ULONG pid = 0, narrowKey = 0;
            ULONGLONG key = 0;
            if (!Property(event, counts, L"ProcessId", pid)) { return; }
            if (h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER)
            {
                if (!Property(event, counts, L"UniqueProcessKey", narrowKey)) { return; }
                key = narrowKey;
            }
            else if (!Property(event, counts, L"UniqueProcessKey", key)) { return; }
            // The equality label is local to the selected PID. Never export the key.
            unsigned label = 0;
            try
            {
                if (key) { label = counts.firstKey.emplace(std::make_pair(pid, key), counts.records).first->second; }
            }
            catch (const std::bad_alloc&) { counts.error = ERROR_OUTOFMEMORY; return; }
            std::printf("{\"record_ordinal\":%u,\"payload_pid\":%lu,\"opcode\":%u,\"version\":%u,"
                "\"logger_id\":%u,\"raw_timestamp\":\"%lld\",\"key_record\":",
                counts.records, pid, static_cast<unsigned>(d.Opcode), static_cast<unsigned>(d.Version),
                static_cast<unsigned>(event->BufferContext.LoggerId), h.TimeStamp.QuadPart);
            if (label) { std::printf("%u", label); }
            else { std::printf("null"); }
            std::puts("}");
            return;
        }
        if (counts.processLifetimes)
        {
            if (!counts.error && IsEqualGUID(h.ProviderId, Process) && d.Id == 0 && (d.Opcode == 1 || d.Opcode == 2))
            {
                ULONG pid = 0;
                if (Property(event, counts, L"ProcessId", pid))
                {
                    std::printf("{\"record_ordinal\":%u,\"payload_pid\":%lu,\"opcode\":%u,\"logger_id\":%u,\"raw_timestamp\":\"%lld\"}\n",
                        counts.records, pid, static_cast<unsigned>(d.Opcode), static_cast<unsigned>(event->BufferContext.LoggerId),
                        h.TimeStamp.QuadPart);
                }
            }
            return;
        }
        if (counts.commands) { ProcessCommand(event, counts); return; }
        if (counts.first) { OperationWindow(event, counts); return; }
        if (counts.disk) { DiskRecord(event, counts); return; }
        if (counts.interrupts)
        {
            if (counts.error || !IsEqualGUID(h.ProviderId, PerfInfo) || d.Id != 0 ||
                (d.Opcode != 50 && d.Opcode != 95 && (d.Opcode < 66 || d.Opcode > 69))) { return; }
            int64_t entry = 0;
            if (!Property(event, counts, L"InitialTime", entry)) { return; }
            std::printf("{\"record_ordinal\":%u,\"opcode\":%u,\"cpu\":%u,\"initial_qpc\":\"%lld\",\"stop_qpc\":\"%lld\"}\n",
                counts.records, static_cast<unsigned>(d.Opcode), static_cast<unsigned>(GetEventProcessorIndex(event)), entry, h.TimeStamp.QuadPart);
            return;
        }
        if (!counts.error && counts.activities && (d.Opcode == 1 || d.Opcode == 2) &&
            !(h.Flags & (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_TRACE_MESSAGE)))
        {
            wchar_t provider[40]{}, activity[40]{};
            if (!StringFromGUID2(h.ProviderId, provider, 40) || !StringFromGUID2(h.ActivityId, activity, 40))
            { counts.error = ERROR_INVALID_DATA; return; }
            std::printf("{\"record_kind\":\"activity_boundary\",\"record_ordinal\":%u,\"raw_timestamp\":\"%lld\","
                "\"provider_guid\":\"%ls\",\"activity_id\":\"%ls\",\"event_id\":%u,\"task\":%u,\"opcode\":%u,"
                "\"version\":%u,\"channel\":%u,\"header_flags\":%u,\"event_property\":%u,\"logger_id\":%u,\"header_process_id\":%lu,\"header_thread_id\":%lu",
                counts.records, h.TimeStamp.QuadPart, provider, activity, static_cast<unsigned>(d.Id), static_cast<unsigned>(d.Task),
                static_cast<unsigned>(d.Opcode), static_cast<unsigned>(d.Version), static_cast<unsigned>(d.Channel),
                static_cast<unsigned>(h.Flags), static_cast<unsigned>(h.EventProperty), static_cast<unsigned>(event->BufferContext.LoggerId), h.ProcessId, h.ThreadId);
            if (counts.payloads)
            {
                std::printf(",\"length\":%u,\"raw\":", static_cast<unsigned>(event->UserDataLength));
                const bool scheduling = IsEqualGUID(h.ProviderId, Handoff) && d.Version == 2 && d.Channel == 0 && d.Opcode == 2 &&
                    ((d.Id == 8 && d.Task == 4) || (d.Id == 10 && d.Task == 5) || (d.Id == 19 && d.Task == 8) || (d.Id == 21 && d.Task == 9));
                if (event->UserDataLength > 1024 || (event->UserDataLength && (!event->UserData || !scheduling))) { std::printf("null"); }
                else
                {
                    std::putchar('"');
                    const auto* bytes = static_cast<const unsigned char*>(event->UserData);
                    for (unsigned i = 0; i < event->UserDataLength; ++i) { std::printf("%02x", static_cast<unsigned>(bytes[i])); }
                    std::putchar('"');
                }
            }
            std::puts("}");
            return;
        }
        if (!counts.error && counts.activities && IsEqualGUID(h.ProviderId, Thread) && d.Id == 0 && d.Opcode >= 1 && d.Opcode <= 4)
        { Scheduler(event, counts); return; }
        if (!counts.error && counts.scheduler && h.EventDescriptor.Id == 0 && IsEqualGUID(h.ProviderId, Thread))
        { Scheduler(event, counts); return; }
        if (counts.error || !IsEqualGUID(h.ProviderId, PageFault) || h.EventDescriptor.Id != 0 ||
            h.EventDescriptor.Opcode != 32 || h.EventDescriptor.Version != 2) { return; }
        constexpr PCWSTR names[] = {L"InitialTime", L"ReadOffset", L"VirtualAddress", L"FileObject", L"TThreadId", L"ByteCount"};
        std::array<BYTE, 40> payload{};
        uint64_t values[6]{};
        ULONG length = 0, pointerWidth = 0;
        for (size_t i = 0; i < std::size(names); ++i)
        {
            PROPERTY_DATA_DESCRIPTOR field{};
            field.PropertyName = reinterpret_cast<ULONGLONG>(names[i]);
            field.ArrayIndex = ULONG_MAX;
            ULONG size = 0;
            counts.error = TdhGetPropertySize(event, 0, nullptr, 1, &field, &size);
            if (counts.error) { return; }
            if (i == 2) { pointerWidth = size; }
            if ((i < 2 && size != 8) || (i == 2 && size != 4 && size != 8) ||
                (i == 3 && size != pointerWidth) || (i >= 4 && size != 4) || size > payload.size() - length)
            { counts.error = ERROR_INVALID_DATA; return; }
            counts.error = TdhGetProperty(event, 0, nullptr, 1, &field, size, payload.data() + length);
            if (counts.error) { return; }
            std::memcpy(&values[i], payload.data() + length, size);
            length += size;
        }
        ++counts.faults;
        std::printf("{\"record_ordinal\":%u,\"pointer_bytes\":%lu,\"cpu\":%u,\"header_thread_id\":%lu,"
            "\"raw_timestamp\":\"%lld\",\"initial_time_raw\":\"%llu\",\"read_offset\":\"%llu\","
            "\"faulting_thread_id\":%llu,\"byte_count\":%llu", counts.records, pointerWidth,
            static_cast<unsigned>(GetEventProcessorIndex(event)), h.ThreadId, h.TimeStamp.QuadPart, values[0],
            values[1], values[4], values[5]);
        if (counts.faults == 1)
        {
            std::array<BYTE, 32> hash{};
            if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, payload.data(), length, hash.data(),
                           static_cast<ULONG>(hash.size())) < 0) { counts.error = ERROR_INVALID_DATA; return; }
            std::printf(",\"first_payload_sha256\":\"");
            for (auto b : hash) { std::printf("%02x", b); }
            std::putchar('"');
        }
        std::puts("}");
    }
}

int wmain(int argc, wchar_t** argv)
{
    const bool payloads = argc == 3 && std::wcscmp(argv[2], L"--marker-data") == 0;
    const bool interrupts = argc == 3 && std::wcscmp(argv[2], L"--interrupts") == 0;
    const bool disk = argc == 3 && std::wcscmp(argv[2], L"--disk-requests") == 0;
    const bool commands = argc == 3 && std::wcscmp(argv[2], L"--process-commands") == 0;
    const bool processBoundaries = argc == 3 && std::wcscmp(argv[2], L"--process-boundaries") == 0;
    const bool processLifetimes = processBoundaries || (argc == 3 && std::wcscmp(argv[2], L"--process-lifetimes") == 0);
    const bool switchFormats = argc == 3 && std::wcscmp(argv[2], L"--switch-formats") == 0;
    const bool schedulerIndex = argc == 3 && std::wcscmp(argv[2], L"--scheduler-index") == 0;
    const bool faultIo = argc == 5 && std::wcscmp(argv[2], L"--fault-file-window") == 0;
    const bool files = faultIo || (argc == 5 && std::wcscmp(argv[2], L"--file-window") == 0);
    const bool transfers = argc == 3 && std::wcscmp(argv[2], L"--transfer-rows") == 0;
    if ((!files && !transfers && argc != 2 && (argc != 3 || (!commands && !processLifetimes && !switchFormats && !schedulerIndex && !payloads && !interrupts && !disk && std::wcscmp(argv[2], L"--scheduler") != 0 && std::wcscmp(argv[2], L"--activities") != 0))) ||
        GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) != FILE_TYPE_PIPE) { return 2; }
    Counts counts;
    counts.transfers = transfers;
    counts.commands = commands;
    counts.processLifetimes = processLifetimes;
    counts.processBoundaries = processBoundaries;
    counts.switchFormats = switchFormats;
    counts.faultIo = faultIo;
    if (files)
    {
        auto number = [](PCWSTR s) -> unsigned {
            const auto len = std::wcslen(s);
            return len && len <= 7 && std::wcsspn(s, L"0123456789") == len ? std::wcstoul(s, nullptr, 10) : 0;
        };
        counts.first = number(argv[3]);
        counts.last = number(argv[4]);
        if (!counts.first || counts.last < counts.first || counts.last - counts.first > 4096) { return 2; }
    }
    counts.schedulerIndex = schedulerIndex;
    counts.scheduler = schedulerIndex || (argc == 3 && std::wcscmp(argv[2], L"--scheduler") == 0);
    counts.payloads = payloads;
    counts.interrupts = interrupts;
    counts.disk = disk;
    counts.activities = payloads || (argc == 3 && std::wcscmp(argv[2], L"--activities") == 0);
    EVENT_TRACE_LOGFILEW log{};
    log.LogFileName = argv[1];
    log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    log.Context = &counts;
    log.EventRecordCallback = Observe;
    auto trace = OpenTraceW(&log);
    if (trace == INVALID_PROCESSTRACE_HANDLE) { return 1; }
    auto rc = ProcessTrace(&trace, 1, nullptr, nullptr);
    CloseTrace(trace);
    if (rc != ERROR_SUCCESS || counts.error)
    { std::fprintf(stderr, "Windows ETW status %lu, TDH status %lu\n", rc, counts.error); return 1; }
    for (const auto& entry : counts.formats)
    {
        const auto [id, version, length, flags] = entry.first;
        const auto& format = entry.second;
        std::printf("{\"id\":%u,\"version\":%u,\"bytes\":%u,\"flags\":%u,\"count\":%u,\"sampled\":%u,\"readable_mask\":%u,\"prefix_mask\":%u}\n",
            static_cast<unsigned>(id), static_cast<unsigned>(version), static_cast<unsigned>(length), static_cast<unsigned>(flags),
            format.count, format.sampled, format.readable, format.prefix);
    }
    std::printf("{\"records_seen\":%u,\"decoded_hard_faults\":%u,\"clock_type\":%lu,\"frequency\":%lld}\n",
        counts.records, counts.faults, log.LogfileHeader.ReservedFlags, log.LogfileHeader.PerfFreq.QuadPart);
    return std::ferror(stdout) ? 1 : 0;
}
