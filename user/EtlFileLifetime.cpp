#include "EtlFileLifetime.h"
#include "EtlFileIoFields.h"
#include "ContentHash.h"
#include "McpJson.h"
#include <algorithm>

namespace etl_file_lifetime
{
    using etl_profile::FileIoField;
    using mcpjson::Quote;

    static const wchar_t* ReadSpelling(PEVENT_RECORD e, const wchar_t* name, ULONG prefix, std::wstring& text, bool hashOnly = false);

    namespace
    {
        constexpr GUID KernelFile = {0xedd08927,0x9cc4,0x4e65,{0xb9,0x70,0xc2,0x56,0x0f,0xb5,0xc2,0x89}};
        bool Body(const EVENT_RECORD& e)
        {
            return e.UserData && e.UserDataLength && (!e.ExtendedDataCount || e.ExtendedData);
        }

        uint8_t ManifestWidth(const EVENT_HEADER& h)
        {
            if (h.Flags & EVENT_HEADER_FLAG_CLASSIC_HEADER) { return 0; }
            switch (h.Flags & (EVENT_HEADER_FLAG_32_BIT_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER))
            {
            case EVENT_HEADER_FLAG_32_BIT_HEADER: return 4;
            case EVENT_HEADER_FLAG_64_BIT_HEADER: return 8;
            default: return 0;
            }
        }

        bool ManifestField(PEVENT_RECORD e, PCWSTR name, ULONG offset, ULONG size, void* field)
        {
            return Body(*e) && offset + size <= e->UserDataLength && FileIoField(e, name, size, field) &&
                std::memcmp(static_cast<const BYTE*>(e->UserData) + offset, field, size) == 0;
        }

        std::wstring PayloadDigest(const EVENT_RECORD& e)
        {
            ContentHash hash;
            return Body(e) && hash.Add(static_cast<const uint8_t*>(e.UserData), e.UserDataLength) ? hash.Finish() : std::wstring{};
        }

        bool Before(const Record& a, const Record& b) { return a.number && b.number && a.number < b.number && a.tick < b.tick; }
        bool Transfer(uint8_t op) { return op == 67 || op == 68; }
        bool Directory(uint8_t op) { return op == 72 || op == 77; }
        std::wstring Ordinal(const Record* r) { return r && r->number ? std::to_wstring(r->number) : L"null"; }
        std::wstring Number(std::optional<uint32_t> n) { return n ? std::to_wstring(*n) : L"null"; }
        std::wstring Count(std::optional<uint64_t> n) { return n ? Quote(std::to_wstring(*n)) : L"null"; }
    }

    void Record::Capture(PEVENT_RECORD e, uint32_t ordinal)
    {
        const auto& h = e->EventHeader;
        number = ordinal;
        tick = h.TimeStamp.QuadPart;
        logger = e->BufferContext.LoggerId;
        bytes = e->UserDataLength;
        version = h.EventDescriptor.Version;
        width = etl_profile::ClassicPointerWidth(h, version);
        opcode = h.EventDescriptor.Opcode;
        headerPid = h.ProcessId;
        headerTid = h.ThreadId;
        flags = h.Flags;
        cpu = GetEventProcessorIndex(e);
        digest = PayloadDigest(*e);
    }

    bool Record::SameEvent(PEVENT_RECORD e, uint32_t ordinal) const
    {
        const auto& h = e->EventHeader;
        return ordinal == number && h.EventDescriptor.Opcode == opcode && h.TimeStamp.QuadPart == tick &&
            e->BufferContext.LoggerId == logger && etl_profile::ClassicPointerWidth(h, version) == width &&
            e->UserDataLength == bytes && !digest.empty() && digest == PayloadDigest(*e);
    }

    bool Record::SameContext(PEVENT_RECORD e, uint32_t ordinal) const
    {
        const auto& h = e->EventHeader;
        return IsEqualGUID(h.ProviderId, etl_profile::FileIoProvider) && h.ProcessId == headerPid &&
            h.ThreadId == headerTid && h.Flags == flags && GetEventProcessorIndex(e) == cpu && SameEvent(e, ordinal);
    }

    std::wstring Record::Json() const
    {
        if (!number) { return L"null"; }
        return L"{\"record_ordinal\":" + std::to_wstring(number) + L",\"raw_timestamp\":" + Quote(std::to_wstring(tick)) +
            L",\"opcode\":" + std::to_wstring(opcode) + L",\"version\":" + std::to_wstring(version) +
            L",\"logger_id\":" + std::to_wstring(logger) + L",\"pointer_bytes\":" + std::to_wstring(width) +
            L",\"payload_bytes\":" + std::to_wstring(bytes) + L",\"payload_sha256\":" + (digest.empty() ? L"null" : Quote(digest)) +
            L",\"issuing_tid\":" + Number(tid) + L",\"file_offset\":" + Count(offset) + L",\"requested_bytes\":" + Number(requested) +
            L",\"ntstatus\":" + Number(ntstatus) + L",\"transferred_bytes\":" + Count(transferred) + L"}";
    }

    void PacketHistory::Conflict(uint32_t n) { if (!conflict) { conflict = n; } }

    void PacketHistory::ObserveClock(int64_t tick, uint32_t n)
    {
        if ((n < start->number && tick >= start->tick) ||
            (candidateEnd.number && n > candidateEnd.number && tick <= candidateEnd.tick))
        { clockConflict = true; }
    }

    void PacketHistory::Opaque(PEVENT_RECORD e, uint32_t n)
    {
        if (!start || !start->packet) { return; }
        if (awaitingEnd) { Conflict(n); }
        if (!Body(*e)) { Conflict(n); return; }
        const auto* data = static_cast<const uint8_t*>(e->UserData);
        const auto* key = reinterpret_cast<const uint8_t*>(&start->packet);
        // Opaque bytes can veto a generation. They never establish a begin or end.
        if (std::search(data, data + e->UserDataLength, key, key + start->width) != data + e->UserDataLength)
        {
            ObserveClock(e->EventHeader.TimeStamp.QuadPart, n);
            if (!pending) { firstPending = n; }
            ++pending;
        }
    }

    void PacketHistory::Observe(PEVENT_RECORD e, uint32_t n, uint64_t packet, bool manifest)
    {
        if (!start || !packet || packet != start->packet) { return; }
        ObserveClock(e->EventHeader.TimeStamp.QuadPart, n);
        const auto& h = e->EventHeader;
        if (manifest ? h.EventDescriptor.Id != 24 : h.EventDescriptor.Opcode != 76)
        {
            if (awaitingEnd) { Conflict(n); }
            checkExtraEnd = false;
            if (n == start->number)
            {
                seenStart = manifest ? (h.EventDescriptor.Id == 25 && h.EventDescriptor.Version == 1 &&
                    ManifestWidth(h) == start->width && start->logger == e->BufferContext.LoggerId &&
                    h.TimeStamp.QuadPart == start->tick && start->bytes == e->UserDataLength && start->digest == PayloadDigest(*e)) :
                    start->SameEvent(e, n);
                if (pending) { Conflict(firstPending); }
                awaitingEnd = true;
            }
            if (!pending) { firstPending = n; }
            ++pending;
            return;
        }
        if (awaitingEnd)
        {
            if (pending != 1) { Conflict(n); }
            candidateEnd.Capture(e, n);
            if (manifest) { candidateEnd.width = start->width; }
            uint32_t status = 0;
            if (candidateEnd.bytes >= 2 * start->width + 4 && (manifest ?
                ManifestField(e, L"Status", 2*start->width, 4, &status) : FileIoField(e, L"NtStatus", 4, &status)))
            { candidateEnd.ntstatus = status; }
            uint64_t actual = 0;
            if (manifest && ManifestField(e, L"ExtraInformation", start->width, start->width, &actual))
            { candidateEnd.directoryExtra = actual; }
            if (Transfer(start->opcode) && candidateEnd.bytes >= 2 * start->width &&
                FileIoField(e, L"ExtraInfo", start->width, &actual) && actual <= UINT32_MAX)
            { candidateEnd.transferred = actual; }
            if (Directory(start->opcode) && candidateEnd.bytes >= 2 * start->width && FileIoField(e, L"ExtraInfo", start->width, &actual))
            { candidateEnd.directoryExtra = actual; }
            awaitingEnd = false;
            checkExtraEnd = true;
        }
        else if (checkExtraEnd) { Conflict(n); }
        if (pending) { --pending; }
    }

    const wchar_t* PacketHistory::Status() const
    {
        if (!start) { return L"not_selected"; }
        if (!start->packet) { return L"packet_unreported"; }
        if (!seenStart) { return L"start_not_reproduced"; }
        if (conflict) { return L"packet_conflict"; }
        if (!candidateEnd.number) { return L"end_not_observed"; }
        if (clockConflict || !Before(*start, candidateEnd)) { return L"clock_order_unconfirmed"; }
        if (!candidateEnd.ntstatus || candidateEnd.digest.empty()) { return L"end_unreadable"; }
        if (*candidateEnd.ntstatus == 0x103) { return L"status_pending"; }
        if (Transfer(start->opcode) && (!candidateEnd.transferred || !start->requested || *candidateEnd.transferred > *start->requested))
        { return L"transfer_size_unconfirmed"; }
        return L"completed";
    }

    std::wstring PacketHistory::Json(bool covered, uint32_t unplaced) const
    {
        const auto status = !start ? L"not_selected" : !covered ? L"source_incomplete" : unplaced ? L"packet_unplaced" : Status();
        return L"{\"packet_status\":" + Quote(status) + L",\"start_record\":" + Ordinal(start) +
            L",\"first_conflict_record\":" + (conflict ? std::to_wstring(conflict) : L"null") +
            L",\"candidate_end\":" + candidateEnd.Json() + L"}";
    }

    void Study::Select(PEVENT_RECORD e, uint32_t n)
    {
        if (n != requested) { return; }
        selection = L"other_event";
        const auto& h = e->EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        if (!IsEqualGUID(h.ProviderId, etl_profile::FileIoProvider) ||
            !(directoryMode ? Directory(op) : Transfer(op) || op == 73)) { return; }
        selection = directoryMode ? L"unsupported_directory_start" : L"unsupported_file_start";
        operation.Capture(e, n);
        if (!etl_profile::ClassicPointerWidth(h, 3) || !Body(*e) || operation.digest.empty()) { return; }
        const size_t minimum = 3 * operation.width + (Transfer(op) ? 16u : 4u);
        if (operation.bytes < minimum) { return; }
        uint32_t tid = 0, wanted = 0;
        uint64_t offset = 0;
        if (!FileIoField(e, L"FileObject", operation.width, &operation.object) ||
            !FileIoField(e, L"IrpPtr", operation.width, &operation.packet) || !FileIoField(e, L"TTID", 4, &tid)) { return; }
        operation.tid = tid;
        if (directoryMode)
        {
            uint32_t info = 0, index = 0;
            const ULONG prefix = 3 * operation.width + 16;
            if (operation.bytes < prefix + 2 || (operation.bytes - prefix) % 2 ||
                !FileIoField(e, L"Length", 4, &wanted) || !FileIoField(e, L"InfoClass", 4, &info) ||
                !FileIoField(e, L"FileIndex", 4, &index)) { return; }
            patternStatus = ReadSpelling(e, L"FileName", prefix, patternHex);
            if (std::wcscmp(patternStatus, L"unavailable") == 0) { return; }
            operation.requested = wanted;
            infoClass = info;
            fileIndex = index;
        }
        else if (Transfer(op))
        {
            if (!FileIoField(e, L"Offset", 8, &offset) || !FileIoField(e, L"IoSize", 4, &wanted)) { return; }
            operation.offset = offset;
            operation.requested = wanted;
        }
        ioPacket.start = &operation;
        decoded = true;
        selection = L"selected";
    }

    void Study::Boundary(PEVENT_RECORD e, uint32_t n)
    {
        const auto& h = e->EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        if (op != 64 && op != 65 && op != 66) { return; }
        uint64_t object = 0;
        if (!etl_profile::ClassicPointerWidth(h, 3) || !Body(*e) || e->UserDataLength < 2 * operation.width ||
            !FileIoField(e, L"FileObject", operation.width, &object) || !object)
        { ++unplacedBoundaries; return; }
        if (object != operation.object) { return; }
        if (++matches > etl_profile::MaxPageRows) { return; }
        auto& row = history.emplace_back();
        row.Capture(e, n);
        uint32_t tid = 0;
        if (row.bytes < (op == 64 ? 2 : 3) * row.width + 4 || !FileIoField(e, L"TTID", 4, &tid) ||
            !FileIoField(e, L"IrpPtr", row.width, &row.packet) || row.digest.empty())
        { ++unplacedBoundaries; return; }
        row.tid = tid;
    }

    void Study::ChooseBoundaries()
    {
        if (!operation.object) { boundaries = L"object_unreported"; return; }
        if (unplacedBoundaries) { boundaries = L"boundary_unplaced"; return; }
        if (matches > history.size()) { boundaries = L"boundary_limit"; return; }
        if (history.empty()) { boundaries = L"boundaries_unobserved"; return; }
        size_t first = 0, last = history.size();
        const Record *nextClose = nullptr, *generationOpen = nullptr, *generationCleanup = nullptr;
        for (size_t i = 0; i < history.size(); ++i)
        {
            const auto& r = history[i];
            if ((i && !Before(history[i-1], r)) || !(r.number < requested ? Before(r, operation) : Before(operation, r)))
            { boundaries = L"boundary_order_unconfirmed"; return; }
            if (r.opcode != 66) { continue; }
            if (r.number < requested) { first = i+1; }
            else if (!nextClose) { nextClose = &r; last = i; }
        }
        for (size_t i = first; i < last; ++i)
        {
            const auto& r = history[i];
            if (r.opcode == 64)
            {
                if (generationOpen || generationCleanup) { boundaries = L"conflicting_boundaries"; return; }
                generationOpen = &r;
            }
            else if (generationCleanup) { boundaries = L"conflicting_boundaries"; return; }
            else { generationCleanup = &r; }
        }
        if (generationOpen && !Before(*generationOpen, operation)) { boundaries = L"outside_recorded_open"; return; }
        open = generationOpen;
        cleanup = generationCleanup;
        close = nextClose;
        if (!open) { boundaries = L"create_not_observed"; return; }
        openPacket.start = open;
        boundaries = close ? L"candidate_interval" : L"close_not_observed";
    }

    static const wchar_t* ReadSpelling(PEVENT_RECORD e, const wchar_t* name, ULONG prefix, std::wstring& text, bool hashOnly)
    {
        PROPERTY_DATA_DESCRIPTOR field{};
        field.PropertyName = reinterpret_cast<ULONGLONG>(name);
        field.ArrayIndex = ULONG_MAX;
        const auto* raw = static_cast<const uint8_t*>(e->UserData);
        ULONG end = prefix;
        while (end + 1 < e->UserDataLength && (raw[end] || raw[end+1])) { end += 2; }
        if (end + 1 >= e->UserDataLength) { return L"unavailable"; }
        // Both v3 strings are final fields. Another spelling after the terminator is ambiguous.
        if (std::any_of(raw + end + 2, raw + e->UserDataLength, [](uint8_t byte) { return byte != 0; })) { return L"unavailable"; }
        if (end-prefix > 8192) { return L"byte_limit"; }
        ULONG size = 0;
        if (TdhGetPropertySize(e, 0, nullptr, 1, &field, &size) != ERROR_SUCCESS || size != end-prefix+2) { return L"unavailable"; }
        std::vector<uint8_t> bytes(size);
        if (TdhGetProperty(e, 0, nullptr, 1, &field, size, bytes.data()) != ERROR_SUCCESS ||
            std::memcmp(raw + prefix, bytes.data(), size) || bytes[size-2] || bytes[size-1]) { return L"unavailable"; }
        if (hashOnly)
        {
            ContentHash hash;
            if (hash.Add(bytes.data(), size-2)) { text = hash.Finish(); }
            return text.empty() ? L"unavailable" : L"observed";
        }
        static constexpr wchar_t hex[] = L"0123456789abcdef";
        std::wstring value;
        value.reserve((size-2)*2);
        for (size_t i = 0; i < size-2; i += 2)
        {
            for (size_t j = i; j < i+2; ++j) { value.push_back(hex[bytes[j] >> 4]); value.push_back(hex[bytes[j] & 15]); }
        }
        text = std::move(value);
        return L"observed";
    }

    void DirectoryIndex::Observe(PEVENT_RECORD e, uint32_t ordinal)
    {
        const auto& h = e->EventHeader;
        if (IsEqualGUID(h.ProviderId, KernelFile)) { ObserveManifest(e, ordinal); return; }
        const auto op = h.EventDescriptor.Opcode;
        if (!IsEqualGUID(h.ProviderId, etl_profile::FileIoProvider) || (op != 64 && op != 77)) { return; }
        if (op == 77) { ++classicNotifications; }
        uint32_t tid = 0;
        const auto width = etl_profile::ClassicPointerWidth(h, 3);
        if (!width || !Body(*e) || !FileIoField(e, L"TTID", 4, &tid) || !tid) { ++unplaced; return; }
        if (tid != issuer && !(op == 64 && tid == actor)) { return; }
        if (++matches > 512) { return; }
        Record row;
        row.Capture(e, ordinal);
        row.tid = tid;
        std::wstring path;
        const wchar_t* spelling = op == 64 ? ReadSpelling(e, L"OpenPath", 2*width + 16, path, true) : L"not_applicable";
        if (row.digest.empty() || (op == 64 && std::wcscmp(spelling, L"observed") != 0)) { ++unplaced; }
        rows.push_back(L"{\"event\":" + row.Json() + L",\"header_pid\":" + std::to_wstring(h.ProcessId) +
            L",\"header_tid\":" + std::to_wstring(h.ThreadId) + L",\"open_path_status\":" + Quote(spelling) +
            L",\"open_path_sha256\":" + (path.empty() ? L"null" : Quote(path)) + L"}");
    }

    void DirectoryIndex::ObserveManifest(PEVENT_RECORD e, uint32_t ordinal)
    {
        const auto& h = e->EventHeader;
        const auto id = h.EventDescriptor.Id;
        if (id != 19 && id != 25 && id != 27) { return; }
        if (id == 25) { ++manifestNotifications; }
        const bool small = (h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
        const bool large = (h.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
        const ULONG width = small ? 4 : 8;
        const ULONG tidOffset = (id == 25 ? 3 : 4) * width;
        uint32_t tid = 0, info = 0;
        if (h.EventDescriptor.Version != 1 || h.EventDescriptor.Opcode || small == large || !Body(*e) ||
            e->UserDataLength < tidOffset + (id == 25 ? 16u : 8u) ||
            !FileIoField(e, L"IssuingThreadId", 4, &tid) || !tid ||
            std::memcmp(static_cast<const uint8_t*>(e->UserData) + tidOffset, &tid, sizeof(tid)))
        { ++manifestUnplaced; return; }
        if (tid != (id == 25 ? issuer : actor)) { return; }
        if (++manifestMatches > 512) { return; }
        std::wstring path;
        const auto digest = PayloadDigest(*e);
        if (digest.empty() || !FileIoField(e, L"InfoClass", 4, &info) ||
            (id == 27 && std::wcscmp(ReadSpelling(e, L"FilePath", tidOffset+8, path, true), L"observed")))
        { ++manifestUnplaced; return; }
        manifestRows.push_back(L"{\"record_ordinal\":" + std::to_wstring(ordinal) +
            L",\"id\":" + std::to_wstring(id) + L",\"version\":1,\"issuing_tid\":" + std::to_wstring(tid) +
            L",\"info_class\":" + std::to_wstring(info) + L",\"header_tid\":" + std::to_wstring(h.ThreadId) +
            L",\"header_pid\":" + std::to_wstring(h.ProcessId) + L",\"logger_id\":" + std::to_wstring(e->BufferContext.LoggerId) +
            L",\"raw_timestamp\":" + Quote(std::to_wstring(h.TimeStamp.QuadPart)) + L",\"payload_sha256\":" + Quote(digest) +
            L",\"file_path_sha256\":" + (path.empty() ? L"null" : Quote(path)) + L"}");
    }

    void Study::ReadOpenPath(PEVENT_RECORD e)
    {
        spelling = open->SameEvent(e, open->number) ? ReadSpelling(e, L"OpenPath", 2 * open->width + 16, pathHex) : L"unavailable";
    }

    bool Study::ReadOtherFileRecord(PEVENT_RECORD e, uint32_t n)
    {
        const auto& h = e->EventHeader;
        const auto version = h.EventDescriptor.Version, op = h.EventDescriptor.Opcode;
        const auto width = operation.width;
        if (etl_profile::ClassicPointerWidth(h, version) != width || !Body(*e)) { return false; }
        const auto* raw = static_cast<const BYTE*>(e->UserData);
        auto fieldAt = [&](PCWSTR name, ULONG size, ULONG at) {
            uint64_t value = 0;
            return size <= sizeof(value) && at + size <= e->UserDataLength &&
                FileIoField(e, name, size, &value) && !std::memcmp(raw + at, &value, size);
        };
        std::wstring spellingHash;
        const bool nameEvent = version <= 3 && (op == 0 || (op == 32 && version >= 1) || ((op == 35 || op == 36) && version >= 2));
        if (nameEvent && fieldAt(L"FileObject", width, 0) &&
            std::wcscmp(ReadSpelling(e, L"FileName", width, spellingHash, true), L"observed") == 0)
        { ++typedNames; return true; }
        if (version == 2 && op >= 37 && op <= 40 && e->UserDataLength == 3*width+12 &&
            fieldAt(L"ViewBase", width, 0) && fieldAt(L"FileObject", width, width) && fieldAt(L"MiscInfo", 8, 2*width) &&
            fieldAt(L"ViewSize", width, 2*width+8) && fieldAt(L"ProcessId", 4, 3*width+8))
        { ++typedMaps; return true; }
        if (version != 3 || op < 79 || op > 81 || !fieldAt(L"IrpPtr", width, 0) || !fieldAt(L"FileObject", width, width) ||
            !fieldAt(L"FileKey", width, 2*width) || !fieldAt(L"ExtraInfo", width, 3*width) ||
            !fieldAt(L"TTID", 4, 4*width) || !fieldAt(L"InfoClass", 4, 4*width+4) ||
            std::wcscmp(ReadSpelling(e, L"FileName", 4*width+8, spellingHash, true), L"observed") != 0) { return false; }
        uint64_t packet = 0;
        std::memcpy(&packet, raw, width);
        if (!packet) { return false; }
        ++typedPaths;
        if (ioPacket.awaitingEnd && packet == operation.packet && !competingOpcode) { competingOpcode = op; }
        ioPacket.Observe(e, n, packet);
        openPacket.Observe(e, n, packet);
        return true;
    }

    void Study::Packets(PEVENT_RECORD e, uint32_t n)
    {
        const auto& h = e->EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        if (!typedDirectory && (op == 0 || op == 32 || op == 35 || op == 36) && etl_profile::ClassicPointerWidth(h, 2)) { return; }
        if (openPacket.start && n == open->number) { ReadOpenPath(e); }
        if (!etl_profile::ClassicPointerWidth(h, 3) || op < 64 || op > 77)
        {
            if (typedDirectory && ReadOtherFileRecord(e, n)) { return; }
            ++opaquePackets;
            if (typedDirectory && ioPacket.awaitingEnd && !unresolvedOpcode)
            { unresolvedOpcode = op; unresolvedVersion = h.EventDescriptor.Version; }
            ioPacket.Opaque(e, n);
            openPacket.Opaque(e, n);
            return;
        }
        uint64_t packet = 0;
        if (!Body(*e) || e->UserDataLength < (Transfer(op) ? 8 : 0) + operation.width ||
            !FileIoField(e, L"IrpPtr", operation.width, &packet) || !packet)
        { ++unplacedPackets; return; }
        if (typedDirectory && op != 76 && ioPacket.awaitingEnd && packet == operation.packet && !competingOpcode) { competingOpcode = op; }
        ioPacket.Observe(e, n, packet);
        openPacket.Observe(e, n, packet);
    }

    void Study::ObserveManifest(Pass pass, PEVENT_RECORD e, uint32_t n)
    {
        const auto& h = e->EventHeader;
        const auto& d = h.EventDescriptor;
        const auto width = ManifestWidth(h);
        if (pass == Pass::Select && n == manifestOrdinal)
        {
            if (!width || d.Id != 25 || d.Version != 1 || d.Opcode) { return; }
            uint64_t packet = 0, object = 0;
            uint32_t tid = 0, length = 0, info = 0;
            if (!ManifestField(e, L"Irp", 0, width, &packet) || !packet || !ManifestField(e, L"FileObject", width, width, &object) ||
                !object || !ManifestField(e, L"IssuingThreadId", 3*width, 4, &tid) || !tid ||
                !ManifestField(e, L"Length", 3*width+4, 4, &length) || !ManifestField(e, L"InfoClass", 3*width+8, 4, &info)) { return; }
            manifestStart.Capture(e, n);
            manifestStart.width = width;
            manifestStart.packet = packet;
            manifestStart.object = object;
            manifestStart.tid = tid;
            manifestStart.requested = length;
            manifestInfo = info;
            return;
        }
        if (pass != Pass::Packets || !manifestStart.number || e->BufferContext.LoggerId != operation.logger) { return; }
        if (!manifestHistory.start)
        {
            manifestPair = decoded && operation.opcode == 77 && !manifestStart.digest.empty() && manifestStart.logger == operation.logger &&
                manifestStart.width == operation.width && manifestStart.packet == operation.packet && manifestStart.object == operation.object &&
                manifestStart.tid == operation.tid && manifestStart.requested == operation.requested && manifestInfo == infoClass;
            if (!manifestPair) { return; }
            manifestHistory.start = &manifestStart;
        }
        if (width != operation.width || d.Opcode || d.Version > 1) { manifestHistory.Opaque(e, n); return; }
        if (d.Id == 10 || d.Id == 11)
        {
            uint64_t key = 0;
            std::wstring digest;
            if (d.Version == 0 && ManifestField(e, L"FileKey", 0, width, &key) &&
                std::wcscmp(ReadSpelling(e, L"FileName", width, digest, true), L"observed") == 0) { return; }
            manifestHistory.Opaque(e, n);
            return;
        }
        uint64_t packet = 0;
        const ULONG offset = d.Id == 15 || d.Id == 16 ? 8 : 0;
        if (d.Id < 12 || d.Id > 34 || (d.Id == 24 && d.Version != 0) || (d.Id >= 31 && d.Version != 1) ||
            !ManifestField(e, L"Irp", offset, width, &packet) || !packet)
        { manifestHistory.Opaque(e, n); return; }
        // A path is supplementary to its operation. A matching path during a directory
        // notification would still be a competing use of the packet.
        if (d.Id >= 26 && d.Id <= 28 && !manifestHistory.awaitingEnd) { return; }
        manifestHistory.Observe(e, n, packet, true);
    }

    void Study::Observe(Pass pass, PEVENT_RECORD e, uint32_t n)
    {
        if (manifestOrdinal && IsEqualGUID(e->EventHeader.ProviderId, KernelFile)) { ObserveManifest(pass, e, n); return; }
        if (pass == Pass::Select) { Select(e, n); return; }
        const auto& h = e->EventHeader;
        if (!IsEqualGUID(h.ProviderId, etl_profile::FileIoProvider) || e->BufferContext.LoggerId != operation.logger) { return; }
        const auto width = etl_profile::ClassicPointerWidth(h, h.EventDescriptor.Version);
        if (width && width != operation.width) { return; }
        if (pass == Pass::Boundaries) { Boundary(e, n); }
        else { Packets(e, n); }
    }

    const wchar_t* Study::CleanupPosition(bool covered) const
    {
        if (!cleanup) { return L"unobserved"; }
        if (!covered || !open || !close || unplacedPackets) { return L"unconfirmed"; }
        if (Before(*cleanup, operation)) { return L"before_io"; }
        if (std::wcscmp(ioPacket.Status(), L"completed") == 0)
        {
            if (Before(operation, *cleanup) && Before(*cleanup, ioPacket.candidateEnd)) { return L"during_io"; }
            if (Before(ioPacket.candidateEnd, *cleanup)) { return L"after_io"; }
        }
        return L"unconfirmed";
    }

    bool Study::HasDirectoryCompletion() const
    {
        return directoryMode && decoded && !unplacedPackets && std::wcscmp(ioPacket.Status(), L"completed") == 0;
    }

    bool Study::HasManifestCompletion() const
    {
        return manifestPair && std::wcscmp(manifestHistory.Status(), L"completed") == 0;
    }

    const wchar_t* Study::Result(bool sourceCovered) const
    {
        if (!sourceCovered) { return L"source_incomplete"; }
        if (!decoded) { return selection; }
        if (std::wcscmp(boundaries, L"candidate_interval")) { return boundaries; }
        if (unplacedPackets) { return L"packet_unplaced"; }
        if (std::wcscmp(openPacket.Status(), L"completed")) { return L"open_completion_unconfirmed"; }
        if (*openPacket.candidateEnd.ntstatus != 0) { return L"open_success_unconfirmed"; }
        if (std::wcscmp(ioPacket.Status(), L"completed")) { return L"io_completion_unconfirmed"; }
        if (!Before(openPacket.candidateEnd, operation) || !Before(ioPacket.candidateEnd, *close) ||
            (cleanup && !Before(openPacket.candidateEnd, *cleanup))) { return L"lifetime_order_unconfirmed"; }
        return L"bracketed";
    }

    std::wstring Study::Json(bool sourceCovered) const
    {
        std::wstring list = L"[";
        for (const auto& r : history) { if (list.size() > 1) { list += L','; } list += r.Json(); }
        std::wstring details;
        if (directoryMode)
        {
            const Record& end = ioPacket.candidateEnd;
            const bool confirmed = sourceCovered && HasDirectoryCompletion();
            const auto kind = operation.opcode == 77 ? L"directory_notification" : L"directory_enumeration";
            details = L",\"directory_request_kind\":" + (Directory(operation.opcode) ? Quote(kind) : L"null") +
                L",\"directory_info_class\":" + Number(infoClass) + L",\"directory_file_index\":" + Number(fileIndex) +
                L",\"pattern_status\":" + Quote(patternStatus) + L",\"pattern_utf16le\":" +
                (std::wcscmp(patternStatus, L"observed") == 0 ? Quote(patternHex) : L"null") +
                L",\"completion_extra_info\":" + (confirmed ? Count(end.directoryExtra) : L"null") +
                L",\"request_elapsed_qpc\":" + (confirmed ? Quote(std::to_wstring(static_cast<uint64_t>(end.tick) -
                    static_cast<uint64_t>(operation.tick))) : L"null");
        }
        if (typedDirectory)
        {
            details += L",\"file_record_types\":{\"names\":" + std::to_wstring(typedNames) + L",\"paths\":" + std::to_wstring(typedPaths) +
                L",\"maps\":" + std::to_wstring(typedMaps) + L",\"unresolved_opcode\":" + Number(unresolvedOpcode) +
                L",\"unresolved_version\":" + Number(unresolvedVersion) + L",\"competing_opcode\":" + Number(competingOpcode) + L"}";
        }
        if (manifestOrdinal)
        {
            details += L",\"manifest_directory_packet\":{\"selected_record\":" + std::to_wstring(manifestOrdinal) +
                L",\"same_request_fields\":" + (manifestPair ? L"true" : L"false") + L",\"issue\":" + manifestStart.Json() +
                L",\"history\":" + manifestHistory.Json(sourceCovered, 0) + L",\"completion_extra\":" +
                (sourceCovered && HasManifestCompletion() ? Count(manifestHistory.candidateEnd.directoryExtra) : L"null") + L"}";
        }
        return details + L",\"lifetime_status\":" + Quote(Result(sourceCovered)) + L",\"selection_status\":" + Quote(selection) +
            L",\"file_start\":" + operation.Json() + L",\"boundary_status\":" + Quote(boundaries) +
            L",\"matching_boundaries\":" + std::to_wstring(matches) + L",\"unplaced_boundaries\":" + std::to_wstring(unplacedBoundaries) +
            L",\"unplaced_packet_records\":" + std::to_wstring(unplacedPackets) + L",\"opaque_file_records\":" + std::to_wstring(opaquePackets) +
            L",\"boundary_records\":" + list + L"],\"create_record\":" + Ordinal(open) + L",\"cleanup_record\":" + Ordinal(cleanup) +
            L",\"close_record\":" + Ordinal(close) + L",\"cleanup_position\":" + Quote(CleanupPosition(sourceCovered)) +
            L",\"open_completion\":" + openPacket.Json(sourceCovered, unplacedPackets) +
            L",\"io_completion\":" + ioPacket.Json(sourceCovered, unplacedPackets) +
            L",\"open_path_status\":" + Quote(spelling) + L",\"open_path_utf16le\":" +
            (std::wcscmp(spelling, L"observed") == 0 ? Quote(pathHex) : L"null") + L",\"path_at_io\":null,\"wait_cause\":null";
    }
}
