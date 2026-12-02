#include "EtlDirectoryDriver.h"
#include "EtlDiskIo.h"
#include "EtlFileIoFields.h"
#include "EtlReadyStack.h"
#include "EtlSwitchRecord.h"
#include "McpJson.h"
#include <algorithm>

namespace etl_file_lifetime
{
    namespace
    {
        constexpr std::array<uint8_t, 5> DriverOperations{34, 35, 37, 52, 53};
        std::wstring N(uint64_t n) { return std::to_wstring(n); }
        const wchar_t* Bool(bool b) { return b ? L"true" : L"false"; }

        bool Raw(PEVENT_RECORD e, ULONG offset, ULONG bytes, uint64_t& value)
        {
            if (!e->UserData || (e->ExtendedDataCount && !e->ExtendedData) || bytes > sizeof(value) ||
                offset + bytes > e->UserDataLength) { return false; }
            value = 0;
            std::memcpy(&value, static_cast<const BYTE*>(e->UserData) + offset, bytes);
            return true;
        }

        bool Typed(PEVENT_RECORD e, PCWSTR name, ULONG bytes, uint64_t expected)
        {
            uint64_t value = 0;
            return etl_profile::FileIoField(e, name, bytes, &value) && value == expected;
        }
    }

    void DirectoryDriver::Observe(PEVENT_RECORD e, uint32_t n)
    {
        const auto& h = e->EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        const auto width = etl_profile::ClassicPointerWidth(h, h.EventDescriptor.Version);
        if (n == selected || n == marker)
        {
            if (IsEqualGUID(h.ProviderId, etl_profile::FileIoProvider) && op == 64 && h.EventDescriptor.Version == 3 && width)
            {
                auto& boundary = n == selected ? opening : closing;
                boundary.Capture(e, n);
            }
            return;
        }
        if (!IsEqualGUID(h.ProviderId, etl_profile::DiskIoProvider)) { return; }
        const auto found = std::find(DriverOperations.begin(), DriverOperations.end(), op);
        if (found == DriverOperations.end()) { return; }
        ++counts[found-DriverOperations.begin()];
        if (n <= selected || n >= marker || !opening.number || e->BufferContext.LoggerId != opening.logger || overflow) { return; }

        const bool call = op == 34;
        const ULONG at = call ? 8+2*width : (op == 37 || op == 52) ? width : 0;
        uint64_t irp = 0, match = 0, major = 0, minor = 0;
        if (!width || e->UserDataLength != at+width+4 || !Raw(e, at, width, irp) || !Raw(e, at+width, 4, match) ||
            (call && (!Raw(e, 0, 4, major) || !Raw(e, 4, 4, minor))))
        { ++unplaced; return; }

        const bool notify = call && major == 12 && (minor == 2 || minor == 3);
        auto packet = std::find_if(packets.begin(), packets.end(), [irp](const Packet& p) { return p.value == irp; });
        // A later dispatch can reuse the address of an already returned completion.
        if (packet != packets.end() && packet->completed && call) { packets.erase(packet); packet = packets.end(); }
        if (!notify && packet == packets.end()) { return; }
        if (!irp || width != opening.width || !Typed(e, op == 37 ? L"IrpPtr" : L"Irp", width, irp) ||
            !Typed(e, L"UniqMatchId", 4, match) || (call && (!Typed(e, L"MajorFunction", 4, major) || !Typed(e, L"MinorFunction", 4, minor))))
        { ++unplaced; return; }
        if (points.size() >= 256 || (packet == packets.end() && packets.size() >= 16)) { overflow = true; return; }
        if (packet == packets.end())
        {
            auto identity = std::find_if(identities.begin(), identities.end(), [irp](const auto& item) { return item.first == irp; });
            if (identity == identities.end()) { identities.emplace_back(irp, n); identity = identities.end()-1; }
            packets.push_back({irp, n, identity->second, false});
            packet = packets.end()-1;
        }
        if (op == 53) { packet->completed = true; }
        if (notify) { calls.push_back(points.size()); }
        points.emplace_back();
        auto& p = points.back();
        p.group = packet->first;
        p.token = packet->token;
        p.match = static_cast<uint32_t>(match);
        p.major = static_cast<uint32_t>(major);
        p.minor = static_cast<uint32_t>(minor);
        p.source.Capture(e, n);
        if (p.source.digest.empty()) { ++unplaced; }
    }

    void DirectoryDriver::ObserveFileEnd(PEVENT_RECORD e, uint32_t n)
    {
        const auto& h = e->EventHeader;
        const auto& d = h.EventDescriptor;
        const bool manifest = IsEqualGUID(h.ProviderId, etl_profile::KernelFile) && d.Id == 24;
        if (!manifest && !(IsEqualGUID(h.ProviderId, etl_profile::FileIoProvider) && d.Opcode == 76)) { return; }
        const size_t kind = manifest ? 1 : 0;
        ++endCounts[kind];
        const auto width = manifest ? etl_profile::ManifestWidth(h) : etl_profile::ClassicPointerWidth(h, 3);
        uint64_t irp = 0;
        if (!width || (manifest && (d.Version != 0 || d.Opcode != 0)) || e->UserDataLength != 2*width+4 ||
            !Raw(e, 0, width, irp)) { ++unplacedEnds[kind]; return; }
        const auto identity = std::find_if(identities.begin(), identities.end(), [irp](const auto& p) { return p.first == irp; });
        if (identity == identities.end()) { return; }
        uint64_t info = 0, status = 0;
        if (width != opening.width || !Raw(e, width, width, info) || !Raw(e, 2*width, 4, status) ||
            !Typed(e, manifest ? L"Irp" : L"IrpPtr", width, irp) ||
            !Typed(e, manifest ? L"ExtraInformation" : L"ExtraInfo", width, info) ||
            !Typed(e, manifest ? L"Status" : L"NtStatus", 4, status)) { ++unplacedEnds[kind]; return; }
        if (ends.size() >= 256) { endLimit = true; return; }
        FileEnd end{{}, identity->second, manifest, {}};
        end.source.Capture(e, n);
        end.source.width = width;
        end.source.ntstatus = static_cast<uint32_t>(status);
        if (end.source.digest.empty()) { ++unplacedEnds[kind]; return; }
        // An address can be reused by an unrelated I/O. Only report information
        // values that fit this fixture's submitted 4 KiB notification buffer.
        if (info <= 4096) { end.information = static_cast<uint32_t>(info); }
        ends.push_back(std::move(end));
    }

    void DirectoryDriver::ObserveContext(PEVENT_RECORD e, uint32_t n)
    {
        if (n < selected || n > marker || !opening.number || e->BufferContext.LoggerId != opening.logger || overflow) { return; }
        if (fileTerminals && opening.tick < e->EventHeader.TimeStamp.QuadPart && e->EventHeader.TimeStamp.QuadPart < closing.tick)
        { ObserveFileEnd(e, n); }
        const auto& h = e->EventHeader;
        const uint32_t cpu = GetEventProcessorIndex(e);
        const bool stack = IsEqualGUID(h.ProviderId, etl_profile::StackWalkProvider);
        uint64_t trigger = 0;
        if (stack && h.EventDescriptor.Opcode != 32) { return; }
        const bool missingTrigger = stack && !Raw(e, 0, 8, trigger);
        etl_profile::SwitchEvent sw{};
        const auto edge = etl_profile::DecodeSwitch(*e, &sw);
        for (const auto i : calls)
        {
            const auto& call = points[i].source;
            auto& c = points[i].context;
            if (cpu != call.cpu) { continue; }
            if (missingTrigger) { ++c.unplacedStacks; continue; }
            const bool sameCpuField = ((h.Flags ^ call.flags) & EVENT_HEADER_FLAG_PROCESSOR_INDEX) == 0;
            if (n == call.number)
            {
                c.verified = IsEqualGUID(h.ProviderId, etl_profile::DiskIoProvider) && call.SameEvent(e, n) &&
                    h.Flags == call.flags && h.ProcessId == call.headerPid && h.ThreadId == call.headerTid;
            }
            if (!stack && h.TimeStamp.QuadPart == call.tick) { ++c.triggers; }
            if (edge != etl_profile::Match::Other && (n < call.number || (n > call.number && !c.after.record)))
            {
                const bool usable = sameCpuField && edge == etl_profile::Match::Decoded;
                auto& dest = n < call.number ? c.before : c.after;
                dest = {n, usable ? sw.fields.newTid : 0, usable ? sw.fields.oldTid : 0, h.TimeStamp.QuadPart, cpu, e->BufferContext.LoggerId};
            }
            if (!stack || trigger != static_cast<uint64_t>(call.tick)) { continue; }
            ++c.stacks;
            const auto width = etl_profile::ClassicPointerWidth(h, 2);
            uint64_t pid = 0, tid = 0;
            if (c.stacks != 1 || !sameCpuField || width != call.width || n <= call.number || h.TimeStamp.QuadPart < call.tick ||
                e->UserDataLength <= 16 || (e->UserDataLength-16)%width || (e->UserDataLength-16)/width > 192 ||
                !Raw(e, 8, 4, pid) || !Raw(e, 12, 4, tid)) { continue; }
            c.stack.Capture(e, n);
            c.stackPid = static_cast<uint32_t>(pid);
            c.stackTid = static_cast<uint32_t>(tid);
            c.frames = (e->UserDataLength-16)/width;
        }
    }

    bool DirectoryDriver::Complete() const
    {
        return opening.number && closing.number && !opening.digest.empty() && !closing.digest.empty() &&
            opening.logger == closing.logger && opening.width == closing.width && opening.tick < closing.tick && !unplaced && !overflow &&
            !endLimit && !unplacedEnds[0] && !unplacedEnds[1];
    }

    std::wstring DirectoryDriver::Edge::Json() const
    {
        if (!record) { return L"null"; }
        return L"{\"record_ordinal\":" + N(record) + L",\"raw_timestamp\":" + mcpjson::Quote(std::to_wstring(tick)) +
            L",\"incoming_tid\":" + N(incoming) + L",\"outgoing_tid\":" + N(outgoing) + L",\"cpu\":" + N(cpu) + L",\"logger_id\":" + N(logger) + L"}";
    }

    std::wstring DirectoryDriver::Context::Json() const
    {
        return std::wstring(L"{\"verified\":") + Bool(verified) + L",\"same_cpu_triggers\":" + N(triggers) +
            L",\"matching_stacks\":" + N(stacks) + L",\"unplaced_stacks\":" + N(unplacedStacks) + L",\"stack\":" + stack.Json() +
            L",\"stack_cpu\":" + (stack.number ? N(stack.cpu) : L"null") + L",\"stack_pid\":" + N(stackPid) +
            L",\"stack_tid\":" + N(stackTid) + L",\"frame_count\":" + N(frames) +
            L",\"previous_switch\":" + before.Json() + L",\"next_switch\":" + after.Json() + L"}";
    }

    std::wstring DirectoryDriver::Json() const
    {
        std::wstring totals, rows;
        for (const auto count : counts) { if (!totals.empty()) { totals += L','; } totals += N(count); }
        for (const auto& p : points)
        {
            if (!rows.empty()) { rows += L','; }
            rows += L"{\"event\":" + p.source.Json() + L",\"dispatch_group_record\":" + N(p.group) +
                L",\"packet_identity_record\":" + N(p.token) + L",\"driver_match_id\":" + N(p.match) + L",\"header_pid\":" + N(p.source.headerPid) +
                L",\"header_tid\":" + N(p.source.headerTid) + L",\"cpu\":" + N(p.source.cpu) +
                L",\"major\":" + (p.source.opcode == 34 ? N(p.major) : L"null") +
                L",\"minor\":" + (p.source.opcode == 34 ? N(p.minor) : L"null") +
                L",\"dispatch_context\":" + (p.major == 12 && (p.minor == 2 || p.minor == 3) ? p.context.Json() : L"null") + L"}";
        }
        std::wstring fields;
        if (fileTerminals)
        {
            std::wstring records;
            for (const auto& end : ends)
            {
                if (!records.empty()) { records += L','; }
                records += L"{\"event\":" + end.source.Json() + L",\"provider\":" + (end.manifest ? L"\"manifest\"" : L"\"classic\"") +
                    L",\"packet_identity_record\":" + N(end.token) + L",\"bounded_information\":" +
                    (end.information ? N(*end.information) : L"null") + L"}";
            }
            fields = L",\"file_end_counts\":[" + N(endCounts[0]) + L"," + N(endCounts[1]) + L"],\"unplaced_file_ends\":[" +
                N(unplacedEnds[0]) + L"," + N(unplacedEnds[1]) + L"],\"file_end_limit\":" + Bool(endLimit) +
                L",\"matching_file_ends\":[" + records + L"]";
        }
        return fields + L",\"driver_event_counts\":[" + totals + L"],\"begin_marker\":" + opening.Json() + L",\"end_marker\":" + closing.Json() +
            L",\"unplaced_driver_records\":" + N(unplaced) + L",\"driver_limit\":" + Bool(overflow) + L",\"driver_records\":[" + rows + L"]";
    }
}
