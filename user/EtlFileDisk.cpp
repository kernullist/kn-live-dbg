#include "EtlFileDisk.h"
#include "EtlDiskIo.h"
#include "EtlFileIoFields.h"
#include "McpJson.h"

namespace etl_file_lifetime
{
    namespace
    {
        using etl_profile::DiskEvent;
        using etl_profile::Match;
        using mcpjson::Quote;

        bool Decode(PEVENT_RECORD event, DiskEvent& disk, uint64_t& packet)
        {
            if (etl_profile::DecodeDisk(*event, disk) != Match::Decoded || disk.version != 3) { return false; }
            const auto data = static_cast<const BYTE*>(event->UserData);
            const size_t offset = disk.IsTransfer() ? 24 + disk.width : disk.IsCompletion() ? 16 : 0;
            // DecodeDisk checked the exact length including the v3 issuing TID.
            packet = 0;
            std::memcpy(&packet, data + offset, disk.width);
            return packet != 0;
        }

        bool Typed(PEVENT_RECORD event, const DiskEvent& disk, uint64_t packet)
        {
            uint64_t irp = 0;
            uint32_t tid = 0;
            return etl_profile::FileIoField(event, L"Irp", disk.width, &irp) && irp == packet &&
                etl_profile::FileIoField(event, L"IssuingThreadId", 4, &tid) && tid == disk.issuingTid;
        }

        bool Pair(const Record& start, const DiskEvent& disk, int64_t tick)
        {
            return disk.IsCompletion() && disk.issuingTid == start.tid && start.tick < tick &&
                (start.opcode == 15 ? disk.opcode == 14 : start.opcode == disk.opcode + 2);
        }

        const wchar_t* Compare(uint64_t a, uint64_t b)
        {
            return !a || !b ? L"unreported" : a == b ? L"equal" : L"different";
        }
    }

    void FileDisk::Select(PEVENT_RECORD event, uint32_t n)
    {
        selection = L"other_event";
        const auto& h = event->EventHeader;
        if (!IsEqualGUID(h.ProviderId, etl_profile::DiskIoProvider) ||
            (h.EventDescriptor.Opcode != 12 && h.EventDescriptor.Opcode != 13 && h.EventDescriptor.Opcode != 15)) { return; }
        selection = L"unsupported_disk_init";
        DiskEvent disk{};
        init.Capture(event, n);
        if (!Decode(event, disk, init.packet) || init.digest.empty() || !Typed(event, disk, init.packet)) { return; }
        init.tid = disk.issuingTid;
        selection = L"selected";
        selected = true;
    }

    void FileDisk::History(PEVENT_RECORD event, uint32_t n)
    {
        const auto& h = event->EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        if (!IsEqualGUID(h.ProviderId, etl_profile::DiskIoProvider) || op < 10 || op > 15 ||
            event->BufferContext.LoggerId != init.logger) { return; }
        DiskEvent disk{};
        uint64_t packet = 0;
        if (!Decode(event, disk, packet)) { ++unplaced; return; }
        if (packet != init.packet || disk.width != init.width) { return; }
        if (!Typed(event, disk, packet)) { ++unplaced; return; }
        const auto tick = h.TimeStamp.QuadPart;
        if (conflict) { return; }
        if (n < requested)
        {
            if (tick <= 0 || tick >= init.tick || tick <= priorEnd.tick) { conflict = n; return; }
            if (!disk.IsCompletion())
            {
                if (priorInit.number) { conflict = n; return; }
                priorInit.Capture(event, n);
                priorInit.tid = disk.issuingTid;
            }
            else
            {
                if (!priorInit.number || !Pair(priorInit, disk, tick)) { conflict = n; return; }
                priorEnd.Capture(event, n);
                priorEnd.tid = disk.issuingTid;
                priorInit = {};
            }
            return;
        }
        if (n == requested)
        {
            if (priorInit.number) { conflict = priorInit.number; }
            reproduced = init.SameEvent(event, n);
            return;
        }
        if (!done.number)
        {
            if (!Pair(init, disk, tick)) { conflict = n; return; }
            done.Capture(event, n);
            done.tid = disk.issuingTid;
            number = disk.diskNumber;
            response = disk.responseTicks;
            if (disk.IsTransfer())
            {
                done.transferred = disk.transferBytes;
                uint32_t bytes = 0;
                if (!etl_profile::FileIoField(event, L"FileObject", disk.width, &done.object) ||
                    !etl_profile::FileIoField(event, L"TransferSize", 4, &bytes) || bytes != disk.transferBytes)
                { ++unplaced; }
            }
            return;
        }
        // Only a later initiation can delimit reuse. A second completion, or
        // any use ordered back into the selected interval, vetoes this pair.
        if (tick <= done.tick || (!nextInit.number && disk.IsCompletion())) { conflict = n; return; }
        if (!nextInit.number)
        {
            nextInit.Capture(event, n);
            nextInit.tid = disk.issuingTid;
        }
    }

    void FileDisk::ChooseIssuer(const Study& file)
    {
        threads.Sort();
        const auto& start = file.Operation();
        issuer = threads.Lookup(start.tid.value_or(0), start.number, start.tick, true, false);
    }

    void FileDisk::Verify(PEVENT_RECORD event, uint32_t n, const Study& file)
    {
        const auto& start = file.Operation();
        if (n == start.number)
        {
            fileVerified = start.SameContext(event, n);
            // FileKey is an additional comparison, never a prerequisite for the time relation.
            uint64_t key = 0;
            if (fileVerified && etl_profile::FileIoField(event, L"FileKey", start.width, &key)) { fileKey = key; }
        }
        if (n == done.number)
        {
            terminalVerified = IsEqualGUID(event->EventHeader.ProviderId, etl_profile::DiskIoProvider) &&
                done.SameEvent(event, n);
        }
        if (!issuer.pairedPid || (n != issuer.before->record && n != issuer.after->record)) { return; }
        const auto& point = n == issuer.before->record ? *issuer.before : *issuer.after;
        etl_profile::ThreadEvent observed{};
        if (etl_profile::DecodeThread(*event, n, observed) != Match::Decoded || observed.pid != point.pid ||
            observed.tid != point.tid || observed.tick != point.tick || observed.opcode != point.opcode ||
            observed.logger != start.logger || etl_profile::ClassicPointerWidth(event->EventHeader, 3) != start.width) { return; }
        (n == issuer.before->record ? birth : death).Capture(event, n);
    }

    void FileDisk::Observe(Pass pass, PEVENT_RECORD event, uint32_t n, const Study& file)
    {
        if (pass == Pass::Select && n == requested) { Select(event, n); }
        if (!selected) { return; }
        if (pass == Pass::Boundaries)
        {
            History(event, n);
            if (event->BufferContext.LoggerId == file.Operation().logger) { threads.Observe(*event, n); }
        }
        if (pass == Pass::Packets) { Verify(event, n, file); }
    }

    const wchar_t* FileDisk::Packet(const Study& file, bool covered) const
    {
        if (!covered) { return L"source_incomplete"; }
        if (!selected) { return selection; }
        if (!file.HasOperation()) { return L"history_not_scanned"; }
        if (unplaced) { return L"packet_unplaced"; }
        if (conflict) { return L"packet_conflict"; }
        if (!reproduced) { return L"init_not_reproduced"; }
        if (!done.number) { return L"completion_unobserved"; }
        if (!terminalVerified || (priorEnd.number && priorEnd.digest.empty()) || (nextInit.number && nextInit.digest.empty()))
        { return L"record_unverified"; }
        return L"completed";
    }

    const wchar_t* FileDisk::Result(const Study& file, bool covered) const
    {
        if (!covered) { return L"source_incomplete"; }
        if (!file.HasPacketCompletion()) { return L"file_completion_unconfirmed"; }
        const auto& start = file.Operation();
        const auto& end = file.Completion();
        if (std::wcscmp(Packet(file, covered), L"completed")) { return L"disk_completion_unconfirmed"; }
        if (!fileVerified) { return L"file_start_unverified"; }
        if (start.logger != init.logger || start.width != init.width) { return L"source_scope_conflict"; }
        if (init.opcode != (start.opcode == 67 ? 12 : start.opcode == 68 ? 13 : 15)) { return L"operation_conflict"; }
        if (start.tid != init.tid) { return L"issuer_conflict"; }
        if (!issuer.pairedPid || birth.digest.empty() || death.digest.empty() || birth.tick <= 0 ||
            end.number >= death.number || end.tick >= death.tick) { return L"issuer_lifetime_unconfirmed"; }
        if (!(start.number < init.number && done.number < end.number && start.tick < init.tick && done.tick < end.tick))
        { return L"containment_unconfirmed"; }
        return L"temporal_candidate";
    }

    std::wstring FileDisk::Json(const Study& file, bool covered) const
    {
        using std::to_wstring;
        const auto status = Result(file, covered);
        const auto& start = file.Operation();
        const auto& end = file.Completion();
        std::wstring edge = L"null";
        if (!std::wcscmp(status, L"temporal_candidate"))
        {
            edge = L"{\"file_start_record\":" + to_wstring(start.number) + L",\"disk_init_record\":" + to_wstring(init.number) +
                L",\"disk_completion_record\":" + to_wstring(done.number) + L",\"file_end_record\":" + to_wstring(end.number) +
                L",\"before_disk_ticks\":" + Quote(to_wstring(init.tick - start.tick)) +
                L",\"disk_elapsed_ticks\":" + Quote(to_wstring(done.tick - init.tick)) +
                L",\"after_disk_ticks\":" + Quote(to_wstring(end.tick - done.tick)) +
                L",\"packet_value\":" + Quote(Compare(start.packet, init.packet)) +
                L",\"file_object_value\":" + Quote(Compare(start.object, done.object)) +
                L",\"file_key_to_disk_object\":" + Quote(Compare(fileKey, done.object)) + L"}";
        }
        return L"{\"requested_disk_init\":" + to_wstring(requested) + L",\"relation_status\":" + Quote(status) +
            L",\"disk_provider_guid\":\"3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c\"" +
            L",\"thread_provider_guid\":\"3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c\"" +
            L",\"disk_packet_status\":" + Quote(Packet(file, covered)) + L",\"unplaced_disk_records\":" + to_wstring(unplaced) +
            L",\"first_disk_conflict\":" + (conflict ? to_wstring(conflict) : L"null") + L",\"disk_init\":" + init.Json() +
            L",\"disk_candidate_end\":" + done.Json() + L",\"disk_number\":" + (done.number ? to_wstring(number) : L"null") +
            L",\"disk_response_ticks\":" + (done.number ? Quote(to_wstring(response)) : L"null") +
            L",\"same_value_previous_end\":" + priorEnd.Json() + L",\"same_value_next_init\":" + nextInit.Json() +
            L",\"thread_bracket\":" + Quote(issuer.relation) + L",\"issuing_pid\":" +
            (issuer.pairedPid && covered && !birth.digest.empty() && !death.digest.empty() ? to_wstring(issuer.before->pid) : L"null") +
            L",\"issuer_before\":" + birth.Json() + L",\"issuer_after\":" + death.Json() +
            L",\"file_disk_candidate\":" + edge + L",\"same_request_established\":false,\"cause_established\":false}";
    }
}
