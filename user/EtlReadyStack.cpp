#include "EtlReadyStack.h"
#include "ContentHash.h"
#include "McpJson.h"
#include <objbase.h>

namespace etl_profile
{
    using mcpjson::Quote;

    void ReadyStack::Observe(const EVENT_RECORD& e, uint32_t record, const ReadyOrigin& origin)
    {
        const auto& r = origin.ready.at;
        const auto& h = e.EventHeader;
        if (e.BufferContext.LoggerId != r.logger) { return; }
        if (!IsEqualGUID(h.ProviderId, StackWalkProvider))
        {
            if (h.TimeStamp.QuadPart == r.tick)
            {
                ++triggers;
                if (record != r.record && !firstOtherTrigger) { firstOtherTrigger = record; }
            }
            return;
        }
        if (h.EventDescriptor.Opcode != 32) { ++otherStackRecords; return; }
        ++inlineRecords;
        const auto width = ClassicPointerWidth(h, 2);
        if (!width || !e.UserData || e.UserDataLength < 8 || (e.ExtendedDataCount && !e.ExtendedData))
        { ++unplaced; return; }
        int64_t original = 0;
        std::memcpy(&original, e.UserData, sizeof(original));
        if (original != r.tick) { return; }
        if (++matches > candidates.size()) { return; }

        auto& stack = candidates[matches - 1];
        stack.at = EventRef(e, record);
        stack.length = e.UserDataLength;
        stack.width = width;
        if (stack.length <= 16 || (stack.length - 16) % width || (stack.length - 16) / width > 192)
        { stack.issue = L"unsupported_frame_extent"; return; }
        stack.count = static_cast<uint16_t>((stack.length - 16) / width);
        std::memcpy(stack.bytes.data(), e.UserData, stack.length);
        std::memcpy(&stack.pid, stack.bytes.data() + 8, 4);
        std::memcpy(&stack.tid, stack.bytes.data() + 12, 4);
        if (record <= r.record || stack.at.tick < r.tick) { stack.issue = L"stack_precedes_trigger"; }
        else if (stack.at.indexed != r.indexed || stack.at.cpu != r.cpu) { stack.issue = L"stack_cpu_disagrees"; }
        else if ((origin.headerPid != UINT32_MAX && origin.headerPid != stack.pid) ||
                 (origin.headerTid != UINT32_MAX && origin.headerTid != stack.tid)) { stack.issue = L"stack_context_disagrees"; }
    }

    const wchar_t* ReadyStack::Relation(bool clock, bool gap) const
    {
        if (!clock || gap) { return L"trace_coverage_unqualified"; }
        if (triggers != 1 || firstOtherTrigger) { return L"trigger_time_ambiguous"; }
        if (unplaced) { return L"unplaced_inline_stack"; }
        if (!matches) { return L"no_matching_inline_stack"; }
        if (matches > candidates.size()) { return L"stack_record_limit"; }
        if (matches > 1) { return L"multiple_inline_stacks"; }
        return candidates[0].issue ? candidates[0].issue : L"matched_inline_stack";
    }

    namespace
    {
        std::wstring N(uint64_t n) { return std::to_wstring(n); }
        std::wstring Ordinal(const ImageEvent* e) { return e ? N(e->record) : L"null"; }
        std::wstring Ordinal(const BuildEvent* e) { return e ? N(e->record) : L"null"; }

        std::wstring ImageFrame(const ImageIndex& images, const BuildIndex& builds, const Sample& sample,
            uint32_t pid, bool processBound)
        {
            auto system = images.Lookup(sample, 0, true, false, true);
            ImageMatch local;
            if (pid && pid != UINT32_MAX) { local = images.Lookup(sample, pid, true, false); }
            const auto& match = local.count ? local : system;
            const auto& witness = match.witnesses.front();
            const auto* a = witness.before;
            const auto* b = witness.after;
            const wchar_t* relation = match.relation;
            bool bound = false;
            if (local.count && system.count) { relation = L"overlapping_address_spaces"; }
            else if (system.count && pid && (sample.width != 8 || (sample.ip >> 48) != 0xffff))
            { relation = L"pid_zero_mapping_unqualified"; }
            else if (local.count && !processBound) { relation = L"stack_thread_generation_unqualified"; }
            else if (images.unsupported) { relation = L"image_coverage_unqualified"; }
            else if (match.paired)
            {
                if (witness.mixedLoggers || a->logger != sample.loggerId || b->logger != sample.loggerId)
                { relation = L"image_logger_conflict"; }
                else if (a->width != sample.width) { relation = L"image_width_conflict"; }
                else { bound = true; }
            }
            std::wstring out = L",\"image_relation\":" + Quote(relation) + L",\"image_candidates\":" + N(local.count + system.count) +
                L",\"image_before_record\":" + Ordinal(a) + L",\"image_after_record\":" + Ordinal(b);
            if (!bound) { return out + L",\"image\":null"; }

            const auto name = images.Name(*a);
            const auto sep = name.find_last_of(L"\\/");
            const auto leaf = name.substr(sep == name.npos ? 0 : sep + 1);
            const auto start = builds.At(*a, true), end = builds.At(*b, true);
            const auto build = MatchBuildPair(start, end);
            wchar_t guid[40]{};
            if (build.rsds) { StringFromGUID2(build.rsds->guid, guid, static_cast<int>(std::size(guid))); }
            return out + L",\"image\":{\"recorded_pid\":" + N(a->pid) + L",\"leaf\":" +
                (leaf.size() <= 260 ? Quote(std::wstring(leaf)) : L"null") + L",\"rva\":" + N(match.rva) +
                L",\"size\":" + N(a->size) + L",\"build_relation\":" + Quote(build.relation) +
                L",\"before_image_id\":" + Ordinal(start.info.first) + L",\"after_image_id\":" + Ordinal(end.info.first) +
                L",\"before_rsds\":" + Ordinal(start.rsds.first) + L",\"after_rsds\":" + Ordinal(end.rsds.first) +
                L",\"pdb_guid\":" + (build.rsds ? Quote(guid) : L"null") +
                L",\"pdb_age\":" + (build.rsds ? N(build.rsds->age) : L"null") + L"}";
        }
    }

    std::wstring ReadyStack::Json(const ReadyOrigin& origin, const ImageIndex& images, const BuildIndex& builds,
        const ThreadIndex& threads, const ScheduleHistory& history, bool clock, bool gap) const
    {
        const auto& r = origin.ready.at;
        const wchar_t* relation = Relation(clock, gap);
        if (!std::wcscmp(relation, L"matched_inline_stack") && origin.source.end.record)
        {
            const auto tid = origin.source.end.fields.oldTid;
            const auto cpuThread = origin.Bracket(threads, tid, clock, gap);
            const auto& stack = candidates.front();
            if (origin.Assess(history, cpuThread, true, clock, gap).measured &&
                (stack.tid != tid || (cpuThread.pairedPid && stack.pid != cpuThread.before->pid)))
            { relation = L"stack_cpu_context_conflict"; }
        }
        const bool linked = std::wcscmp(relation, L"matched_inline_stack") == 0;
        std::wstring out = L"{\"stack_relation\":" + Quote(relation) + L",\"trigger_record\":" + N(r.record) +
            L",\"same_tick_trigger_records\":" + N(triggers) + L",\"first_other_trigger\":" +
            (firstOtherTrigger ? N(firstOtherTrigger) : L"null") + L",\"inline_records\":" + N(inlineRecords) +
            L",\"other_stack_records\":" + N(otherStackRecords) + L",\"unplaced_inline_records\":" + N(unplaced) +
            L",\"matching_stack_records\":" + N(matches) + L",\"supported_image_records\":" + N(images.decoded) +
            L",\"unsupported_image_records\":" + N(images.unsupported) + L",\"retained_image_records\":" + N(images.events.size()) +
            L",\"supported_build_records\":" + N(builds.decoded) + L",\"unsupported_build_records\":" + N(builds.unsupported) +
            L",\"retained_build_records\":" + N(builds.events.size()) + L",\"build_pid_conflicts\":" + N(builds.pidConflicts) +
            L",\"symbol_lookup\":null,\"kernel_wait_object\":null,\"causing_irp\":null,\"stack_records\":[";
        for (size_t i = 0; i < (std::min)(static_cast<size_t>(matches), candidates.size()); ++i)
        {
            const auto& s = candidates[i];
            if (i) { out += L','; }
            ContentHash hash;
            const auto digest = s.count && hash.Add(s.bytes.data(), s.length) ? hash.Finish() : std::wstring{};
            const auto pair = threads.Lookup(s.tid, r.record, r.tick, clock, gap);
            const bool processBound = pair.pairedPid && pair.before->pid == s.pid && pair.before->logger == r.logger &&
                pair.after->logger == r.logger && !pair.before->mixedLoggers && !pair.after->mixedLoggers;
            out += L"{\"record_ordinal\":" + N(s.at.record) + L",\"raw_timestamp\":" + Quote(std::to_wstring(s.at.tick)) +
                L",\"cpu\":" + N(s.at.cpu) + L",\"cpu_field\":" + Quote(s.at.indexed ? L"processor_index" : L"processor_number") +
                L",\"logger_id\":" + N(s.at.logger) + L",\"pointer_bytes\":" + N(s.width) + L",\"stack_payload_bytes\":" + N(s.length) +
                L",\"stack_payload_sha256\":" + (digest.empty() ? L"null" : Quote(digest)) + L",\"original_event_qpc\":" +
                Quote(std::to_wstring(r.tick)) + L",\"stack_pid\":" + (s.count ? N(s.pid) : L"null") +
                L",\"stack_tid\":" + (s.count ? N(s.tid) : L"null") +
                L",\"stack_thread_start_record\":" + (processBound ? N(pair.before->record) : L"null") +
                L",\"stack_thread_end_record\":" + (processBound ? N(pair.after->record) : L"null") +
                L",\"stack_issue\":" + (s.issue ? Quote(s.issue) : L"null") +
                L",\"frame_count\":" + N(s.count) + L",\"frames\":[";
            for (uint16_t n = 0; n < s.count; ++n)
            {
                if (n) { out += L','; }
                const size_t offset = 16 + static_cast<size_t>(n) * s.width;
                Sample sample{};
                sample.record = r.record;
                sample.timestamp = r.tick;
                sample.loggerId = r.logger;
                sample.width = s.width;
                std::memcpy(&sample.ip, s.bytes.data() + offset, s.width);
                out += L"{\"frame_index\":" + N(n) + L",\"payload_offset\":" + N(offset);
                if (linked && !digest.empty() && sample.ip)
                { out += ImageFrame(images, builds, sample, s.pid, processBound); }
                else { out += L",\"image_relation\":\"frame_unqualified\",\"image\":null"; }
                out += L'}';
            }
            out += L"]}";
        }
        return out + L"]}";
    }
}
