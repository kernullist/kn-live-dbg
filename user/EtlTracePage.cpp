#include "EtlTracePage.h"
#include "EtlClrEvidence.h"
#include "EtlSampleSchedule.h"
#include "TraceJsonFields.h"
#include <set>

namespace
{
    using trace_json::Object;
    using mcpjson::Quote;

    bool Label(const std::wstring& raw, const wchar_t* expected)
    {
        std::wstring value;
        return trace_json::Text(raw, &value) && value == expected;
    }

    template<typename T>
    bool UInt(const std::wstring& raw, T& out)
    {
        uint64_t value = 0;
        if (!trace_json::Decimal(raw, &value) || value > static_cast<T>(-1)) { return false; }
        out = static_cast<T>(value);
        return true;
    }

    bool SignedDecimal(const std::wstring& text, int64_t& out)
    {
        if (text.empty() || text.size() > 20) { return false; }
        const bool negative = text.front() == L'-';
        uint64_t value = 0;
        if (!trace_json::Decimal(text.substr(negative ? 1 : 0), &value) || (negative && !value) ||
            value > uint64_t{INT64_MAX} + static_cast<unsigned>(negative)) { return false; }
        out = !negative ? static_cast<int64_t>(value) : -static_cast<int64_t>(value - 1) - 1;
        return true;
    }

    bool SignedString(const std::wstring& raw, int64_t& out)
    {
        std::wstring text;
        return trace_json::Text(raw, &text, 20) && SignedDecimal(text, out);
    }

    bool HexString(const std::wstring& raw, uint64_t& out)
    {
        std::wstring text;
        if (!trace_json::Text(raw, &text, 18) || text.size() < 3 || text.compare(0, 2, L"0x") ||
            (text.size() > 3 && text[2] == L'0')) { return false; }
        out = 0;
        for (size_t i = 2; i < text.size(); ++i)
        {
            const auto c = text[i];
            if (c >= L'0' && c <= L'9') { out = (out << 4) | (c - L'0'); }
            else if (c >= L'a' && c <= L'f') { out = (out << 4) | (c - L'a' + 10); }
            else { return false; }
        }
        return true;
    }

    bool OptionalField(const Object& obj, const wchar_t* key, bool expected, wchar_t type = L'{')
    {
        const auto it = obj.find(key);
        return it == obj.end() ? !expected : expected && it->second.front() == type;
    }

    struct EvidenceTables
    {
        bool thread, image, process, reference, build, settings, clr, schedule, migration, history, pair;

        bool Valid(const Object& root, unsigned version) const
        {
            if (migration && !(schedule && clr && image && process)) { return false; }
            const unsigned schema = pair ? 12 : history ? 11 : migration ? 10 : schedule ? 9 : clr ? 8 : settings ? 7 : build ? 6 : reference ? 5 : process ? 4 : image ? 3 : thread ? 2 : 1;
            return version == schema && (!clr || process) && (!(image || process || schedule) || thread) && (!(build || reference) || (image && process)) &&
                OptionalField(root, L"sample_switch_source", schedule) &&
                OptionalField(root, L"clr_sample_pair", pair) &&
                OptionalField(root, L"thread_source", thread) && OptionalField(root, L"image_source", image) &&
                OptionalField(root, L"process_source", process) && OptionalField(root, L"reference_image", reference) &&
                OptionalField(root, L"build_source", build) && OptionalField(root, L"capture_settings", settings) &&
                OptionalField(root, L"reference_build", build && reference) &&
                OptionalField(root, L"image_records", image, L'[') && OptionalField(root, L"process_records", process, L'[') &&
                OptionalField(root, L"build_records", build, L'[') && OptionalField(root, L"clr_source", clr) &&
                OptionalField(root, L"clr_records", clr, L'[');
        }

        bool Row(const Object& row) const
        {
            return OptionalField(row, L"thread_evidence", thread) && OptionalField(row, L"image_evidence", image) &&
                OptionalField(row, L"process_evidence", process) && OptionalField(row, L"image_process_evidence", image && process) &&
                OptionalField(row, L"reference_evidence", reference) && OptionalField(row, L"build_evidence", build) &&
                OptionalField(row, L"capture_setting_evidence", settings) && OptionalField(row, L"clr_evidence", clr) &&
                OptionalField(row, L"sample_schedule", schedule) && OptionalField(row, L"sample_migration", migration) &&
                (row.count(L"clr_history") != 0) == history;
        }
    };

    bool DeclaredScope(const std::wstring& raw)
    {
        Object fields;
        if (!trace_json::Members(raw, {L"evidence", L"producer_authenticity", L"verified_level", L"sampled_process_id",
            L"thread_lifetime", L"address_space", L"vm", L"vtl", L"code_version", L"capture_privilege",
            L"capture_enable_flags", L"stack_capture_policy", L"sample_loss_intervals"}, &fields)) { return false; }
        for (const auto& [key, value] : fields)
        {
            if (key == L"evidence") { if (!Label(value, L"reported_cpu_sample")) { return false; } }
            else if (key == L"producer_authenticity") { if (!Label(value, L"unverified")) { return false; } }
            else if (key == L"verified_level") { if (!Label(value, L"unqualified")) { return false; } }
            else if (value != L"null") { return false; }
        }
        return true;
    }

    bool ClockAndBuffers(const Object& root, EtlTracePage& p, bool& comparableCoverage)
    {
        Object clock, h;
        uint32_t type = 0, width = 0, cpus = 0, mode = 0, written = 0, eventsLost = 0, buffersLost = 0;
        int64_t frequency = 0, startTime = 0, endTime = 0;
        if (!trace_json::Members(root.at(L"clock"), {L"raw_type", L"kind", L"header_perf_frequency"}, &clock) ||
            !UInt(clock.at(L"raw_type"), type) || !SignedString(clock.at(L"header_perf_frequency"), frequency) ||
            !trace_json::Members(root.at(L"log_header"), {L"pointer_bytes", L"processors", L"start_filetime", L"end_filetime",
                L"log_mode", L"events_lost", L"buffers_lost", L"buffers_written"}, &h) ||
            !UInt(h.at(L"pointer_bytes"), width) || !UInt(h.at(L"processors"), cpus) ||
            !SignedString(h.at(L"start_filetime"), startTime) || !SignedString(h.at(L"end_filetime"), endTime) ||
            !UInt(h.at(L"log_mode"), mode) || !UInt(h.at(L"events_lost"), eventsLost) ||
            !UInt(h.at(L"buffers_lost"), buffersLost) || !UInt(h.at(L"buffers_written"), written)) { return false; }
        p.ClockKind = type == 1 ? L"qpc" : type == 2 ? L"system_time" : type == 3 ? L"cpu_cycle" : L"unknown";
        if (!Label(clock.at(L"kind"), p.ClockKind.c_str())) { return false; }
        if (type == 1 && frequency > 0) { p.TicksPerSecond = static_cast<uint64_t>(frequency); }
        else if (type == 2) { p.TicksPerSecond = 10'000'000; }
        const auto accounting = etl_profile::AccountBuffers(mode, written, p.BuffersProcessed);
        p.BufferComparison = etl_profile::BufferComparisonName(accounting);
        if (!Label(root.at(L"buffer_comparison"), p.BufferComparison.c_str()) || (!p.Partial &&
            etl_profile::RequiresPartialPage(mode, accounting)))
        { return false; }
        // These exact objects contain only the checked header fields. The capture FILETIMEs
        // and log-wide loss counters do not supply sample-clock bounds or a sample loss count.
        comparableCoverage = p.TicksPerSecond && accounting == etl_profile::BufferAccounting::Matched &&
            !eventsLost && !buffersLost && !p.Unsupported && !p.LossMarkers;
        p.ClockJson = root.at(L"clock");
        p.LogHeaderJson = root.at(L"log_header");
        return true;
    }

    bool ClrPointFromPage(const std::wstring& raw, etl_profile::ClrPoint& p)
    {
        Object f;
        if (!trace_json::Members(raw, {L"record_ordinal", L"raw_timestamp", L"header_process_id", L"logger_id", L"provider_guid",
            L"event_id", L"version", L"opcode", L"action", L"method_start", L"method_size", L"method_id", L"module_id",
            L"method_token", L"method_flags", L"clr_instance_id", L"rejit_id"}, &f)) { return false; }
        auto& m = p.method;
        uint64_t token = 0, flags = 0;
        if (!UInt(f[L"record_ordinal"], p.record) || !p.record || !SignedString(f[L"raw_timestamp"], p.tick) ||
            !UInt(f[L"header_process_id"], p.pid) || !p.pid || p.pid == UINT32_MAX || !UInt(f[L"logger_id"], p.logger) ||
            !UInt(f[L"event_id"], m.EventId) || !UInt(f[L"version"], m.EventVersion) || !UInt(f[L"opcode"], p.opcode) ||
            !HexString(f[L"method_start"], m.Start) || !UInt(f[L"method_size"], m.Size) || !m.Size || m.Size > UINT32_MAX ||
            m.Start < 0x10000 || m.Start > 0x00007fffffffffffULL || m.Size - 1 > 0x00007fffffffffffULL - m.Start ||
            !HexString(f[L"method_id"], m.MethodId) || !HexString(f[L"module_id"], m.ModuleId) ||
            !HexString(f[L"method_token"], token) || token > UINT32_MAX || !HexString(f[L"method_flags"], flags) || flags > UINT32_MAX)
        { return false; }
        m.MethodToken = static_cast<uint32_t>(token);
        m.MethodFlags = static_cast<uint32_t>(flags);
        m.RundownProvider = Label(f[L"provider_guid"], L"a669021c-c450-4609-a035-5af59af4df18");
        if (!m.RundownProvider && !Label(f[L"provider_guid"], L"e13c0d23-ccbc-4e12-931b-d9cc2eee27e4")) { return false; }
        EVENT_HEADER h{};
        h.ProviderId = m.RundownProvider ? kClrRundown : kClrRuntime;
        h.EventDescriptor.Id = m.EventId;
        h.EventDescriptor.Version = m.EventVersion;
        h.EventDescriptor.Opcode = p.opcode;
        h.EventDescriptor.Task = m.RundownProvider ? 1 : 9;
        m.Observation = ClassifyClrMethodEvent(h);
        if (m.Observation == ClrMethodAction::Ignore || m.Observation == ClrMethodAction::Unsupported ||
            !Label(f[L"action"], m.Observation == ClrMethodAction::Load ? L"load" :
                m.Observation == ClrMethodAction::Unload ? L"unload" : L"rundown")) { return false; }
        return (m.EventVersion >= 1 ? UInt(f[L"clr_instance_id"], m.RuntimeInstance.emplace()) : f[L"clr_instance_id"] == L"null") &&
            (m.EventVersion == 2 ? HexString(f[L"rejit_id"], m.ReJitId.emplace()) : f[L"rejit_id"] == L"null");
    }

    struct PageBoundary
    {
        uint32_t record = 0, pid = 0, tid = 0, parent = 0, session = 0;
        uint8_t version = 0, width = 0;
        uint16_t logger = 0;
        uint8_t opcode = 0;
        int64_t tick = 0;
    };

    bool Boundary(const std::wstring& raw, bool thread, PageBoundary& b, Object* details = nullptr)
    {
        Object local;
        auto& f = details ? *details : local;
        const bool parsed = thread ? trace_json::Members(raw, {L"record_ordinal", L"raw_timestamp", L"event", L"opcode",
            L"payload_pid", L"payload_tid", L"logger_id"}, &f) :
            trace_json::Members(raw, {L"record_ordinal", L"raw_timestamp", L"event", L"opcode", L"version", L"pointer_bytes",
                L"logger_id", L"payload_pid", L"parent_pid", L"session_id", L"exit_status", L"defunct_exit_time_raw"}, &f);
        return parsed && UInt(f[L"record_ordinal"], b.record) && b.record &&
            UInt(f[L"payload_pid"], b.pid) && UInt(f[L"opcode"], b.opcode) && UInt(f[L"logger_id"], b.logger) &&
            SignedString(f[L"raw_timestamp"], b.tick) &&
            Label(f[L"event"], b.opcode == 39 ? L"defunct" : etl_profile::ThreadEventName(b.opcode)) &&
            (thread ? UInt(f[L"payload_tid"], b.tid) : UInt(f[L"version"], b.version) && UInt(f[L"pointer_bytes"], b.width) &&
                UInt(f[L"parent_pid"], b.parent) && UInt(f[L"session_id"], b.session));
    }

    struct PageImage : etl_profile::ImageEvent
    {
        std::wstring name;

        bool Read(const std::wstring& raw, bool builds)
        {
            Object f;
            if (!trace_json::ReadObject(raw, &f) || !trace_json::HasFields(f, {L"record_ordinal", L"raw_timestamp",
                L"opcode", L"version", L"pointer_bytes", L"payload_pid", L"image_base", L"image_size", L"preferred_base",
                L"image_checksum", L"pe_timestamp", L"signature_level", L"signature_type", L"recorded_file_name", L"logger_id"},
                {L"merge_build"}) || !OptionalField(f, L"merge_build", builds) || !UInt(f[L"record_ordinal"], record) ||
                !SignedString(f[L"raw_timestamp"], tick) || !UInt(f[L"opcode"], opcode) ||
                (opcode != 10 && (opcode < 2 || opcode > 4)) || !UInt(f[L"version"], version) || (version != 2 && version != 3) ||
                !UInt(f[L"pointer_bytes"], width) || (width != 4 && width != 8) || !UInt(f[L"logger_id"], logger) ||
                !UInt(f[L"payload_pid"], pid) || !HexString(f[L"image_base"], base) || !HexString(f[L"image_size"], size) ||
                !HexString(f[L"preferred_base"], preferred) || !UInt(f[L"image_checksum"], checksum) || !UInt(f[L"pe_timestamp"], stamp))
            { return false; }
            const uint64_t maximum = width == 4 ? UINT32_MAX : UINT64_MAX;
            if (!size || size > maximum || base > maximum || size - 1 > maximum - base || preferred > maximum ||
                (version == 2 ? f[L"signature_level"] != L"null" || f[L"signature_type"] != L"null" :
                    !UInt(f[L"signature_level"], signatureLevel) || !UInt(f[L"signature_type"], signatureType))) { return false; }
            // The name is only an equality operand. Never resolve it or return it to the query.
            return trace_json::Utf16(f[L"recorded_file_name"], &name, (UINT16_MAX - 3 * width - 32) / 2 - 1) &&
                name.find(L'\0') == std::wstring::npos;
        }
    };

    bool Numbers(const std::wstring& raw, std::initializer_list<const wchar_t*> wanted)
    {
        std::vector<std::wstring> fields;
        return trace_json::Array(raw, wanted.size(), &fields) && fields.size() == wanted.size() &&
            std::equal(fields.begin(), fields.end(), wanted.begin());
    }

    struct Generation
    {
        const PageBoundary* first = nullptr;
        const PageBoundary* last = nullptr;

        bool Contains(uint32_t pid, uint32_t begin, uint32_t end, int64_t from, int64_t to) const
        {
            return first && first->pid == pid && first->record < begin && end < last->record &&
                first->tick < from && to < last->tick;
        }
    };

    struct MappingPage
    {
        std::map<uint32_t, PageBoundary> processes, threads;
        std::map<uint32_t, PageImage> images;
        std::map<uint32_t, std::wstring> keyComparisons;
        std::set<uint32_t> citedProcesses, citedImages;
        std::map<uint32_t, int64_t> ticks;
        uint32_t total = 0, threadCount = 0;
        bool processCoverage = false, imageCoverage = false;
        struct Claim
        {
            uint32_t tid, threadStart, threadEnd;
            const PageImage* imageStart = nullptr;
            const PageImage* imageEnd = nullptr;
            uint32_t sample;
            uint64_t ip;
        };
        std::vector<Claim> claims;

        bool Read(const Object& root, const EvidenceTables& tables, const EtlTracePage& page, bool coverage)
        {
            total = page.RecordsSeen;
            uint64_t seen = uint64_t{page.Decoded} + page.Unsupported + page.LossMarkers;
            const auto family = [&](Object& f, size_t limit, uint32_t& kept, bool& usable, bool nameLimit = false) {
                uint32_t decoded = 0, unsupported = 0;
                if (!UInt(f[L"decoded_events"], decoded) || !UInt(f[L"retained_events"], kept) ||
                    !UInt(f[L"unsupported_events"], unsupported) || kept > decoded || kept > limit ||
                    (nameLimit ? kept == decoded : kept != (std::min)(size_t{decoded}, limit)) ||
                    (decoded != kept && !page.Partial)) { return false; }
                seen += uint64_t{decoded} + unsupported;
                usable &= !unsupported && decoded == kept;
                return seen <= total;
            };
            const auto flag = [](const std::wstring& value) { return value == L"true" || value == L"false"; };
            Object t, p;
            uint32_t kept = 0, defunct = 0, decoded = 0;
            processCoverage = coverage;
            if (!trace_json::Members(root.at(L"thread_source"), {L"provider_guid", L"version", L"decoded_events",
                    L"retained_events", L"unsupported_events"}, &t) ||
                !Label(t[L"provider_guid"], L"3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c") || t[L"version"] != L"3" ||
                !family(t, etl_profile::MaxThreadEvents, threadCount, processCoverage) ||
                !trace_json::Members(root.at(L"process_source"), {L"provider_guid", L"event_id", L"lifecycle_opcodes",
                    L"lifecycle_versions", L"defunct_opcode", L"defunct_versions", L"decoded_events", L"retained_events",
                    L"unsupported_events", L"defunct_events", L"source_clock_reversed", L"image_binding_clock_reversed",
                    L"generation_scope", L"creation_filetime"}, &p) ||
                !Label(p[L"provider_guid"], L"3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c") || p[L"event_id"] != L"0" ||
                !Numbers(p[L"lifecycle_opcodes"], {L"1", L"2", L"3", L"4"}) || !Numbers(p[L"lifecycle_versions"], {L"2", L"3", L"4"}) ||
                p[L"defunct_opcode"] != L"39" || !Numbers(p[L"defunct_versions"], {L"2", L"3", L"4", L"5"}) ||
                !Label(p[L"generation_scope"], L"source_sha256_and_start_record") || p[L"creation_filetime"] != L"null" ||
                !flag(p[L"source_clock_reversed"]) || (tables.image ? !flag(p[L"image_binding_clock_reversed"]) :
                    p[L"image_binding_clock_reversed"] != L"null") ||
                !family(p, etl_profile::MaxProcessEvents, kept, processCoverage) || !UInt(p[L"decoded_events"], decoded) ||
                !UInt(p[L"defunct_events"], defunct) || defunct > decoded) { return false; }
            processCoverage &= p[L"source_clock_reversed"] == L"false";
            uint32_t lifecycle = decoded - defunct;
            std::vector<std::wstring> rows;
            if (!trace_json::Array(root.at(L"process_records"), 2 * etl_profile::MaxPageRows, &rows) || rows.size() > kept) { return false; }
            uint32_t last = 0;
            for (const auto& raw : rows)
            {
                PageBoundary b;
                Object f;
                int64_t status = 0;
                uint64_t time = 0;
                if (!Boundary(raw, false, b, &f) || b.record <= last || b.record > total ||
                    !etl_profile::ProcessOpcode(b.opcode) || b.version < 2 || b.version > (b.opcode == 39 ? 5 : 4) ||
                    (b.width != 4 && b.width != 8) || !SignedDecimal(f[L"exit_status"], status) ||
                    status < INT32_MIN || status > INT32_MAX || (b.version == 5 ?
                        !trace_json::Number(f[L"defunct_exit_time_raw"], &time) : f[L"defunct_exit_time_raw"] != L"null")) { return false; }
                auto& remaining = b.opcode == 39 ? defunct : lifecycle;
                if (!remaining) { return false; }
                --remaining;
                last = b.record;
                processes.emplace(b.record, b);
                ticks.emplace(b.record, b.tick);
            }
            if (!tables.image) { return true; }
            const bool imageReversed = p[L"image_binding_clock_reversed"] == L"true";
            imageCoverage = processCoverage && !imageReversed;
            Object i;
            if (!trace_json::Members(root.at(L"image_source"), {L"provider_guid", L"versions", L"decoded_events",
                    L"retained_events", L"unsupported_events", L"retention"}, &i) ||
                !Label(i[L"provider_guid"], L"2cb15d1d-5fc1-11d2-abe1-00a0c911f518") ||
                !Numbers(i[L"versions"], {L"2", L"3"}) || (!imageReversed && p[L"source_clock_reversed"] == L"true") ||
                !family(i, etl_profile::MaxImageEvents, kept, imageCoverage, Label(i[L"retention"], L"name_limit")) ||
                !UInt(i[L"decoded_events"], decoded) || !Label(i[L"retention"], kept == decoded ? L"complete" :
                    kept == etl_profile::MaxImageEvents ? L"event_limit" : L"name_limit")) { return false; }
            rows.clear();
            if (!trace_json::Array(root.at(L"image_records"), 4 * etl_profile::MaxPageRows, &rows) || rows.size() > kept) { return false; }
            last = 0;
            for (const auto& raw : rows)
            {
                PageImage e;
                if (!e.Read(raw, tables.build) || e.record <= last || e.record > total || processes.count(e.record)) { return false; }
                last = e.record;
                images.emplace(last, std::move(e));
            }
            return true;
        }

        template<typename Event>
        static bool Ref(const std::wstring& field, const std::map<uint32_t, Event>& points, std::set<uint32_t>& used,
            uint32_t sample, bool prior, const Event*& value)
        {
            value = nullptr;
            if (field == L"null") { return true; }
            uint32_t id = 0;
            if (!UInt(field, id) || !points.count(id) || (prior ? id >= sample : id <= sample)) { return false; }
            used.insert(id);
            value = &points.at(id);
            return true;
        }

        bool Thread(const std::wstring& raw, const EtlTraceSample& s, bool before, PageBoundary& b)
        {
            if (raw == L"null") { return true; }
            if (!Boundary(raw, true, b) || b.opcode < 1 || b.opcode > 4 || b.record > total || b.tid != s.tid ||
                (before ? b.record >= s.record : b.record <= s.record)) { return false; }
            auto [it, inserted] = threads.emplace(b.record, b);
            if (inserted) { return ticks.emplace(b.record, b.tick).second; }
            const auto& old = it->second;
            return old.tick == b.tick && old.pid == b.pid && old.tid == b.tid && old.opcode == b.opcode && old.logger == b.logger;
        }

        bool Process(const Object& fields, EtlTraceSample& s, Generation& gen)
        {
            Object p, t, g;
            PageBoundary a, b;
            const PageBoundary* start = nullptr;
            const PageBoundary* end = nullptr;
            std::wstring relation;
            uint32_t candidate = 0;
            if (!ticks.emplace(s.record, s.timestamp).second ||
                !trace_json::Members(fields.at(L"thread_evidence"), {L"relation", L"paired_record_pid", L"before", L"after"}, &t) ||
                !Thread(t[L"before"], s, true, a) || !Thread(t[L"after"], s, false, b) ||
                !trace_json::Members(fields.at(L"process_evidence"), {L"relation", L"candidate_pid", L"before_record",
                    L"after_record", L"opaque_key_comparison", L"recorded_generation"}, &p) ||
                !trace_json::Text(p[L"relation"], &relation, 40) ||
                !Ref(p[L"before_record"], processes, citedProcesses, s.record, true, start) ||
                !Ref(p[L"after_record"], processes, citedProcesses, s.record, false, end) ||
                (p[L"candidate_pid"] != L"null" && (!UInt(p[L"candidate_pid"], candidate) || !candidate || candidate == UINT32_MAX)) ||
                (start && start->pid != candidate) || (end && end->pid != candidate)) { return false; }
            auto& out = s.ReportedMappingFields;
            out = L",\"reported_process_relation\":" + Quote(relation) + L",\"reported_process_generation\":";
            if (relation != L"start_end")
            {
                static const std::set<std::wstring> gaps{L"no_record", L"index_limit", L"thread_pid_unavailable",
                    L"thread_pid_unqualified", L"defunct_marker", L"one_boundary", L"outside_bracket", L"logger_conflict",
                    L"layout_conflict", L"conflicting_transitions", L"process_identity_conflict", L"thread_outside_process",
                    L"clock_unqualified", L"coverage_unqualified", L"rundown_bracket"};
                out += L"null";
                return gaps.count(relation) && p[L"recorded_generation"] == L"null";
            }

            uint32_t pid = 0, origin = 0, threadPid = 0;
            std::wstring comparison;
            const auto kind = a.opcode == 1 && b.opcode == 2 ? L"start_end" : L"rundown_bracket";
            if (!processCoverage || !candidate || !start || !end || start->opcode != 1 || end->opcode != 2 ||
                start->logger != s.loggerId || end->logger != s.loggerId || start->parent != end->parent ||
                start->session != end->session || start->version != end->version || start->width != end->width ||
                !trace_json::Text(p[L"opaque_key_comparison"], &comparison, 16) ||
                (comparison != L"equal" && comparison != L"one_unreported" && comparison != L"unreported") ||
                !trace_json::Members(p[L"recorded_generation"], {L"payload_pid", L"start_record"}, &g) ||
                !UInt(g[L"payload_pid"], pid) || pid != candidate || !UInt(g[L"start_record"], origin) || origin != start->record ||
                !UInt(t[L"paired_record_pid"], threadPid) || threadPid != pid || !s.tid || s.tid == UINT32_MAX ||
                a.pid != pid || b.pid != pid || a.logger != s.loggerId || b.logger != s.loggerId ||
                (a.opcode != 1 && a.opcode != 3) || (b.opcode != 2 && b.opcode != 4) || !Label(t[L"relation"], kind) ||
                a.tick >= s.timestamp || b.tick <= s.timestamp) { return false; }
            gen = {start, end};
            if (!gen.Contains(pid, a.record, b.record, a.tick, b.tick) ||
                keyComparisons.emplace(origin, comparison).first->second != comparison) { return false; }
            for (auto it = processes.upper_bound(origin); it != processes.end() && it->first < end->record; ++it)
            {
                if (it->second.pid == pid) { return false; }
            }
            claims.push_back({s.tid, a.record, b.record, nullptr, nullptr, s.record, s.ip});
            out += L"{\"pid\":" + std::to_wstring(pid) + L",\"process_start_record\":" + std::to_wstring(origin) +
                L",\"process_end_record\":" + std::to_wstring(end->record) + L",\"opaque_key_comparison\":" + Quote(comparison) +
                L",\"thread_relation\":" + Quote(kind) +
                L",\"thread_before_record\":" + std::to_wstring(a.record) + L",\"thread_after_record\":" + std::to_wstring(b.record) + L"}";
            return true;
        }

        bool Image(const Object& fields, EtlTraceSample& s, const Generation& gen)
        {
            Object match, binding;
            std::wstring relation;
            uint32_t count = 0;
            std::vector<std::wstring> witnesses;
            if (!trace_json::Members(fields.at(L"image_process_evidence"), {L"relation", L"process_start_record", L"reported_rva"}, &binding) ||
                !trace_json::Text(binding[L"relation"], &relation, 40) ||
                !trace_json::Members(fields.at(L"image_evidence"), {L"relation", L"candidate_ranges", L"reported_rva", L"witnesses"}, &match) ||
                !UInt(match[L"candidate_ranges"], count) || count > etl_profile::MaxImageEvents ||
                !trace_json::Array(match[L"witnesses"], 2, &witnesses) || witnesses.size() != (std::min)(count, 2u)) { return false; }
            const PageImage* a = nullptr;
            const PageImage* b = nullptr;
            for (const auto& raw : witnesses)
            {
                Object w;
                if (!trace_json::Members(raw, {L"relation", L"before_record", L"after_record"}, &w) ||
                    !Ref(w[L"before_record"], images, citedImages, s.record, true, a) ||
                    !Ref(w[L"after_record"], images, citedImages, s.record, false, b) || (!a && !b) ||
                    (a && b && (a->pid != b->pid || a->base != b->base)) ||
                    (count == 1 && w[L"relation"] != match[L"relation"])) { return false; }
            }
            auto& out = s.ReportedMappingFields;
            out += L",\"reported_mapping_relation\":" + Quote(relation) + L",\"reported_image_mapping\":";
            const bool paired = Label(match[L"relation"], L"load_unload") || Label(match[L"relation"], L"rundown_bracket");
            if (paired != (match[L"reported_rva"] != L"null") || (paired && count != 1)) { return false; }
            if (relation != L"inside_process_generation")
            {
                out += L"null";
                if (binding[L"reported_rva"] != L"null" || binding[L"process_start_record"] != L"null") { return false; }
                if (!gen.first) { return relation == L"process_generation_unavailable"; }
                if (!paired) { return relation == L"image_pair_unavailable"; }
                return relation == L"logger_conflict" || relation == L"image_outside_process" || relation == L"clock_unqualified";
            }
            uint32_t start = 0;
            uint64_t rva = 0, bound = 0;
            if (!gen.first || !imageCoverage || !paired || !a || !b || !etl_profile::ImageOpening(a->opcode) ||
                etl_profile::ImageOpening(b->opcode) || !etl_profile::SameImageMetadata(*a, *b) ||
                a->name.empty() || a->name != b->name || a->logger != s.loggerId || b->logger != s.loggerId ||
                !gen.Contains(a->pid, a->record, b->record, a->tick, b->tick) || a->tick >= s.timestamp || b->tick <= s.timestamp ||
                !UInt(binding[L"process_start_record"], start) || start != gen.first->record || s.ip < a->base ||
                !HexString(match[L"reported_rva"], rva) || rva != s.ip - a->base || rva >= a->size ||
                !HexString(binding[L"reported_rva"], bound) || bound != rva) { return false; }
            const auto kind = a->opcode == 10 && b->opcode == 2 ? L"load_unload" : L"rundown_bracket";
            if (!Label(match[L"relation"], kind)) { return false; }
            for (auto it = images.upper_bound(a->record); it != images.end() && it->first < b->record; ++it)
            {
                if (it->second.pid == a->pid && it->second.base == a->base) { return false; }
            }
            claims.back().imageStart = a;
            claims.back().imageEnd = b;
            out += L"{\"process_start_record\":" + std::to_wstring(start) + L",\"image_relation\":" + Quote(kind) +
                L",\"image_before_record\":" + std::to_wstring(a->record) + L",\"image_after_record\":" + std::to_wstring(b->record) +
                L",\"image_base\":" + Quote(std::to_wstring(a->base)) + L",\"image_size\":" + Quote(std::to_wstring(a->size)) +
                L",\"rva\":" + Quote(std::to_wstring(rva)) + L",\"runtime_bytes_observed\":false}";
            return true;
        }

        bool Consistent()
        {
            if (threads.size() > threadCount || citedProcesses.size() != processes.size() || citedImages.size() != images.size())
            { return false; }
            bool mapped = false;
            for (const auto& c : claims)
            {
                for (auto it = threads.upper_bound(c.threadStart); it != threads.end() && it->first < c.threadEnd; ++it)
                {
                    if (it->second.tid == c.tid) { return false; }
                }
                if (!c.imageStart) { continue; }
                mapped = true;
                for (const auto& other : claims)
                {
                    const auto* e = other.imageStart;
                    if (e && e != c.imageStart && e->pid == c.imageStart->pid && e->record < c.sample &&
                        c.sample < other.imageEnd->record && e->base <= c.ip && c.ip - e->base < e->size) { return false; }
                }
            }
            // Process order covers samples and thread events. Only a bound image needs the wider clock.
            for (const auto& [record, e] : images)
            {
                if (ticks.count(record)) { return false; }
                if (mapped) { ticks.emplace(record, e.tick); }
            }
            return claims.empty() || std::is_sorted(ticks.begin(), ticks.end(),
                [](const auto& x, const auto& y) { return x.second < y.second; });
        }
    };

    struct ClrPage
    {
        std::map<uint32_t, etl_profile::ClrPoint> methods;
        std::set<uint32_t> used;
        struct Claim
        {
            const etl_profile::ClrPoint* load;
            const etl_profile::ClrPoint* unload;
            uint32_t sampleRecord;
            uint64_t ip;
        };
        std::vector<Claim> claims;
        std::vector<etl_profile::ClrAddressHistory::Span> intervals;
        bool usable = false, indexTruncated = false, historyUsable = false;

        bool Read(const Object& root, const EtlTracePage& page, bool captureOk, bool history)
        {
            const auto total = page.RecordsSeen;
            Object source;
            uint32_t loads = 0, unloads = 0, inventory = 0, unsupported = 0, unknown = 0, retained = 0;
            if (!trace_json::Members(root.at(L"clr_source"), {L"load_events", L"unload_events", L"rundown_events", L"unsupported_events",
                L"unknown_pid_events", L"retained_events", L"clock_reversed", L"runtime_bytes_observed"}, &source) ||
                !UInt(source[L"load_events"], loads) || !UInt(source[L"unload_events"], unloads) ||
                !UInt(source[L"rundown_events"], inventory) || !UInt(source[L"unsupported_events"], unsupported) ||
                !UInt(source[L"unknown_pid_events"], unknown) || unknown > unsupported || !UInt(source[L"retained_events"], retained) ||
                source[L"runtime_bytes_observed"] != L"false" || (source[L"clock_reversed"] != L"false" && source[L"clock_reversed"] != L"true"))
            { return false; }
            const uint64_t seen = uint64_t{loads} + unloads + inventory + unsupported;
            if (seen > total || retained != (std::min)(seen, static_cast<uint64_t>(etl_profile::MaxClrEvents))) { return false; }
            indexTruncated = seen != retained;
            if (indexTruncated && !page.Partial) { return false; }
            usable = captureOk && !indexTruncated && !unknown && source[L"clock_reversed"] == L"false";
            historyUsable = usable && !page.Partial && !unsupported && page.ClockKind == L"qpc";
            std::vector<std::wstring> rows;
            const size_t limit = (history ? 6u : 4u) * etl_profile::MaxPageRows;
            if (!trace_json::Array(root.at(L"clr_records"), limit, &rows) || rows.size() > retained) { return false; }
            uint32_t last = 0;
            for (const auto& raw : rows)
            {
                etl_profile::ClrPoint point;
                if (!ClrPointFromPage(raw, point) || point.record <= last || point.record > total) { return false; }
                last = point.record;
                auto& count = point.method.Observation == ClrMethodAction::Load ? loads :
                    point.method.Observation == ClrMethodAction::Unload ? unloads : inventory;
                if (!count) { return false; }
                --count;
                methods.emplace(last, point);
            }
            return true;
        }

        bool Sample(const Object& fields, EtlTraceSample& s, const Generation& gen)
        {
            Object f;
            std::wstring relation;
            uint32_t count = 0;
            if (!trace_json::Members(fields.at(L"clr_evidence"), {L"relation", L"candidate_ranges", L"process_start_record", L"method_offset", L"witnesses"}, &f) ||
                !trace_json::Text(f[L"relation"], &relation, 40) || !UInt(f[L"candidate_ranges"], count) || count > etl_profile::MaxClrEvents ||
                methods.count(s.record)) { return false; }
            static const wchar_t* const reasons[] = {L"load_unload", L"no_covering_declaration", L"index_limit", L"process_generation_unavailable",
                L"coverage_unqualified", L"clock_unqualified", L"logger_conflict", L"conflicting_declarations", L"overlapping_ranges",
                L"unload_only", L"preceding_declaration", L"method_identity_conflict", L"method_identity_unavailable", L"rundown_bracket"};
            if ((relation == L"index_limit") != indexTruncated || std::find(std::begin(reasons), std::end(reasons), relation) == std::end(reasons)) { return false; }
            const bool noWitness = relation == L"index_limit" || relation == L"process_generation_unavailable" ||
                relation == L"no_covering_declaration";
            if ((noWitness && count != 0) || (relation == L"overlapping_ranges" && count <= 1) ||
                (!noWitness && relation != L"overlapping_ranges" && relation != L"coverage_unqualified" && relation != L"clock_unqualified" && count != 1))
            { return false; }
            std::vector<std::wstring> witnesses;
            if (!trace_json::Array(f[L"witnesses"], 2, &witnesses) || witnesses.size() != (std::min)(count, 2u)) { return false; }
            const etl_profile::ClrPoint* before = nullptr;
            const etl_profile::ClrPoint* after = nullptr;
            for (const auto& raw : witnesses)
            {
                Object w;
                if (!trace_json::Members(raw, {L"before_record", L"after_record"}, &w)) { return false; }
                const auto ref = [&](const std::wstring& field, bool prior, const etl_profile::ClrPoint*& value) {
                    value = nullptr;
                    if (field == L"null") { return true; }
                    uint32_t ordinal = 0;
                    if (!UInt(field, ordinal) || !methods.count(ordinal) || (prior ? ordinal >= s.record : ordinal <= s.record)) { return false; }
                    value = &methods.at(ordinal);
                    used.insert(ordinal);
                    return true;
                };
                if (!ref(w[L"before_record"], true, before) || !ref(w[L"after_record"], false, after) || (!before && !after)) { return false; }
            }
            s.ReportedClrFields = L",\"reported_clr_relation\":" + Quote(relation) + L",\"reported_clr_method\":";
            if (relation != L"load_unload")
            {
                s.ReportedClrFields += L"null";
                return f[L"method_offset"] == L"null" && f[L"process_start_record"] == L"null";
            }
            uint64_t offset = 0;
            uint32_t start = 0;
            if (!usable || count != 1 || !before || !after || before->method.Observation != ClrMethodAction::Load ||
                after->method.Observation != ClrMethodAction::Unload || !SameClrMethodRange(before->method, after->method) ||
                !before->method.MethodId || !before->method.ModuleId || !etl_profile::ClrCovers(before, s.ip) ||
                before->logger != s.loggerId || after->logger != s.loggerId || before->tick >= s.timestamp || after->tick <= s.timestamp ||
                !HexString(f[L"method_offset"], offset) || offset != s.ip - before->method.Start ||
                !UInt(f[L"process_start_record"], start) || before->pid != after->pid ||
                !gen.Contains(before->pid, before->record, after->record, before->tick, after->tick) ||
                start != gen.first->record) { return false; }
            // A page contains only cited points. Reject contradictions visible
            // within this bracket without inferring any missing ETL records.
            for (auto it = methods.upper_bound(before->record); it != methods.end() && it->first < after->record; ++it)
            {
                const auto& point = it->second;
                if (point.pid == before->pid && point.method.Start == before->method.Start &&
                    (point.method.Observation != ClrMethodAction::Rundown || !SameClrMethodRange(before->method, point.method)))
                { return false; }
            }
            intervals.push_back({before, after});
            claims.push_back({before, after, s.record, s.ip});
            const auto& m = before->method;
            s.ReportedClrFields += L"{\"process_start_record\":" + std::to_wstring(start) + L",\"pid\":" + std::to_wstring(before->pid) +
                L",\"load_record\":" + std::to_wstring(before->record) + L",\"unload_record\":" + std::to_wstring(after->record) +
                L",\"method_id\":" + Quote(std::to_wstring(m.MethodId)) + L",\"module_id\":" + Quote(std::to_wstring(m.ModuleId)) +
                L",\"method_start\":" + Quote(std::to_wstring(m.Start)) + L",\"method_size\":" + std::to_wstring(m.Size) +
                L",\"method_offset\":" + Quote(std::to_wstring(offset)) + L",\"method_token\":" + std::to_wstring(m.MethodToken) +
                L",\"method_flags\":" + std::to_wstring(m.MethodFlags) + L",\"clr_instance_id\":" +
                (m.RuntimeInstance ? std::to_wstring(*m.RuntimeInstance) : L"null") + L",\"rejit_id\":" +
                (m.ReJitId ? Quote(std::to_wstring(*m.ReJitId)) : L"null") + L",\"runtime_bytes_observed\":false}";
            return true;
        }

        bool History(const std::wstring& field, EtlTraceSample& s, const Generation& gen, etl_profile::ClrSamplePoint* point)
        {
            s.ReportedClrFields += L",\"reported_clr_history\":";
            if (!historyUsable || claims.empty() || claims.back().sampleRecord != s.record || claims.back().load->tick <= 0)
            {
                s.ReportedClrFields += L"null";
                return field == L"null";
            }
            const auto& lifetime = claims.back();
            const auto& load = *lifetime.load;
            const auto& unload = *lifetime.unload;
            etl_profile::ClrAddressHistory history;
            auto tick = gen.first->tick;
            // Consider every cited transition in the same process generation,
            // even when it came from a row beyond the requested output limit.
            for (auto it = methods.upper_bound(gen.first->record); it != methods.end() && it->first < gen.last->record; ++it)
            {
                const auto& e = it->second;
                if (e.pid != load.pid || e.method.Start != load.method.Start) { continue; }
                if (e.logger != s.loggerId || e.tick <= tick || e.tick >= gen.last->tick) { return false; }
                tick = e.tick;
                history.Observe(e, load.record, unload.record);
            }
            for (const auto& side : {history.previous, history.next})
            {
                if (!side.load || !side.unload) { continue; }
                if (!SameClrMethodRange(side.load->method, side.unload->method)) { return false; }
                intervals.push_back(side);
            }
            if (history.previous.load && !history.previous.unload) { return false; }
            const auto expected = history.Json(s, load, unload);
            Object supplied, calculated;
            if (!trace_json::ReadObject(field, &supplied) || !trace_json::ReadObject(expected, &calculated) ||
                supplied != calculated) { return false; }
            for (const auto* p : history.Points()) { if (p) { used.insert(p->record); } }
            if (point) { *point = {&load, &unload, gen.first->record, 0, 0, history}; }
            s.ReportedClrFields += expected;
            return true;
        }

        bool Consistent() const
        {
            // A neighboring lifetime cited by a later row may also cover
            // an earlier sample, even if the two current methods do not overlap.
            for (const auto& c : claims)
            {
                for (const auto& span : intervals)
                {
                    if (span.load->pid != c.load->pid || (span.load == c.load && span.unload == c.unload)) { continue; }
                    if (span.load->record < c.sampleRecord && c.sampleRecord < span.unload->record &&
                        etl_profile::ClrCovers(span.load, c.ip)) { return false; }
                }
            }
            return used.size() == methods.size();
        }
    };

    struct SchedulePage
    {
        struct Point
        {
            uint32_t record = 0, ordinal = 0, cpu = 0, tid = 0;
            int64_t tick = 0;
            uint16_t logger = 0;
            uint8_t version = 0;
            bool indexed = false;
        };
        struct Claim
        {
            uint32_t begin, end, tid, cpu, threadStart, departure = 0, conflict = 0;
        };
        uint32_t count = 0, cpus = 0, total = 0, boundaries = 0;
        bool comparable = false;
        std::map<uint32_t, Point> incoming, outgoing;
        std::set<uint32_t> conflictingSamples;
        std::map<uint32_t, PageBoundary> threadEvents;
        std::vector<Claim> claims;

        bool Read(const Object& root, const EtlTracePage& page, bool coverage)
        {
            total = page.RecordsSeen;
            Object header, source, threads;
            uint32_t unsupported = 0, badCpu = 0, badClock = 0, retained = 0, skipped = 0;
            const auto boolean = [](const std::wstring& v) { return v == L"true" || v == L"false"; };
            if (!trace_json::ReadObject(page.LogHeaderJson, &header) || !UInt(header[L"processors"], cpus) ||
                !trace_json::Members(root.at(L"sample_switch_source"), {L"provider_guid", L"opcode", L"decoded_switches",
                    L"unsupported_switch_records", L"processor_scope_ambiguous", L"unknown_switch_tid",
                    L"scheduler_clock_reversed", L"cpus_with_tid_conflict", L"cpus_with_clock_conflict"}, &source) ||
                !Label(source[L"provider_guid"], L"3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c") || source[L"opcode"] != L"36" ||
                !UInt(source[L"decoded_switches"], count) || !UInt(source[L"unsupported_switch_records"], unsupported) ||
                !UInt(source[L"cpus_with_tid_conflict"], badCpu) || badCpu > cpus ||
                !UInt(source[L"cpus_with_clock_conflict"], badClock) || badClock > cpus ||
                !boolean(source[L"processor_scope_ambiguous"]) || !boolean(source[L"unknown_switch_tid"]) ||
                !boolean(source[L"scheduler_clock_reversed"]) ||
                !trace_json::Members(root.at(L"thread_source"), {L"provider_guid", L"version", L"decoded_events",
                    L"retained_events", L"unsupported_events"}, &threads) ||
                !Label(threads[L"provider_guid"], L"3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c") || threads[L"version"] != L"3" ||
                !UInt(threads[L"decoded_events"], boundaries) || !UInt(threads[L"unsupported_events"], skipped) ||
                !UInt(threads[L"retained_events"], retained) || retained != (std::min)(boundaries, uint32_t{etl_profile::MaxThreadEvents}) ||
                uint64_t{count} + unsupported + boundaries + skipped + page.Decoded + page.Unsupported + page.LossMarkers > total ||
                (!page.Partial && (unsupported || skipped || page.Unsupported || page.LossMarkers ||
                    retained != boundaries || page.BufferComparison != L"matched" || header[L"events_lost"] != L"0" ||
                    header[L"buffers_lost"] != L"0"))) { return false; }
            comparable = coverage && !page.Partial && page.ClockKind == L"qpc" && cpus && cpus <= 65536 &&
                !badCpu && !badClock && source[L"processor_scope_ambiguous"] == L"false" &&
                source[L"unknown_switch_tid"] == L"false" && source[L"scheduler_clock_reversed"] == L"false";
            return true;
        }

        bool Switch(const std::wstring& raw, const EtlTraceSample& sample, bool before, Point& p, bool departure = false)
        {
            if (raw == L"null") { return true; }
            Object f;
            if (!trace_json::Members(raw, {L"record_ordinal", L"raw_timestamp", L"cpu", L"cpu_field", L"logger_id",
                L"switch_ordinal", L"version", L"payload_tid"}, &f) ||
                !UInt(f[L"record_ordinal"], p.record) || !UInt(f[L"switch_ordinal"], p.ordinal) || !p.ordinal ||
                p.ordinal > count || p.record < p.ordinal || p.record > total - (count - p.ordinal) ||
                ((before || departure) ? p.record >= sample.record : p.record <= sample.record) ||
                !SignedString(f[L"raw_timestamp"], p.tick) || !UInt(f[L"cpu"], p.cpu) || (!departure && p.cpu != sample.cpu) ||
                !UInt(f[L"payload_tid"], p.tid) || !UInt(f[L"logger_id"], p.logger) ||
                !UInt(f[L"version"], p.version) || p.version < 2 || p.version > 5) { return false; }
            p.indexed = Label(f[L"cpu_field"], L"processor_index");
            if ((!p.indexed && !Label(f[L"cpu_field"], L"processor_number")) ||
                p.cpu > (p.indexed ? uint32_t{UINT16_MAX} : uint32_t{UINT8_MAX})) { return false; }
            // One switch can be the end of one run and the start of another.
            for (const auto* seen : {&incoming, &outgoing})
            {
                const auto it = seen->find(p.record);
                if (it == seen->end()) { continue; }
                const auto& old = it->second;
                if (old.tick != p.tick || old.ordinal != p.ordinal || old.cpu != p.cpu || old.indexed != p.indexed ||
                    old.logger != p.logger || old.version != p.version || ((seen == &incoming) == before && old.tid != p.tid))
                { return false; }
            }
            (before ? incoming : outgoing).emplace(p.record, p);
            return true;
        }

        bool ThreadPoint(const std::wstring& raw, PageBoundary& b, const EtlTraceSample& s)
        {
            if (!Boundary(raw, true, b) || b.record > total || b.tid != s.tid || b.logger != s.loggerId) { return false; }
            const auto& old = threadEvents.emplace(b.record, b).first->second;
            return old.pid == b.pid && old.tid == b.tid && old.tick == b.tick && old.opcode == b.opcode && old.logger == b.logger;
        }

        bool Sample(const Object& fields, EtlTraceSample& s)
        {
            Object f;
            std::wstring relation;
            Point a, b;
            if (!trace_json::Members(fields.at(L"sample_schedule"), {L"relation", L"switch_in", L"switch_out", L"conflicting_sample_record",
                L"ticks_since_switch_in", L"ticks_to_switch_out"}, &f) ||
                !trace_json::Text(f[L"relation"], &relation, 48) ||
                !Switch(f[L"switch_in"], s, true, a) || !Switch(f[L"switch_out"], s, false, b) ||
                (a.record && b.record && a.ordinal >= b.ordinal)) { return false; }
            const auto ref = [](uint32_t n) { return n ? std::to_wstring(n) : L"null"; };
            uint32_t conflict = 0;
            if (f[L"conflicting_sample_record"] != L"null" && (!UInt(f[L"conflicting_sample_record"], conflict) ||
                !a.record || !b.record || conflict <= a.record || conflict >= b.record)) { return false; }
            if (conflict) { conflictingSamples.insert(conflict); }
            auto& text = s.ReportedScheduleFields;
            text = L",\"reported_sample_schedule\":{\"relation\":" + Quote(relation) +
                L",\"conflicting_sample_record\":" + ref(conflict) +
                L",\"switch_in_record\":" + ref(a.record) + L",\"switch_out_record\":" + ref(b.record);
            if (relation != L"running_on_cpu")
            {
                static const std::set<std::wstring> gaps{L"unusable_tid", L"coverage_unqualified", L"clock_unqualified",
                    L"processor_scope_unqualified", L"no_switch_in", L"no_switch_out", L"logger_conflict",
                    L"cpu_history_conflict", L"sample_tid_conflict", L"thread_bracket_unqualified",
                    L"switch_outside_bracket", L"thread_boundary", L"thread_transition_conflict", L"sample_history_conflict"};
                if (!gaps.count(relation) || (relation == L"sample_history_conflict" && !conflict) ||
                    f[L"ticks_since_switch_in"] != L"null" || f[L"ticks_to_switch_out"] != L"null")
                { return false; }
                text += L",\"ticks_since_switch_in\":null,\"ticks_to_switch_out\":null}";
                return true;
            }

            const bool indexed = (s.flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0;
            if (!comparable || conflict || !a.record || !b.record || !s.tid || s.tid == UINT32_MAX || s.cpu >= cpus ||
                (!indexed && cpus > 64) || a.indexed != indexed || b.indexed != indexed ||
                a.logger != s.loggerId || b.logger != s.loggerId || a.tid != s.tid || b.tid != s.tid ||
                a.tick <= 0 || a.tick >= s.timestamp || s.timestamp >= b.tick) { return false; }
            const auto left = Quote(std::to_wstring(s.timestamp - a.tick));
            const auto right = Quote(std::to_wstring(b.tick - s.timestamp));
            if (f[L"ticks_since_switch_in"] != left || f[L"ticks_to_switch_out"] != right) { return false; }
            Object thread;
            uint32_t pid = 0;
            PageBoundary first, last;
            if (!trace_json::Members(fields.at(L"thread_evidence"), {L"relation", L"paired_record_pid", L"before", L"after"}, &thread) ||
                !UInt(thread[L"paired_record_pid"], pid) || !pid || pid == UINT32_MAX ||
                !ThreadPoint(thread[L"before"], first, s) || !ThreadPoint(thread[L"after"], last, s) ||
                first.pid != pid || last.pid != pid || (first.opcode != 1 && first.opcode != 3) ||
                (last.opcode != 2 && last.opcode != 4) || first.record >= a.record || last.record <= b.record ||
                first.tick >= a.tick || last.tick <= b.tick) { return false; }
            const auto kind = first.opcode == 1 && last.opcode == 2 ? L"start_end" : L"rundown_bracket";
            if (!Label(thread[L"relation"], kind)) { return false; }
            claims.push_back({a.record, b.record, s.tid, s.cpu, first.record});
            text += L",\"thread_relation\":" + Quote(kind) + L",\"thread_before_record\":" + ref(first.record) +
                L",\"thread_after_record\":" + ref(last.record) + L",\"paired_record_pid\":" + ref(pid) +
                L",\"ticks_since_switch_in\":" + left + L",\"ticks_to_switch_out\":" + right + L"}";
            return true;
        }

        bool Migration(const Object& fields, EtlTraceSample& s, bool running, const etl_profile::ResumeCode& code)
        {
            Object f;
            Point previous;
            if (!trace_json::Members(fields.at(L"sample_migration"), {L"relation", L"previous_switch_out",
                L"conflicting_sample_record", L"off_cpu_ticks", L"process_start_record", L"image_load_phase",
                L"clr_load_phase"}, &f) || !Switch(f[L"previous_switch_out"], s, false, previous, true)) { return false; }
            const auto ref = [](uint32_t n) { return n ? std::to_wstring(n) : L"null"; };
            const auto* relation = running ? L"no_previous_switch_out" : L"sample_schedule_unqualified";
            const wchar_t* image = L"unqualified";
            const wchar_t* method = L"unqualified";
            std::wstring elapsed = L"null", cpu = L"null";
            uint32_t conflict = 0, process = 0;
            if (previous.record)
            {
                if (!running) { return false; }
                auto& claim = claims.back();
                const auto& arrival = incoming.at(claim.begin);
                const auto& first = threadEvents.at(claim.threadStart);
                if (previous.record <= first.record || previous.record >= arrival.record ||
                    previous.ordinal >= arrival.ordinal || previous.tick <= 0 || previous.tick <= first.tick ||
                    previous.tick >= arrival.tick || previous.cpu >= cpus || previous.logger != arrival.logger ||
                    previous.indexed != arrival.indexed || previous.tid != s.tid) { return false; }
                claim.departure = previous.record;
                cpu = std::to_wstring(previous.cpu);
                if (f[L"conflicting_sample_record"] != L"null")
                {
                    if (!UInt(f[L"conflicting_sample_record"], conflict) || conflict <= previous.record ||
                        conflict == claim.begin || conflict == s.record || conflict >= claim.end) { return false; }
                    claim.conflict = conflict;
                    conflictingSamples.insert(conflict);
                    relation = L"thread_sample_conflict";
                }
                else
                {
                    relation = previous.cpu == s.cpu ? L"same_cpu" : L"different_cpu";
                    elapsed = Quote(std::to_wstring(arrival.tick - previous.tick));
                    process = code.processStart;
                    image = code.image.Phase(previous.record, previous.tick, arrival.record, arrival.tick);
                    method = code.method.Phase(previous.record, previous.tick, arrival.record, arrival.tick);
                }
            }
            if (!Label(f[L"relation"], relation) || f[L"off_cpu_ticks"] != elapsed ||
                f[L"process_start_record"] != ref(process) || f[L"conflicting_sample_record"] != ref(conflict) ||
                !Label(f[L"image_load_phase"], image) || !Label(f[L"clr_load_phase"], method)) { return false; }
            s.ReportedScheduleFields += L",\"reported_sample_migration\":{\"relation\":" + Quote(relation) +
                L",\"previous_switch_out_record\":" + ref(previous.record) + L",\"previous_cpu\":" + cpu +
                L",\"conflicting_sample_record\":" + ref(conflict) + L",\"off_cpu_ticks\":" + elapsed +
                L",\"process_start_record\":" + ref(process) + L",\"image_load_phase\":" + Quote(image) +
                L",\"clr_load_phase\":" + Quote(method) + L"}";
            return true;
        }

        bool ConsistentMigrations(const EtlTracePage& page, const MappingPage& mapping, const ClrPage& clr, bool pair) const
        {
            // A qualified run requires a non-reversing scheduler clock across
            // all visible samples, thread boundaries and switches, even when
            // the query returns only the first row of the page.
            std::map<uint32_t, const Point*> switches;
            for (const auto* table : {&incoming, &outgoing})
            {
                for (const auto& [record, point] : *table)
                {
                    if (clr.methods.count(record)) { return false; }
                    switches.emplace(record, &point);
                }
            }
            std::map<uint32_t, int64_t> ticks, lastCpuTick;
            uint32_t lastRecord = 0, lastOrdinal = 0;
            for (const auto& [record, point] : switches)
            {
                if (point->ordinal - lastOrdinal > record - lastRecord) { return false; }
                lastRecord = record;
                lastOrdinal = point->ordinal;
                if (claims.empty()) { continue; }
                auto [it, inserted] = lastCpuTick.emplace(point->cpu, point->tick);
                if (!inserted && it->second >= point->tick) { return false; }
                it->second = point->tick;
                ticks.emplace(record, point->tick);
            }
            if (claims.empty()) { return true; }
            for (const auto& row : page.Rows) { ticks.emplace(row.record, row.timestamp); }
            for (const auto& [record, e] : threadEvents) { ticks.emplace(record, e.tick); }
            for (const auto& [record, e] : mapping.threads) { ticks.emplace(record, e.tick); }
            if (!std::is_sorted(ticks.begin(), ticks.end(),
                [](const auto& a, const auto& b) { return a.second < b.second; })) { return false; }

            // Multiple samples in a single run must describe the same resumption.
            std::map<uint32_t, std::pair<uint32_t, uint32_t>> byArrival;
            for (const auto& c : claims)
            {
                const auto value = std::make_pair(c.departure, c.conflict);
                if (byArrival.emplace(c.begin, value).first->second != value) { return false; }
                if (!c.departure) { continue; }
                if (c.conflict && (switches.count(c.conflict) || threadEvents.count(c.conflict) ||
                    mapping.threads.count(c.conflict) || mapping.processes.count(c.conflict) ||
                    mapping.images.count(c.conflict) || clr.methods.count(c.conflict)))
                { return false; }
                for (const auto* table : {&incoming, &outgoing})
                {
                    for (auto it = table->upper_bound(c.departure); it != table->end() && it->first < c.begin; ++it)
                    {
                        if (it->second.tid == c.tid) { return false; }
                    }
                }
                for (auto it = threadEvents.upper_bound(c.threadStart); it != threadEvents.end() && it->first < c.end; ++it)
                {
                    if (it->second.tid == c.tid) { return false; }
                }
                bool present = false;
                for (const auto& row : page.Rows)
                {
                    const bool contrary = row.tid == c.tid && c.departure < row.record && row.record < c.end &&
                        (row.record < c.begin || row.cpu != c.cpu);
                    if (contrary && (!c.conflict || row.record < c.conflict)) { return false; }
                    if (row.record == c.conflict)
                    {
                        if (!contrary) { return false; }
                        present = true;
                    }
                }
                if (!pair && c.conflict && !present && page.Rows.front().record <= c.conflict && c.conflict <= page.Rows.back().record)
                { return false; }
            }
            return true;
        }

        bool Consistent(const EtlTracePage& page) const
        {
            if (threadEvents.size() > boundaries || (!claims.empty() && page.ReversedTicks)) { return false; }
            std::map<uint32_t, uint32_t> ordinals;
            for (const auto* events : {&incoming, &outgoing})
            {
                for (const auto& [record, e] : *events)
                {
                    if (threadEvents.count(record)) { return false; }
                    ordinals.emplace(record, e.ordinal);
                    for (const auto& c : claims)
                    {
                        if (c.begin < record && record < c.end && (e.cpu == c.cpu || e.tid == c.tid)) { return false; }
                    }
                }
            }
            uint32_t previous = 0;
            for (const auto& entry : ordinals)
            {
                if (entry.second <= previous) { return false; }
                previous = entry.second;
            }
            for (const auto& row : page.Rows)
            {
                if (ordinals.count(row.record) || threadEvents.count(row.record)) { return false; }
                for (const auto& c : claims)
                {
                    if (c.begin < row.record && row.record < c.end && row.cpu == c.cpu && row.tid != c.tid &&
                        incoming.at(c.begin).tick < row.timestamp && row.timestamp < outgoing.at(c.end).tick) { return false; }
                }
            }
            return true;
        }
    };

    bool SampleRow(const std::wstring& raw, const EvidenceTables& evidence, etl_profile::Sample& s, Object& r)
    {
        if (!trace_json::ReadObject(raw, &r) || !trace_json::HasFields(r, {L"sample_ordinal", L"record_ordinal", L"raw_timestamp",
            L"cpu", L"cpu_field", L"instruction_pointer", L"sampled_thread_id", L"count_field", L"reserved_field", L"pointer_bytes",
            L"header_thread_id", L"header_process_id", L"header_flags", L"logger_id", L"event_keyword", L"event_level",
            L"event_channel", L"event_task", L"extended_data_items", L"stack_extension_items"}, {L"thread_evidence", L"image_evidence",
            L"process_evidence", L"image_process_evidence", L"reference_evidence", L"build_evidence", L"capture_setting_evidence", L"clr_evidence",
            L"sample_schedule", L"sample_migration", L"clr_history"}) ||
            !evidence.Row(r) || !UInt(r.at(L"sample_ordinal"), s.ordinal) || !UInt(r.at(L"record_ordinal"), s.record) ||
            !SignedString(r.at(L"raw_timestamp"), s.timestamp) || !UInt(r.at(L"cpu"), s.cpu) ||
            !HexString(r.at(L"instruction_pointer"), s.ip) || !UInt(r.at(L"sampled_thread_id"), s.tid) ||
            !UInt(r.at(L"count_field"), s.count) || !UInt(r.at(L"reserved_field"), s.reserved) ||
            !UInt(r.at(L"pointer_bytes"), s.width) || !UInt(r.at(L"header_thread_id"), s.headerTid) ||
            !UInt(r.at(L"header_process_id"), s.headerPid) || !UInt(r.at(L"header_flags"), s.flags) ||
            !UInt(r.at(L"logger_id"), s.loggerId) || !HexString(r.at(L"event_keyword"), s.keyword) ||
            !UInt(r.at(L"event_level"), s.level) || !UInt(r.at(L"event_channel"), s.channel) || !UInt(r.at(L"event_task"), s.task) ||
            !UInt(r.at(L"extended_data_items"), s.extendedItems) || !UInt(r.at(L"stack_extension_items"), s.stackItems))
        { return false; }
        EVENT_HEADER h{};
        h.EventDescriptor.Version = 2;
        h.Flags = s.flags;
        const bool indexed = (s.flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0;
        return s.width && s.width == etl_profile::ClassicPointerWidth(h, 2) && (s.width == 8 || s.ip <= UINT32_MAX) &&
            s.stackItems <= s.extendedItems && s.cpu <= (indexed ? uint32_t{UINT16_MAX} : uint32_t{UINT8_MAX}) &&
            Label(r.at(L"cpu_field"), indexed ? L"processor_index" : L"processor_number");
    }

    // A sparse selection omits samples on both sides and between the two
    // rows. Each gap needs room for all cited events and omitted samples.
    bool PairSlots(const EtlTracePage& page, const MappingPage& mapping, const ClrPage& clr, const SchedulePage& schedule)
    {
        std::set<uint32_t> other;
        const auto collect = [&](const auto& events) {
            for (const auto& entry : events) { other.insert(entry.first); }
        };
        collect(mapping.threads);
        collect(mapping.processes);
        collect(mapping.images);
        collect(clr.methods);
        collect(schedule.incoming);
        collect(schedule.outgoing);
        collect(schedule.threadEvents);
        const auto& conflicts = schedule.conflictingSamples;
        for (const auto record : conflicts) { if (other.count(record)) { return false; } }

        uint32_t record = 0, ordinal = 0;
        const auto fits = [&](uint32_t next, uint32_t sample) {
            const auto count = [&](const auto& set) {
                return static_cast<size_t>(std::distance(set.upper_bound(record), set.lower_bound(next)));
            };
            const auto skipped = sample - ordinal - 1;
            return count(conflicts) <= skipped && count(other) + skipped <= next - record - 1;
        };
        for (const auto& row : page.Rows)
        {
            if (other.count(row.record) || !fits(row.record, row.ordinal)) { return false; }
            record = row.record;
            ordinal = row.ordinal;
        }
        return fits(page.RecordsSeen + 1, page.Decoded + 1);
    }

    std::wstring N(uint64_t n) { return Quote(std::to_wstring(n)); }
}

bool ParseEtlTracePage(const Object& root, unsigned version, EtlTracePage& p, const std::atomic<bool>* cancellation)
{
    if (!trace_json::HasFields(root, {L"schema", L"status", L"source_sha256", L"source_bytes", L"provider_guid",
        L"event_id", L"opcode", L"version", L"clock", L"log_header", L"qualification", L"records_seen", L"decoded_samples",
        L"buffers_processed", L"buffer_comparison", L"loss_marker_records", L"unsupported_profile_records", L"after",
        L"next_after", L"samples"}, {L"thread_source", L"image_source", L"process_source", L"reference_image", L"build_source",
        L"capture_settings", L"reference_build", L"image_records", L"process_records", L"build_records", L"clr_source", L"clr_records",
        L"sample_switch_source", L"clr_sample_pair"})) { return false; }
    const EvidenceTables tables{root.count(L"thread_source") != 0, root.count(L"image_source") != 0,
        root.count(L"process_source") != 0, root.count(L"reference_image") != 0, root.count(L"build_source") != 0,
        root.count(L"capture_settings") != 0, root.count(L"clr_source") != 0, root.count(L"sample_switch_source") != 0,
        version >= 10, version >= 11, version == 12};
    p.Schema = L"kn.etl_profile.v" + std::to_wstring(version);
    p.Partial = Label(root.at(L"status"), L"partial");
    bool comparableCoverage = false;
    if ((!p.Partial && !Label(root.at(L"status"), L"read")) || !Label(root.at(L"schema"), p.Schema.c_str()) || !tables.Valid(root, version) ||
        !Label(root.at(L"provider_guid"), L"ce1dbfb4-137e-4da6-87b0-3f59aa102cbc") ||
        root.at(L"event_id") != L"0" || root.at(L"opcode") != L"46" || root.at(L"version") != L"2" ||
        !trace_json::Text(root.at(L"source_sha256"), &p.EtlSha256, 64) || p.EtlSha256.size() != 64 ||
        p.EtlSha256.find_first_not_of(L"0123456789abcdef") != std::wstring::npos ||
        !UInt(root.at(L"source_bytes"), p.EtlBytes) || !p.EtlBytes || p.EtlBytes > etl_profile::MaxFileBytes ||
        !UInt(root.at(L"records_seen"), p.RecordsSeen) || p.RecordsSeen > etl_profile::MaxEventRecords ||
        !UInt(root.at(L"decoded_samples"), p.Decoded) || !UInt(root.at(L"unsupported_profile_records"), p.Unsupported) ||
        !UInt(root.at(L"loss_marker_records"), p.LossMarkers) || uint64_t{p.Decoded} + p.Unsupported + p.LossMarkers > p.RecordsSeen ||
        (tables.pair ? root.at(L"after") != L"null" : !UInt(root.at(L"after"), p.After)) ||
        p.After > etl_profile::MaxEventRecords || (!p.Partial && p.After > p.Decoded) ||
        !UInt(root.at(L"buffers_processed"), p.BuffersProcessed) || !ClockAndBuffers(root, p, comparableCoverage) ||
        !DeclaredScope(root.at(L"qualification"))) { return false; }
    MappingPage mapping;
    if (tables.process && !mapping.Read(root, tables, p, comparableCoverage)) { return false; }
    ClrPage clr;
    if (tables.clr && !clr.Read(root, p, comparableCoverage, tables.history)) { return false; }
    SchedulePage schedule;
    if (tables.schedule && !schedule.Read(root, p, comparableCoverage)) { return false; }
    std::vector<std::wstring> rows;
    std::array<etl_profile::ClrSamplePoint, 2> pairPoints{};
    if (!trace_json::Array(root.at(L"samples"), etl_profile::MaxPageRows, &rows) ||
        (tables.pair && rows.size() != pairPoints.size())) { return false; }
    for (const auto& raw : rows)
    {
        if (cancellation && cancellation->load()) { return false; }
        EtlTraceSample s{};
        Object fields;
        if (!SampleRow(raw, tables, s, fields) || !s.ordinal || s.ordinal > p.Decoded ||
            (!tables.pair && s.ordinal != p.After + p.Rows.size() + 1) ||
            s.record < s.ordinal || s.record > p.RecordsSeen - (p.Decoded - s.ordinal)) { return false; }
        Generation gen;
        if (tables.process && (!mapping.Process(fields, s, gen) || (tables.image && !mapping.Image(fields, s, gen)))) { return false; }
        if (tables.clr && !clr.Sample(fields, s, gen)) { return false; }
        auto* point = tables.pair ? &pairPoints[p.Rows.size()] : nullptr;
        if (tables.history && !clr.History(fields.at(L"clr_history"), s, gen, point)) { return false; }
        const auto before = schedule.claims.size();
        if (tables.schedule && !schedule.Sample(fields, s)) { return false; }
        if (tables.migration)
        {
            etl_profile::ResumeCode code{};
            if (gen.first)
            {
                code.processStart = gen.first->record;
                const auto& claim = mapping.claims.back();
                if (point)
                {
                    point->threadStart = claim.threadStart;
                    point->threadEnd = claim.threadEnd;
                    point->scheduled = schedule.claims.size() != before;
                }
                if (claim.imageStart)
                {
                    code.image = {claim.imageStart->record, claim.imageStart->tick,
                        claim.imageStart->opcode != 10 || claim.imageEnd->opcode != 2};
                }
            }
            if (!clr.claims.empty() && clr.claims.back().sampleRecord == s.record)
            {
                const auto& load = *clr.claims.back().load;
                code.method = {load.record, load.tick};
            }
            if (!schedule.Migration(fields, s, schedule.claims.size() != before, code)) { return false; }
        }
        if (!p.Rows.empty())
        {
            if (p.Rows.back().record >= s.record || p.Rows.back().ordinal >= s.ordinal) { return false; }
            p.ReversedTicks |= p.Rows.back().timestamp > s.timestamp;
        }
        p.Rows.push_back(s);
    }
    if (!clr.Consistent() || (p.ReversedTicks && !clr.claims.empty())) { return false; }
    if (tables.schedule && !schedule.Consistent(p)) { return false; }
    if (tables.migration && !schedule.ConsistentMigrations(p, mapping, clr, tables.pair)) { return false; }
    if (tables.process)
    {
        if (tables.history && !clr.claims.empty())
        {
            // Mirror the CLR source clock, which includes profile and
            // process/thread records. Image times have a separate scope.
            auto ticks = mapping.ticks;
            for (const auto& [record, e] : clr.methods) { ticks.emplace(record, e.tick); }
            if (!std::is_sorted(ticks.begin(), ticks.end(),
                [](const auto& a, const auto& b) { return a.second < b.second; })) { return false; }
        }
        if (!mapping.Consistent()) { return false; }
        for (const auto& [record, point] : mapping.ticks)
        {
            if (clr.methods.count(record) || schedule.incoming.count(record) || schedule.outgoing.count(record)) { return false; }
        }
        for (const auto& [record, point] : mapping.images)
        {
            if (clr.methods.count(record) || schedule.incoming.count(record) || schedule.outgoing.count(record)) { return false; }
        }
    }
    if (tables.pair)
    {
        if (root.at(L"next_after") != L"null" || !PairSlots(p, mapping, clr, schedule)) { return false; }
        p.ReportedClrPair = etl_profile::ClrSamplePairJson(p.Rows[0], p.Rows[1], pairPoints[0], pairPoints[1],
            p.Partial, p.ClockKind == L"qpc" && p.TicksPerSecond.has_value());
        Object actual, expected;
        return trace_json::ReadObject(root.at(L"clr_sample_pair"), &actual) &&
            trace_json::ReadObject(p.ReportedClrPair, &expected) && actual == expected;
    }
    const auto end = p.After + static_cast<uint32_t>(p.Rows.size());
    if (end < p.Decoded)
    {
        uint32_t next = 0;
        if (p.Rows.empty() || !UInt(root.at(L"next_after"), next) || next != end) { return false; }
        p.NextAfter = next;
    }
    else if (root.at(L"next_after") != L"null") { return false; }
    return true;
}

std::wstring EtlTraceQueryFields(const EtlTracePage& p, size_t offset, size_t end, const std::wstring& cursor)
{
    std::wstring out = L",\"source\":{\"kind\":\"cpu_sample\",\"provider_guid\":\"ce1dbfb4-137e-4da6-87b0-3f59aa102cbc\","
        L"\"event_id\":0,\"opcode\":46,\"version\":2,\"native_schema\":" + Quote(p.Schema) +
        L",\"reported_etl_sha256\":" + Quote(p.EtlSha256) + L",\"reported_etl_bytes\":" + N(p.EtlBytes) +
        L",\"etl_reopened\":false,\"producer_authenticity\":\"unverified\",\"capture_privilege\":null,"
        L"\"capture_enable_flags\":null,\"stack_capture_policy\":null,\"target_id\":null,\"boot_id\":null,\"vm_id\":null,"
        L"\"vtl\":null,\"architecture\":null,"
        L"\"clock_alignment\":\"not_established\",\"clock_domain\":" + Quote(p.ClockKind) +
        L",\"ticks_per_second\":" + (p.TicksPerSecond ? N(*p.TicksPerSecond) : L"null") +
        L",\"first_tick\":null,\"last_tick\":null,\"clock\":" + p.ClockJson + L",\"log_header\":" + p.LogHeaderJson + L"}" +
        L",\"records_lost\":null,\"sequence_gaps\":null,\"loss_intervals\":null,\"address_spaces\":[],\"code_versions\":[]" +
        L",\"source_page\":{\"status\":" + Quote(p.Partial ? L"partial" : L"read") +
        L",\"source_after\":" + (p.ReportedClrPair.empty() ? std::to_wstring(p.After) : L"null") +
        L",\"source_next_after\":" + (p.NextAfter ? std::to_wstring(*p.NextAfter) : L"null") +
        L",\"records_seen\":" + std::to_wstring(p.RecordsSeen) + L",\"decoded_samples\":" + std::to_wstring(p.Decoded) +
        L",\"unsupported_profile_records\":" + std::to_wstring(p.Unsupported) + L",\"buffers_processed\":" + std::to_wstring(p.BuffersProcessed) +
        L",\"buffer_comparison\":" + Quote(p.BufferComparison) + L",\"loss_marker_records\":" + std::to_wstring(p.LossMarkers) +
        L",\"page_clock_reversed\":" + (p.ReversedTicks ? L"true}" : L"false}") +
        (p.ReportedClrPair.empty() ? L"" : L",\"reported_clr_sample_pair\":" + p.ReportedClrPair) +
        L",\"samples_total\":" + std::to_wstring(p.Rows.size()) + L",\"offset\":" + std::to_wstring(offset) +
        L",\"next_cursor\":" + Quote(cursor) + L",\"query_complete\":" + (end == p.Rows.size() ? L"true" : L"false") + L",\"samples\":[";
    for (size_t i = offset; i < end; ++i)
    {
        const auto& s = p.Rows[i];
        if (i != offset) { out += L','; }
        out += L"{\"sequence\":" + N(s.ordinal) + L",\"record_ordinal\":" + std::to_wstring(s.record) +
            L",\"tick\":" + Quote(std::to_wstring(s.timestamp)) + L",\"cpu\":" + N(s.cpu) +
            L",\"tid\":" + N(s.tid) + L",\"ip\":" + N(s.ip) + L",\"space\":null,\"thread_create_time\":null,\"code_version\":null" +
            L",\"logger_id\":" + std::to_wstring(s.loggerId) + L",\"pointer_bytes\":" + std::to_wstring(s.width) +
            L",\"count_field\":" + std::to_wstring(s.count) + L",\"reserved_field\":" + std::to_wstring(s.reserved) +
            L",\"cpu_field\":" + Quote(s.flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX ? L"processor_index" : L"processor_number") +
            L",\"header_flags\":" + std::to_wstring(s.flags) + L",\"header_thread_id\":" + std::to_wstring(s.headerTid) +
            L",\"header_process_id\":" + std::to_wstring(s.headerPid) + L",\"event_keyword_decimal\":" + N(s.keyword) +
            L",\"event_level\":" + std::to_wstring(s.level) + L",\"event_channel\":" + std::to_wstring(s.channel) +
            L",\"event_task\":" + std::to_wstring(s.task) + L",\"extended_data_items\":" + std::to_wstring(s.extendedItems) +
            L",\"stack_extension_items\":" + std::to_wstring(s.stackItems) + s.ReportedMappingFields + s.ReportedClrFields + s.ReportedScheduleFields +
            L",\"reported_level\":\"X2\",\"qualified_reported_level\":\"unqualified\",\"verified_level\":\"unqualified\","
            L"\"qualification\":\"reported_sample_without_authenticated_context\",\"loss_interval_overlap\":null}";
    }
    return out + L"],\"live_backend_opened\":false,\"raw_decoder_used\":false}";
}
