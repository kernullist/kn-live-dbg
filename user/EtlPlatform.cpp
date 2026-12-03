#include "EtlPlatform.h"
#include "ContentHash.h"
#include "CodeIntegrityState.h"
#include "SavedEtlCapability.h"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <stdexcept>

namespace etl_platform
{
    namespace
    {
        constexpr GUID TraceHeader = {0x68fdd900, 0x4a3e, 0x11d1, {0x84,0xf4,0x00,0x00,0xf8,0x04,0x64,0xe3}};
        constexpr GUID SystemConfig = {0x01853a65, 0x418f, 0x4f36, {0xae,0xfc,0xdc,0x0f,0x1d,0x2f,0xd2,0x35}};
        constexpr ULONG MaxRows = 8192, MaxProcessors = 256;
        constexpr USHORT PointerFlags = EVENT_HEADER_FLAG_32_BIT_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER;
        using mcpjson::Quote;

        template<class T>
        T Read(const BYTE* data, size_t offset)
        {
            T value;
            std::memcpy(&value, data + offset, sizeof(value));
            return value;
        }

        const wchar_t* Boolean(bool value) { return value ? L"true" : L"false"; }

        std::wstring VendorIdentifier(const BYTE* processor)
        {
            // The v2 producer writes the vendor after the 64-WCHAR name and 128-WCHAR identifier.
            // Windows TDH labels the start of the preceding identifier as VendorIdentifier.
            constexpr size_t offset = 3 * sizeof(ULONG) + (64 + 128) * sizeof(WCHAR);
            WCHAR field[16];
            static_assert(offset + sizeof(field) == 428);
            std::memcpy(field, processor + offset, sizeof(field));
            const auto count = wcsnlen_s(field, _countof(field));
            if (!count || count == _countof(field)) { return {}; }
            const std::wstring id(field, count);
            if (id.find_first_not_of(L' ') == std::wstring::npos || mcpjson::SanitizeUtf16(id) != id ||
                std::any_of(id.begin(), id.end(), [](WCHAR c) { return c < 0x20 || (c >= 0x7f && c <= 0x9f); }))
            { return {}; }
            return Quote(id);
        }

        const wchar_t* Architecture(USHORT code)
        {
            switch (code)
            {
            case PROCESSOR_ARCHITECTURE_INTEL: return L"x86";
            case PROCESSOR_ARCHITECTURE_AMD64: return L"amd64";
            case PROCESSOR_ARCHITECTURE_ARM: return L"arm";
            case PROCESSOR_ARCHITECTURE_ARM64: return L"arm64";
            case PROCESSOR_ARCHITECTURE_IA64: return L"ia64";
            default: return L"unrecognized";
            }
        }

        Row Witness(const EVENT_RECORD& e, ULONG ordinal)
        {
            const auto& h = e.EventHeader;
            Row row;
            row.ordinal = ordinal;
            row.logger = e.BufferContext.LoggerId;
            row.flags = h.Flags;
            row.bytes = e.UserDataLength;
            row.id = h.EventDescriptor.Id;
            row.opcode = h.EventDescriptor.Opcode;
            row.version = h.EventDescriptor.Version;
            row.traceHeader = IsEqualGUID(h.ProviderId, TraceHeader);
            if (!e.UserData && row.bytes) { return row; }
            ContentHash hash;
            if (row.bytes && !hash.Add(static_cast<const BYTE*>(e.UserData), row.bytes))
            { throw std::runtime_error("platform evidence hash"); }
            row.digest = hash.Finish();
            if (row.digest.empty()) { throw std::runtime_error("platform evidence hash"); }
            return row;
        }

        std::wstring HeaderFields(ULONG major, ULONG minor, ULONG build, ULONG width, ULONG cpus)
        {
            return L"{\"major\":" + std::to_wstring(major) + L",\"minor\":" + std::to_wstring(minor) +
                L",\"build\":" + std::to_wstring(build) + L",\"servicing_revision\":null,\"pointer_bytes\":" +
                std::to_wstring(width) + L",\"processor_count\":" + std::to_wstring(cpus) + L"}";
        }

        std::wstring OriginalHeader(const BYTE* p, size_t size, unsigned width)
        {
            // The fields through PointerSize precede both producer-sized string pointers.
            static_assert(offsetof(TRACE_LOGFILE_HEADER32, PointerSize) == offsetof(TRACE_LOGFILE_HEADER64, PointerSize));
            if (!p || !width || size < (width == 8 ? sizeof(TRACE_LOGFILE_HEADER64) : sizeof(TRACE_LOGFILE_HEADER32)))
            { return {}; }
            const ULONG version = Read<ULONG>(p, offsetof(TRACE_LOGFILE_HEADER32, Version));
            const ULONG build = Read<ULONG>(p, offsetof(TRACE_LOGFILE_HEADER32, ProviderVersion));
            const ULONG cpus = Read<ULONG>(p, offsetof(TRACE_LOGFILE_HEADER32, NumberOfProcessors));
            if (!(version & 255) || !build || !cpus || Read<ULONG>(p, offsetof(TRACE_LOGFILE_HEADER32, PointerSize)) != width)
            { return {}; }
            return HeaderFields(version & 255, (version >> 8) & 255, build, width, cpus);
        }

        std::wstring CpuFields(const BYTE* p, size_t size, unsigned width, USHORT& architecture)
        {
            // SystemConfig_V3_CPU has two fixed UTF-16 arrays and two producer-sized pointers.
            const size_t archOffset = 5 * sizeof(ULONG) + (256 + 134) * sizeof(WCHAR) + 2 * width;
            if (!p || !width || size != archOffset + 12 || p[archOffset + 6] > 1 || p[archOffset + 7] > 1)
            { return {}; }
            const auto arch = Read<USHORT>(p, archOffset);
            architecture = arch;
            return L"{\"architecture\":" + Quote(Architecture(arch)) + L",\"architecture_code\":" + std::to_wstring(arch) +
                L",\"processor_count\":" + std::to_wstring(Read<ULONG>(p, 4)) +
                L",\"processor_level\":" + std::to_wstring(Read<USHORT>(p, archOffset + 2)) +
                L",\"processor_revision\":" + std::to_wstring(Read<USHORT>(p, archOffset + 4)) +
                L",\"page_size_bytes\":" + std::to_wstring(Read<ULONG>(p, 12)) +
                L",\"pae_enabled\":" + Boolean(p[archOffset + 6] != 0) +
                L",\"nx_enabled\":" + Boolean(p[archOffset + 7] != 0) + L"}";
        }

        std::wstring ReaderJson()
        {
            using Wow64Query = BOOL (WINAPI*)(HANDLE, USHORT*, USHORT*);
            const auto kernel = GetModuleHandleW(L"kernel32.dll");
            const auto machineQuery = kernel ? reinterpret_cast<Wow64Query>(GetProcAddress(kernel, "IsWow64Process2")) : nullptr;
            USHORT process = 0, native = 0;
            const bool machineKnown = machineQuery && machineQuery(GetCurrentProcess(), &process, &native);
            const wchar_t* architecture = L"unrecognized";
            switch (native)
            {
            case IMAGE_FILE_MACHINE_I386: architecture = L"x86"; break;
            case IMAGE_FILE_MACHINE_AMD64: architecture = L"amd64"; break;
            case IMAGE_FILE_MACHINE_ARMNT: architecture = L"arm"; break;
            case IMAGE_FILE_MACHINE_ARM64: architecture = L"arm64"; break;
            case IMAGE_FILE_MACHINE_IA64: architecture = L"ia64"; break;
            }
            RTL_OSVERSIONINFOW os{};
            os.dwOSVersionInfoSize = sizeof(os);
            using GetVersion = NTSTATUS (NTAPI*)(PRTL_OSVERSIONINFOW);
            const auto module = GetModuleHandleW(L"ntdll.dll");
            const auto get = module ? reinterpret_cast<GetVersion>(GetProcAddress(module, "RtlGetVersion")) : nullptr;
            const bool known = get && get(&os) == 0;
            constexpr auto key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
            wchar_t registryBuild[16]{};
            DWORD size = sizeof(registryBuild), revision = 0, revisionBytes = sizeof(revision);
            const bool haveRevision = known && RegGetValueW(HKEY_LOCAL_MACHINE, key, L"CurrentBuildNumber",
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, registryBuild, &size) == ERROR_SUCCESS &&
                std::to_wstring(os.dwBuildNumber) == registryBuild && RegGetValueW(HKEY_LOCAL_MACHINE, key, L"UBR",
                    RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &revision, &revisionBytes) == ERROR_SUCCESS &&
                revisionBytes == sizeof(revision);
            return L"{\"os_version_source\":\"RtlGetVersion\",\"major\":" + (known ? std::to_wstring(os.dwMajorVersion) : L"null") +
                L",\"minor\":" + (known ? std::to_wstring(os.dwMinorVersion) : L"null") +
                L",\"build\":" + (known ? std::to_wstring(os.dwBuildNumber) : L"null") +
                L",\"servicing_revision\":" + (haveRevision ? std::to_wstring(revision) : L"null") +
                L",\"revision_source\":\"CurrentVersion.UBR\",\"architecture\":" + (machineKnown ? Quote(architecture) : L"null") +
                L",\"native_machine\":" + (machineKnown ? std::to_wstring(native) : L"null") +
                L",\"architecture_source\":\"IsWow64Process2\"}";
        }
    }

    std::wstring ImageRecordWitness::Json() const
    {
        if (!record) { return L"null"; }
        return L"{\"record\":" + std::to_wstring(record) + L",\"logger_id\":" + std::to_wstring(logger) +
            L",\"opcode\":" + std::to_wstring(opcode) + L",\"version\":" + std::to_wstring(version) +
            L",\"payload_bytes\":" + std::to_wstring(bytes) + L",\"payload_sha256\":" + mcpjson::Quote(digest) + L"}";
    }

    ImageRecordWitness ImageRecordWitness::Capture(const EVENT_RECORD& e, ULONG ordinal)
    {
        ContentHash hash;
        if (!hash.Add(static_cast<const BYTE*>(e.UserData), e.UserDataLength)) { throw std::runtime_error("image record hash"); }
        ImageRecordWitness row{ordinal, e.UserDataLength, e.BufferContext.LoggerId, e.EventHeader.EventDescriptor.Opcode,
            e.EventHeader.EventDescriptor.Version, hash.Finish()};
        if (row.digest.empty()) { throw std::runtime_error("image record hash"); }
        return row;
    }

    std::wstring Row::Json() const
    {
        if (!ordinal) { return L"null"; }
        return L"{\"record\":" + std::to_wstring(ordinal) + L",\"provider_guid\":" +
            Quote(traceHeader ? L"68fdd900-4a3e-11d1-84f4-0000f80464e3" : L"01853a65-418f-4f36-aefc-dc0f1d2fd235") +
            L",\"event_id\":" + std::to_wstring(id) + L",\"opcode\":" + std::to_wstring(opcode) +
            L",\"version\":" + std::to_wstring(version) + L",\"header_flags\":" + std::to_wstring(flags) +
            L",\"logger_id\":" + std::to_wstring(logger) + L",\"payload_bytes\":" + std::to_wstring(bytes) +
            L",\"payload_sha256\":" + (digest.empty() ? L"null" : Quote(digest)) + L"}";
    }

    void Facts::Observe(const EVENT_RECORD& event, ULONG ordinal, const std::wstring& fields, bool matchWidth)
    {
        if (fields.empty())
        {
            ++unsupported;
            if (!issue.ordinal) { issue = Witness(event, ordinal); }
            return;
        }
        if (!decoded)
        {
            first = Witness(event, ordinal);
            values = fields;
        }
        else if (first.logger != event.BufferContext.LoggerId || fields != values ||
            (matchWidth && ((first.flags ^ event.EventHeader.Flags) & PointerFlags)))
        {
            ++conflicting;
            if (!issue.ordinal) { issue = Witness(event, ordinal); }
        }
        ++decoded;
    }

    std::wstring Facts::Json(bool attributable) const
    {
        const auto state = conflicting ? L"conflicting_records" : unsupported ? L"unsupported_layout" :
            !decoded ? L"not_observed" : !attributable ? L"unattributed" : L"observed";
        return L"{\"status\":" + Quote(state) + L",\"decoded\":" + std::to_wstring(decoded) +
            L",\"unsupported\":" + std::to_wstring(unsupported) + L",\"conflicting\":" + std::to_wstring(conflicting) +
            L",\"first_decoded\":" + first.Json() + L",\"first_issue\":" + issue.Json() +
            L",\"values\":" + (Consistent() && attributable ? values : L"null") + L"}";
    }

    void BootTrace::Header(const EVENT_RECORD& e, ULONG ordinal)
    {
        const auto version = e.EventHeader.EventDescriptor.Version;
        const auto width = etl_profile::ClassicPointerWidth(e.EventHeader, version);
        const auto p = static_cast<const BYTE*>(e.UserData);
        auto fields = version == 0 || version == 2 ? OriginalHeader(p, e.UserDataLength, width) : std::wstring{};
        if (headers.decoded && !headers.issue.ordinal) { headers.issue = Witness(e, ordinal); }
        if (!fields.empty())
        {
            const auto boot = Read<uint64_t>(p, width == 8 ? offsetof(TRACE_LOGFILE_HEADER64, BootTime) : offsetof(TRACE_LOGFILE_HEADER32, BootTime));
            const auto start = Read<uint64_t>(p, width == 8 ? offsetof(TRACE_LOGFILE_HEADER64, StartTime) : offsetof(TRACE_LOGFILE_HEADER32, StartTime));
            if (!boot || boot > start || start > INT64_MAX) { fields.clear(); }
            else if (!headers.decoded)
            {
                bootTime = boot;
                traceStart = start;
                traceEnd = Read<uint64_t>(p, offsetof(TRACE_LOGFILE_HEADER32, EndTime));
                static_assert(offsetof(TRACE_LOGFILE_HEADER32, EndTime) == offsetof(TRACE_LOGFILE_HEADER64, EndTime));
            }
        }
        headers.Observe(e, ordinal, fields);
    }

    void BootTrace::Computer(const EVENT_RECORD& e, ULONG ordinal, bool layoutQualified)
    {
        std::wstring name;
        if (layoutQualified)
        {
            // The v3 field is an inline array of 256 WCHARs, even for a 32-bit producer.
            wchar_t computer[256];
            std::memcpy(computer, static_cast<const BYTE*>(e.UserData) + 5 * sizeof(ULONG), sizeof(computer));
            const auto length = wcsnlen_s(computer, 256);
            if (length && length < 256) { name.assign(computer, length); }
        }
        if (!name.empty() && computers.decoded &&
            CompareStringOrdinal(name.c_str(), -1, computers.values.c_str(), -1, TRUE) == CSTR_EQUAL)
        { name = computers.values; }
        if (!name.empty() && computers.decoded && !computerWidthIssue.ordinal &&
            ((computers.first.flags ^ e.EventHeader.Flags) & PointerFlags)) { computerWidthIssue = Witness(e, ordinal); }
        computers.Observe(e, ordinal, name);
    }

    bool BootTrace::HeaderMatches(const TRACE_LOGFILE_HEADER& api) const
    {
        return headers.Consistent() && headers.decoded == 1 &&
            headers.values == HeaderFields(api.VersionDetail.MajorVersion, api.VersionDetail.MinorVersion,
                api.ProviderVersion, api.PointerSize, api.NumberOfProcessors) &&
            api.BootTime.QuadPart > 0 && api.StartTime.QuadPart > 0 &&
            bootTime == static_cast<uint64_t>(api.BootTime.QuadPart) && traceStart == static_cast<uint64_t>(api.StartTime.QuadPart);
    }

    std::wstring BootTrace::Compare(const BootEvent& event, const TRACE_LOGFILE_HEADER& api, bool covered,
        bool cpuConsistent, bool& bound) const
    {
        const bool headerOk = HeaderMatches(api);
        const bool computerOk = headerOk && cpuConsistent && computers.Consistent() &&
            computers.first.logger == headers.first.logger;
        const auto observed = event.values ? &*event.values : nullptr;
        const bool sameBuild = headerOk && observed && observed->major == api.VersionDetail.MajorVersion &&
            observed->minor == api.VersionDetail.MinorVersion && observed->build == api.ProviderVersion;
        const bool sameStart = headerOk && observed && bootTime == observed->start;
        const bool sameComputer = computerOk && observed &&
            CompareStringOrdinal(computers.values.c_str(), -1, observed->computer.c_str(), -1, TRUE) == CSTR_EQUAL;
        bound = event.pinnedAndStable && covered && sameBuild && sameStart && sameComputer;
        const auto status = !observed ? event.status : !headerOk ? L"etl_boot_header_unqualified" :
            !sameBuild ? L"recorded_build_mismatch" : !sameStart ? L"recorded_boot_time_mismatch" :
            !computerOk ? L"etl_computer_unqualified" : !sameComputer ? L"recorded_computer_mismatch" :
            !covered ? L"etl_coverage_incomplete" : L"matched_recorded_host_boot_and_build";
        const auto eventFields = observed ?
            L"{\"provider_guid\":\"a68ca8b7-004f-d7b6-a698-07e2de0f1f5d\",\"channel\":\"System\",\"event_id\":12,\"version\":0,\"major\":" +
            std::to_wstring(observed->major) + L",\"minor\":" + std::to_wstring(observed->minor) +
            L",\"build\":" + std::to_wstring(observed->build) + L",\"qfe\":" + std::to_wstring(observed->revision) + L"}" : L"null";
        // Computer names are comparison inputs. Only the result and references to the original rows leave this function.
        return L"{\"schema\":\"kn.etl_boot_revision.v1\",\"status\":" + Quote(status) +
            L",\"expected_evtx_sha256\":" + Quote(event.expected) + L",\"evtx_sha256\":" +
            (event.digest.empty() ? L"null" : Quote(event.digest)) + L",\"evtx_bytes\":" +
            (event.digest.empty() ? L"null" : std::to_wstring(event.bytes)) + L",\"event_record_id\":" +
            Quote(std::to_wstring(event.record)) + L",\"event_status\":" + Quote(event.status) +
            L",\"evtx_pin_revalidated\":" + Boolean(event.pinnedAndStable) + L",\"reported_boot_event\":" + eventFields +
            L",\"event_win32_status\":" + (event.error ? std::to_wstring(*event.error) : L"null") +
            L",\"boot_header_record\":" + headers.first.Json() + L",\"header_issue\":" + headers.issue.Json() +
            L",\"computer_record\":" + computers.first.Json() + L",\"computer_issue\":" + computers.issue.Json() +
            L",\"header_matches_open_trace\":" + Boolean(headerOk) + L",\"same_recorded_build\":" +
            (headerOk && observed ? Boolean(sameBuild) : L"null") + L",\"same_recorded_boot_start\":" +
            (headerOk && observed ? Boolean(sameStart) : L"null") + L",\"same_recorded_computer\":" +
            (computerOk && observed ? Boolean(sameComputer) : L"null") + L",\"servicing_revision_at_boot\":" +
            (bound ? std::to_wstring(observed->revision) : L"null") + L"}";
    }

    bool BootTrace::BoundsMatch(const TRACE_LOGFILE_HEADER& api) const
    {
        return HeaderMatches(api) && api.EndTime.QuadPart > 0 && traceStart <= traceEnd &&
            traceEnd == static_cast<uint64_t>(api.EndTime.QuadPart);
    }

    static std::wstring NumberOrNull(std::optional<DWORD> n) { return n ? std::to_wstring(*n) : L"null"; }
    static std::wstring Ticks(uint64_t t) { return Quote(std::to_wstring(t)); }

    struct EventLink
    {
        const wchar_t* issue;
        std::wstring evidence;
        bool computerQualified;
    };

    static EventLink LinkRecordedEvent(const BootTrace& trace, const RecordedEventIdentity* v, const TRACE_LOGFILE_HEADER& api,
        bool covered, bool cpuConsistent)
    {
        const bool headerOk = trace.BoundsMatch(api);
        const auto& headers = trace.headers;
        const auto& computers = trace.computers;
        const bool computerOk = headerOk && cpuConsistent && computers.Consistent() && computers.first.logger == headers.first.logger &&
            !((computers.first.flags ^ headers.first.flags) & PointerFlags) && !trace.computerWidthIssue.ordinal;
        const bool same = computerOk && v && CompareStringOrdinal(computers.values.c_str(), -1, v->computer.c_str(), -1, TRUE) == CSTR_EQUAL;
        const auto relation = !v || !headerOk ? nullptr : v->time < trace.bootTime ? L"before_recorded_boot" :
            v->time < trace.traceStart ? L"between_boot_and_trace_start" : v->time <= trace.traceEnd ? L"within_trace" : L"after_trace_end";
        const bool inWindow = v && headerOk && v->time >= trace.bootTime && v->time <= trace.traceEnd;
        const auto issue = !headerOk ? L"etl_time_bounds_unqualified" : !computerOk ? L"etl_computer_unqualified" :
            !same ? L"recorded_computer_mismatch" : !inWindow ? L"outside_recorded_boot_to_trace_end" :
            !covered ? L"etl_coverage_incomplete" : nullptr;
        return {issue, L",\"boot_header_record\":" + headers.first.Json() + L",\"header_issue\":" + headers.issue.Json() +
            L",\"computer_record\":" + computers.first.Json() + L",\"computer_issue\":" +
            (computers.issue.ordinal ? computers.issue.Json() : trace.computerWidthIssue.Json()) +
            L",\"recorded_time_bounds\":" + (headerOk ? L"{\"boot_filetime\":" + Ticks(trace.bootTime) +
                L",\"start_filetime\":" + Ticks(trace.traceStart) + L",\"end_filetime\":" + Ticks(trace.traceEnd) + L"}" : L"null") +
            L",\"same_recorded_computer\":" + (computerOk && v ? Boolean(same) : L"null") + L",\"recorded_time_relation\":" +
            (relation ? Quote(relation) : L"null"), computerOk};
    }

    static std::wstring ArchivedEventPrefix(const ArchivedEventSource& event, const wchar_t* schema, const wchar_t* status,
        const std::wstring& fields, const EventLink& link)
    {
        return L"{\"schema\":" + Quote(schema) + L",\"status\":" + Quote(status) +
            L",\"expected_evtx_sha256\":" + Quote(event.expected) + L",\"evtx_sha256\":" + (event.digest.empty() ? L"null" : Quote(event.digest)) +
            L",\"evtx_bytes\":" + (event.digest.empty() ? L"null" : std::to_wstring(event.bytes)) + L",\"event_record_id\":" +
            Quote(std::to_wstring(event.record)) + L",\"evtx_pin_revalidated\":" + Boolean(event.pinnedAndStable) + L",\"event_status\":" + Quote(event.status) +
            L",\"event_win32_status\":" + NumberOrNull(event.error) + L",\"recorded_event\":" + fields + link.evidence;
    }

    static const wchar_t* LoadTimeRelation(const BootTrace& trace, uint64_t first, uint64_t last)
    {
        if (last < trace.bootTime) { return L"before_recorded_boot"; }
        if (first > trace.traceEnd) { return L"after_trace_end"; }
        if (first < trace.bootTime) { return L"straddles_recorded_boot"; }
        if (last > trace.traceEnd) { return L"straddles_trace_end"; }
        if (last < trace.traceStart) { return L"between_boot_and_trace_start"; }
        return first < trace.traceStart ? L"straddles_trace_start" : L"within_trace";
    }

    static std::wstring CompareDriverLoad(const BootTrace& trace, const DriverLoadEvent& load, const TRACE_LOGFILE_HEADER& api,
        bool covered, bool cpuConsistent, bool& complete)
    {
        const auto* v = load.pinnedAndStable && load.values ? &*load.values : nullptr;
        const auto link = LinkRecordedEvent(trace, v, api, covered, cpuConsistent);
        const bool readComplete = load.pinnedAndStable && RecordedReadCompleted(load.status, load.error);
        const auto first = v ? v->loadMillisecond : std::nullopt;
        // Sysmon formats a FILETIME to milliseconds. Every tick in the displayed millisecond has the same spelling.
        const uint64_t last = first ? *first + 9999 : 0;
        const auto relation = first && trace.BoundsMatch(api) ? LoadTimeRelation(trace, *first, last) : nullptr;
        const bool clockOrder = first && *first <= v->time;
        const bool inWindow = readComplete && !link.issue && clockOrder && *first >= trace.bootTime && last <= trace.traceEnd;
        const auto quoted = [](const std::wstring& s) { return s.empty() ? std::wstring(L"null") : Quote(s); };
        const auto truth = [](std::optional<bool> b) { return b ? Boolean(*b) : L"null"; };
        std::wstring fields = L"null";
        std::optional<bool> nameMatches, fileMatches, reportedSigned;
        if (v)
        {
            if (v->signedText == L"true") { reportedSigned = true; }
            else if (v->signedText == L"false") { reportedSigned = false; }
            if (!load.requestedName.empty() && !v->imageLeaf.empty() && v->imageLeaf != L"-")
            { nameMatches = CompareStringOrdinal(v->imageLeaf.c_str(), -1, load.requestedName.c_str(), -1, TRUE) == CSTR_EQUAL; }
            std::wstring hashes = L"[";
            for (const auto& [algorithm, value] : v->hashes)
            {
                if (hashes.size() > 1) { hashes += L","; }
                hashes += L"{\"algorithm\":" + quoted(algorithm) + L",\"hex\":" + Quote(value) + L"}";
            }
            if (load.referenceStable) { fileMatches = v->MatchesFile(load.referenceDigest); }
            fields = L"{\"provider_guid\":\"5770385f-c22a-43e0-bf4c-06f5698ffbd9\",\"channel\":\"Microsoft-Windows-Sysmon/Operational\",\"event_id\":6,\"version\":" +
                std::to_wstring(v->version) + L",\"time_created_filetime\":" + Ticks(v->time) + L",\"rendered_xml_utf16le_sha256\":" + Quote(v->xmlHash) +
                L",\"sequence_number\":" + (v->sequence ? Ticks(*v->sequence) : L"null") + L",\"load_time_first_filetime\":" + (first ? Ticks(*first) : L"null") +
                L",\"load_time_last_filetime\":" + (first ? Ticks(last) : L"null") + L",\"loaded_image_leaf\":" + quoted(v->imageLeaf) +
                L",\"hash_list_status\":" + Quote(v->hashStatus) + L",\"reported_image_hashes\":" + hashes +
                L"],\"reported_signed_text\":" + Quote(v->signedText) + L",\"reported_signed\":" + truth(reportedSigned) +
                L",\"reported_signature\":" + Quote(v->signature) + L",\"reported_signature_status\":" +
                (v->signatureStatus ? Quote(*v->signatureStatus) : L"null") + L"}";
        }
        const bool wantFile = !load.referenceExpected.empty();
        const wchar_t* status = load.status;
        if (v && readComplete)
        {
            const std::wstring_view hashes = v->hashStatus;
            if (link.issue) { status = link.issue; }
            else if (!first) { status = L"recorded_load_time_unavailable"; }
            else if (!clockOrder) { status = L"recorded_clock_order_disagrees"; }
            else if (!inWindow) { status = L"load_time_outside_or_straddles_window"; }
            else if (!load.requestedName.empty() && nameMatches != true) { status = L"requested_driver_name_not_matched"; }
            else if (wantFile && !load.referenceStable) { status = load.referenceStatus; }
            else if (wantFile && !fileMatches.has_value()) { status = L"recorded_sha256_unavailable"; }
            else if (fileMatches == false) { status = L"reference_bytes_differ"; }
            else if (!reportedSigned.has_value()) { status = L"reported_signature_unresolved"; }
            else if (v->imageLeaf.empty() || v->imageLeaf == L"-") { status = L"recorded_image_unavailable"; }
            else if (hashes != L"decoded" && hashes != L"not_recorded" && hashes != L"unlabelled_hash") { status = L"recorded_hash_list_unqualified"; }
            else { status = L"matched_recorded_computer_and_times"; }
        }
        complete = complete && std::wstring_view(status) == L"matched_recorded_computer_and_times";
        return ArchivedEventPrefix(load, L"kn.etl_driver_load.v1", status, fields, link) + L",\"record_read_complete\":" + Boolean(readComplete) +
            L",\"load_time_relation\":" + (relation ? Quote(relation) : L"null") + L",\"matched_to_trace_window\":" + Boolean(inWindow) +
            L",\"requested_driver_leaf_matches\":" + truth(nameMatches) + L",\"reference_read_status\":" + Quote(load.referenceStatus) +
            L",\"expected_reference_sha256\":" + quoted(load.referenceExpected) + L",\"supplied_reference_sha256\":" + quoted(load.referenceDigest) +
            L",\"reference_pin_revalidated\":" + (wantFile ? Boolean(load.referenceStable) : L"null") +
            L",\"reported_sha256_matches_reference\":" + truth(fileMatches) +
            L",\"signer_trusted_at_load\":null,\"etl_loader_instance_confirmed\":null,\"driver_resident_at_trace_end\":null}";
    }

    static const wchar_t* BcdSettingJson(BcdDomain domain, std::optional<DWORD> id)
    {
        if (domain == BcdDomain::Switch && id == 1842ul) { return L"true"; }
        if (domain == BcdDomain::Switch && id == 1843ul) { return L"false"; }
        if (domain == BcdDomain::Access && id == 1846ul) { return L"\"default\""; }
        if (domain == BcdDomain::Access && id == 1847ul) { return L"\"disallow_mmconfig\""; }
        if (domain == BcdDomain::Launch && id == 1848ul) { return L"\"off\""; }
        if (domain == BcdDomain::Launch && id == 1849ul) { return L"\"auto\""; }
        return nullptr;
    }

    static std::wstring CompareBcd(const BootTrace& trace, const BcdEvent& event, const TRACE_LOGFILE_HEADER& api,
        bool covered, bool cpuConsistent, bool& complete)
    {
        const auto* v = event.pinnedAndStable && event.values ? &*event.values : nullptr;
        const auto link = LinkRecordedEvent(trace, v, api, covered, cpuConsistent);
        const bool readComplete = event.pinnedAndStable && RecordedReadCompleted(event.status, event.error);
        const bool inWindow = v && readComplete && !link.issue;
        unsigned unresolved = 0;
        std::wstring fields = L"null";
        if (v)
        {
            std::wstring settings;
            for (size_t i = 0; i < std::size(BcdFields); ++i)
            {
                const auto& spec = BcdFields[i];
                if (spec.domain == BcdDomain::Unreported) { continue; }
                const auto id = v->messageIds[i];
                const auto value = BcdSettingJson(spec.domain, id);
                if (!value) { ++unresolved; }
                if (!settings.empty()) { settings += L","; }
                settings += Quote(spec.name) + L":{\"message_id\":" + NumberOrNull(id) + L",\"value\":" + (value ? value : L"null") + L"}";
            }
            fields = L"{\"provider_guid\":\"54849625-5478-4994-a5ba-3e3b0328c30d\",\"channel\":\"Security\",\"event_id\":4826,\"version\":0,"
                L"\"time_created_filetime\":" + Ticks(v->time) + L",\"rendered_xml_utf16le_sha256\":" + Quote(v->xmlHash) +
                L",\"settings\":{" + settings + L"},\"unresolved_setting_count\":" + std::to_wstring(unresolved) + L"}";
        }
        const auto status = !v || !readComplete ? event.status : link.issue ? link.issue :
            unresolved ? L"unrecognized_boot_configuration_settings" : L"matched_recorded_computer_and_time";
        complete = complete && inWindow && !unresolved;
        return ArchivedEventPrefix(event, L"kn.etl_boot_configuration.v1", status, fields, link) +
            L",\"record_read_complete\":" + Boolean(readComplete) + L",\"matched_to_trace_window\":" + Boolean(inWindow) +
            L",\"kernel_debugger_attached_at_event\":null,\"kernel_debugger_attached_at_trace_end\":null}";
    }

    static const wchar_t* VbsReason(DWORD reason, std::optional<bool>& enabled)
    {
        static constexpr const wchar_t* disabled[] = {L"disabled", L"hyperv_opt_out", L"uefi_opt_out", L"secure_boot_disabled",
            L"dma_protection_unavailable", L"hypervisor_unavailable", L"vbs_initialization_failed", L"hardware_constraints", L"anti_rollback_policy_missing"};
        static constexpr const wchar_t* active[] = {L"vbs_registry_configuration", L"hyperv", L"locked_vbs_configuration",
            L"code_integrity_policy", L"velocity", L"hardware_constraints"};
        if (reason < std::size(disabled)) { enabled = false; return disabled[reason]; }
        if (reason >= 100 && reason - 100 < std::size(active)) { enabled = true; return active[reason - 100]; }
        return nullptr;
    }

    static std::wstring CompareVbsBoot(const BootTrace& trace, const BootEvent& boot, bool bootBound,
        const TRACE_LOGFILE_HEADER& api, bool covered, bool cpuConsistent, bool& complete)
    {
        const auto& p = *boot.vbs;
        const auto* v = boot.pinnedAndStable && p.values ? &*p.values : nullptr;
        const auto link = LinkRecordedEvent(trace, v, api, covered, cpuConsistent);
        const bool continuous = std::wstring_view(p.interval) == L"continuous_saved_system_records";
        const bool anchorQualified = bootBound && covered && link.computerQualified;
        const bool linked = anchorQualified && v && p.readsComplete && continuous && !link.issue;
        std::optional<bool> enabled;
        const auto reason = v ? VbsReason(v->reason, enabled) : nullptr;
        static constexpr const wchar_t* flags[] = {L"vbs_enabled", L"vsm_required", L"secure_boot", L"iommu_protection", L"mmio_nx",
            L"strong_msr_filtering", L"mandatory", L"hvci", L"hvci_strict", L"boot_chain_signer_soft_enforced", L"boot_chain_signer_hard_enforced"};
        constexpr DWORD measuredLaunch = 0x2000;
        constexpr DWORD knownMask = static_cast<DWORD>((1u << std::size(flags)) - 1) | measuredLaunch;
        std::wstring fields = L"null";
        if (v)
        {
            std::wstring bits;
            const auto append = [&](const wchar_t* name) { if (!bits.empty()) { bits += L","; } bits += Quote(name); };
            for (size_t i = 0; i < std::size(flags); ++i) { if (v->policy & (1u << i)) { append(flags[i]); } }
            if (v->policy & measuredLaunch) { append(L"measured_launch"); }
            fields = L"{\"provider_guid\":\"15ca44ff-4d7a-4baa-bba5-0998955e531e\",\"channel\":\"System\",\"event_id\":" +
                std::to_wstring(v->eventId) + L",\"version\":" + std::to_wstring(v->version) + L",\"time_created_filetime\":" + Ticks(v->time) +
                L",\"rendered_xml_utf16le_sha256\":" + Quote(v->xmlHash) + L",\"boot_status_value\":" + std::to_wstring(v->status) +
                L",\"enable_disable_reason_value\":" + std::to_wstring(v->reason) + L",\"enable_disable_reason\":" + (reason ? Quote(reason) : L"null") +
                L",\"reason_indicates_enabled\":" + (enabled ? Boolean(*enabled) : L"null") + L",\"vsm_policy_value\":" + std::to_wstring(v->policy) +
                L",\"vsm_policy_flags\":[" + bits + L"],\"unknown_vsm_policy_bits\":" + std::to_wstring(v->policy & ~knownMask) + L"}";
        }
        const bool decision = linked && v->eventId == 153 && !v->status && enabled.has_value();
        const auto status = !boot.pinnedAndStable ? boot.status : !p.readsComplete ? L"record_read_incomplete" :
            !v ? p.status : !boot.values ? boot.status : !continuous ? p.interval : !bootBound ? L"selected_boot_not_matched_to_etl" :
            link.issue ? link.issue : v->eventId == 156 ? L"recorded_vbs_boot_warning" : v->status ? L"nonzero_boot_status" :
            !reason ? L"unrecognized_enable_disable_reason" : (v->policy & ~knownMask) ? L"unrecognized_vsm_policy_bits" : L"matched_recorded_vbs_boot_policy";
        complete = complete && decision && !(v->policy & ~knownMask);
        return L"{\"schema\":\"kn.etl_vbs_boot.v1\",\"status\":" + Quote(status) + L",\"boot_record_id\":" + Ticks(boot.record) +
            L",\"policy_record_id\":" + Ticks(p.record) + L",\"event_status\":" + Quote(p.status) + L",\"event_win32_status\":" + NumberOrNull(p.error) +
            L",\"recorded_event\":" + fields + L",\"record_reads_complete\":" + Boolean(p.readsComplete) +
            L",\"system_record_interval\":{\"status\":" + Quote(p.interval) + L",\"checked_intermediate_records\":" + std::to_wstring(p.checked) +
            L",\"first_issue_record_id\":" + (p.firstIssue ? Ticks(p.firstIssue) : L"null") + L",\"issue_event_id\":" + NumberOrNull(p.issueEventId) +
            L",\"win32_status\":" + NumberOrNull(p.intervalError) + L"},\"boot_anchor_qualified\":" + Boolean(anchorQualified) + link.evidence +
            L",\"linked_to_etl_boot\":" + Boolean(linked) + L",\"vbs_enabled_as_reported_at_boot\":" + (decision ? Boolean(*enabled) : L"null") +
            L",\"vbs_running_at_trace_end\":null,\"vtl_visibility\":null}";
    }

    std::wstring BootTrace::ComparePolicy(const CiPolicyEvent& event, const TRACE_LOGFILE_HEADER& api,
        bool covered, bool cpuConsistent, bool& matched) const
    {
        const auto* v = event.values ? &*event.values : nullptr;
        const auto link = LinkRecordedEvent(*this, v, api, covered, cpuConsistent);
        matched = event.pinnedAndStable && v && !v->status && !link.issue;
        const auto status = !event.pinnedAndStable || !v ? event.status : v->status ? L"nonzero_policy_status" :
            link.issue ? link.issue : L"matched_recorded_computer_and_time";
        const auto fields = v ? L"{\"provider_guid\":\"4ee76bd8-3cf4-44a0-a0ac-3937643e37a3\","
            L"\"channel\":\"Microsoft-Windows-CodeIntegrity/Operational\",\"event_id\":3099,\"version\":" + std::to_wstring(v->version) +
            L",\"time_created_filetime\":" + Ticks(v->time) + L",\"status_code\":" + std::to_wstring(v->status) +
            L",\"type_of_policy\":" + NumberOrNull(v->type) + L",\"policy_guid\":" + (v->guid.empty() ? L"null" : Quote(v->guid)) +
            L",\"options\":" + std::to_wstring(v->options) + L",\"options_v2\":" + NumberOrNull(v->optionsV2) +
            L",\"policy_hash_bytes\":" + std::to_wstring(v->hash.size() / 2) + L",\"policy_hash_hex\":" + Quote(v->hash) + L"}" : L"null";
        return ArchivedEventPrefix(event, L"kn.etl_ci_policy_load.v1", status, fields, link) + L"}";
    }

    static std::wstring CompareEvaluation(const BootTrace& trace, const CiEvaluation& event, const TRACE_LOGFILE_HEADER& api,
        bool covered, bool cpuConsistent, bool& matched)
    {
        const auto* selected = event.values ? &*event.values : nullptr;
        const auto link = LinkRecordedEvent(trace, selected, api, covered, cpuConsistent);
        const bool bounds = trace.BoundsMatch(api) && event.earliest && event.latest;
        const bool inWindow = bounds && event.earliest >= trace.bootTime && event.latest <= trace.traceEnd;
        const auto issue = !event.pinnedAndStable || !selected ? event.status : event.groupIssue ? event.groupIssue :
            link.issue ? link.issue : !inWindow ? L"activity_outside_recorded_boot_to_trace_end" : nullptr;
        matched = !issue;
        return ArchivedEventPrefix(event, L"kn.etl_ci_evaluation.v1", issue ? issue : L"matched_recorded_activity_computer_and_time",
            event.selectedJson, link) + L",\"recorded_activity\":" + event.groupJson + L",\"retained_activity_in_boot_window\":" +
            (bounds ? Boolean(inWindow) : L"null") + L",\"successful_driver_load\":null,\"signer_at_load\":null}";
    }

    static std::wstring WininitFields(const WininitValues& v)
    {
        static constexpr const wchar_t* kinds[] = {L"credential_guard_started", L"credential_guard_configuration",
            L"secure_kernel_not_running", L"isolated_process_launch_failed", L"uefi_configuration_read_failed"};
        const auto flag = [](std::optional<DWORD> n, DWORD max) -> std::wstring {
            return n && *n <= max ? Boolean(*n != 0) : L"null";
        };
        return L"{\"provider_guid\":\"206f6dea-d3c5-4d10-bc72-989f03c8b84b\",\"channel\":\"System\",\"event_id\":" +
            std::to_wstring(v.eventId) + L",\"version\":" + std::to_wstring(v.version) + L",\"time_created_filetime\":" + Ticks(v.time) +
            L",\"rendered_xml_utf16le_sha256\":" + Quote(v.xmlHash) + L",\"wininit_report\":" + Quote(kinds[v.eventId - 13]) +
            L",\"config_value\":" + NumberOrNull(v.config) + L",\"test_config_value\":" + NumberOrNull(v.testMode) +
            L",\"auto_enabled_value\":" + NumberOrNull(v.autoEnabled) + L",\"manifest_level_value\":" + NumberOrNull(v.level) +
            L",\"configured_to_run_at_event\":" + flag(v.config, 2) + L",\"test_mode_at_event\":" + flag(v.testMode, 1) +
            L",\"auto_enabled_at_event\":" + flag(v.autoEnabled, 1) + L",\"isolated_process_start_succeeded\":" +
            (v.eventId == 13 ? L"true" : v.eventId == 16 ? L"false" : L"null") +
            L",\"secure_kernel_running_at_event\":" + (v.eventId == 15 ? L"false" : L"null") + L"}";
    }

    static std::wstring CompareWininit(const BootTrace& trace, const WininitArchive& archive, const TRACE_LOGFILE_HEADER& api,
        bool covered, bool cpuConsistent, bool& matched)
    {
        std::wstring rows;
        DWORD decoded = 0, attributed = 0;
        std::array<DWORD, 5> counts{};
        for (const auto& r : archive.rows)
        {
            const auto* v = archive.pinnedAndStable && r.values ? &*r.values : nullptr;
            const auto link = LinkRecordedEvent(trace, v, api, covered, cpuConsistent);
            const auto issue = !v ? r.status : !v->KnownConfig() ? L"unrecognized_configuration_values" : link.issue;
            if (v) { ++decoded; }
            if (!issue) { ++attributed; ++counts[v->eventId - 13]; }
            if (!rows.empty()) { rows += L","; }
            rows += L"{\"event_record_id\":" + Ticks(r.record) + L",\"event_status\":" + Quote(r.status) +
                L",\"event_win32_status\":" + NumberOrNull(r.error) + L",\"status\":" + Quote(issue ? issue : L"matched_recorded_computer_and_time") +
                L",\"recorded_event\":" + (v ? WininitFields(*v) : L"null") + link.evidence + L"}";
        }
        matched = archive.pinnedAndStable && archive.readsComplete && !archive.rows.empty() && attributed == archive.rows.size();
        const auto status = !archive.pinnedAndStable || !archive.readsComplete ? archive.status :
            matched ? L"matched_selected_wininit_records" : L"unqualified_wininit_selection";
        return L"{\"schema\":\"kn.etl_credential_guard.v1\",\"status\":" + Quote(status) + L",\"expected_evtx_sha256\":" + Quote(archive.expected) +
            L",\"evtx_sha256\":" + (archive.digest.empty() ? L"null" : Quote(archive.digest)) +
            L",\"evtx_bytes\":" + (archive.digest.empty() ? L"null" : std::to_wstring(archive.bytes)) +
            L",\"evtx_pin_revalidated\":" + Boolean(archive.pinnedAndStable) + L",\"record_reads_complete\":" + Boolean(archive.readsComplete) +
            L",\"archive_win32_status\":" + NumberOrNull(archive.error) + L",\"selected_record_count\":" + std::to_wstring(archive.rows.size()) +
            L",\"decoded_record_count\":" + std::to_wstring(decoded) + L",\"matched_record_count\":" + std::to_wstring(attributed) +
            L",\"trace_window_reports\":{\"startup_reports\":" + std::to_wstring(counts[0]) + L",\"configuration_reports\":" + std::to_wstring(counts[1]) +
            L",\"secure_kernel_absence_reports\":" + std::to_wstring(counts[2]) + L",\"launch_failure_reports\":" + std::to_wstring(counts[3]) +
            L",\"uefi_read_failure_reports\":" + std::to_wstring(counts[4]) + L"},\"records\":[" + rows +
            L"],\"credential_guard_running_at_trace_end\":null,\"vtl_visibility\":null}";
    }

    bool WhqlHistory::TakeCandidate()
    {
        if (examined == MaxCandidates) { failure = L"candidate_limit"; return false; }
        ++examined;
        return true;
    }

    void WhqlHistory::Unresolved(uint64_t record, const wchar_t* reason)
    {
        if (!unresolved) { firstUnresolved = record; firstUnresolvedReason = reason; }
        ++unresolved;
    }

    void WhqlHistory::Observe(uint64_t record, const WhqlValues& value, uint64_t anchor, const WhqlValues& selected)
    {
        if (record == anchor)
        {
            if (value.eventId != selected.eventId || value.time != selected.time || value.settings != selected.settings ||
                value.exemption != selected.exemption || value.computer != selected.computer)
            { Unresolved(record, L"selected_record_disagrees"); return; }
            sawAnchor = true;
        }
        if (value.Enforced()) { ++enforcing; } else { ++notEnforcing; }
        if (!firstOpposite && value.Enforced() != selected.Enforced()) { firstOpposite = record; oppositeValues = value; }
    }

    const wchar_t* WhqlHistory::Status() const
    {
        if (firstOpposite) { return L"conflicting_saved_reports"; }
        if (failure || !exhausted) { return L"saved_report_scan_incomplete"; }
        if (unresolved) { return L"unclassified_saved_reports"; }
        return sawAnchor ? L"consistent_saved_reports" : L"selected_report_not_seen";
    }

    static std::wstring WhqlFields(const WhqlValues& v)
    {
        return L"{\"provider_guid\":\"4ee76bd8-3cf4-44a0-a0ac-3937643e37a3\","
            L"\"channel\":\"Microsoft-Windows-CodeIntegrity/Operational\",\"event_id\":" + std::to_wstring(v.eventId) +
            L",\"version\":" + std::to_wstring(v.version) + L",\"time_created_filetime\":" + Ticks(v.time) +
            L",\"settings\":" + std::to_wstring(v.settings) + L",\"exemption\":" + std::to_wstring(v.exemption) +
            L",\"reported_whql_enforced\":" + Boolean(v.Enforced()) + L"}";
    }

    std::wstring BootTrace::CompareWhql(const WhqlEvent& event, const TRACE_LOGFILE_HEADER& api,
        bool covered, bool cpuConsistent, bool& matched) const
    {
        const auto* v = event.values ? &*event.values : nullptr;
        const auto* h = v && event.pinnedAndStable && event.history ? &*event.history : nullptr;
        const auto link = LinkRecordedEvent(*this, v, api, covered, cpuConsistent);
        matched = h && !link.issue && h->Agrees();
        const auto status = !v || !event.pinnedAndStable ? event.status : link.issue ? link.issue :
            !h ? L"saved_reports_unavailable" : !h->Agrees() ? h->Status() : L"matched_recorded_boot_window";
        const auto history = h ? L"{\"status\":" + Quote(h->Status()) + L",\"candidates_examined\":" + std::to_wstring(h->examined) +
            L",\"enumeration_complete\":" + Boolean(h->exhausted) + L",\"selected_record_seen\":" + Boolean(h->sawAnchor) +
            L",\"enforcing_reports\":" + std::to_wstring(h->enforcing) + L",\"non_enforcing_reports\":" + std::to_wstring(h->notEnforcing) +
            L",\"unresolved_reports\":" + std::to_wstring(h->unresolved) + L",\"first_opposite_record_id\":" +
            (h->firstOpposite ? Quote(std::to_wstring(h->firstOpposite)) : L"null") + L",\"first_opposite_event\":" +
            (h->oppositeValues ? WhqlFields(*h->oppositeValues) : L"null") + L",\"first_unresolved_record_id\":" +
            (h->firstUnresolved ? Quote(std::to_wstring(h->firstUnresolved)) : L"null") + L",\"first_unresolved_reason\":" +
            (h->firstUnresolvedReason ? Quote(h->firstUnresolvedReason) : L"null") + L",\"scan_failure\":" +
            (h->failure ? Quote(h->failure) : L"null") + L",\"win32_status\":" + NumberOrNull(h->error) + L"}" : L"null";
        return ArchivedEventPrefix(event, L"kn.etl_whql_boot.v1", status, v ? WhqlFields(*v) : L"null", link) + L",\"retained_boot_reports\":" + history +
            L",\"whql_enforced_for_trace_boot\":" + (matched ? Boolean(v->Enforced()) : L"null") + L"}";
    }

    void Scan::Observe(const EVENT_RECORD& e, ULONG ordinal)
    {
        const auto& h = e.EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        const bool isHeader = op == 0 && IsEqualGUID(h.ProviderId, TraceHeader);
        if (!isHeader && (!IsEqualGUID(h.ProviderId, SystemConfig) ||
            (op != 10 && op != 29 && op != 35 && op != 36 && op != 37))) { return; }
        if (examined == MaxRows) { ++skipped; return; }
        ++examined;
        const auto p = static_cast<const BYTE*>(e.UserData);
        const auto size = e.UserDataLength;
        const auto width = etl_profile::ClassicPointerWidth(h, op == 10 ? 3 : 2);
        if (isHeader)
        {
            if (bootTrace) { bootTrace->Header(e, ordinal); }
            // Even identical version fields on two headers cannot identify a single producer.
            if (header.decoded && !header.issue.ordinal) { header.issue = Witness(e, ordinal); }
            header.Observe(e, ordinal, OriginalHeader(p, size, width));
            return;
        }
        if (op == 10)
        {
            const auto fields = CpuFields(p, size, width, cpuArchitecture);
            if (bootTrace) { bootTrace->Computer(e, ordinal, !fields.empty()); }
            if (!fields.empty() && !cpuCount) { cpuCount = Read<ULONG>(p, 4); }
            if (!mixedCpuWidths && !fields.empty() && cpu.decoded && ((cpu.first.flags ^ h.Flags) & PointerFlags))
            {
                mixedCpuWidths = true;
                if (processorVendors) { vendorCpuWidthIssue = Witness(e, ordinal); }
            }
            cpu.Observe(e, ordinal, fields);
            return;
        }
        std::wstring fields;
        switch (op)
        {
        case 29:
            if (p && width && size == 4)
            {
                const ULONG raw = Read<ULONG>(p, 0);
                fields = L"{\"options\":" + std::to_wstring(raw) + L",\"unrecognized_bits\":" +
                    std::to_wstring(raw & ~codeintegrity::kKnownOptions) + L"}";
            }
            integrity.Observe(e, ordinal, fields);
            break;
        case 35:
            // The original platform report contains the processor index and feature mask.
            if (p && width && size == 428 && Read<ULONG>(p, 0) < MaxProcessors)
            {
                const auto index = Read<ULONG>(p, 0);
                processors[index].Observe(e, ordinal, L"{\"feature_set\":" + std::to_wstring(Read<ULONG>(p, 4)) + L"}");
                if (processorVendors) { (*processorVendors)[index].Observe(e, ordinal, VendorIdentifier(p), true); }
            }
            else { unplacedProcessor.Observe(e, ordinal, {}); }
            break;
        case 36:
            if (p && width && size == 4 && p[0] <= 1 && p[1] <= 1 && p[2] <= 1)
            {
                fields = std::wstring(L"{\"vbs_enabled\":") + Boolean(p[0] != 0) + L",\"hvci_enabled\":" +
                    Boolean(p[1] != 0) + L",\"hypervisor_enabled\":" + Boolean(p[2] != 0) + L"}";
            }
            virtualization.Observe(e, ordinal, fields);
            break;
        case 37:
            if (p && width && size == 16 && p[12] <= 1 && p[13] <= 1)
            {
                fields = L"{\"firmware_type\":" + std::to_wstring(Read<ULONG>(p, 8)) +
                    L",\"secure_boot_enabled\":" + Boolean(p[12] != 0) + L",\"secure_boot_capable\":" + Boolean(p[13] != 0) + L"}";
            }
            boot.Observe(e, ordinal, fields);
            break;
        }
    }

    PlatformOrigin Scan::Origin(const TRACE_LOGFILE_HEADER& api, const EtlCapabilityCoverage& coverage) const
    {
        PlatformOrigin result;
        result.pointerBytes = api.PointerSize;
        if (header.Consistent() && header.decoded == 1 &&
            header.values == HeaderFields(api.VersionDetail.MajorVersion, api.VersionDetail.MinorVersion,
                api.ProviderVersion, api.PointerSize, api.NumberOfProcessors))
        { result.logger = header.first.logger; }
        if (result.logger && !skipped && cpu.Consistent() && cpu.first.logger == *result.logger && cpuCount == api.NumberOfProcessors)
        { result.cpuArchitecture = cpuArchitecture; }
        result.covered = !skipped && !(coverage.LogMode & EVENT_TRACE_FILE_MODE_NEWFILE) && !coverage.HasGap();
        result.cpuWidthConsistent = result.cpuArchitecture && !mixedCpuWidths && !((cpu.first.flags ^ header.first.flags) & PointerFlags);
        return result;
    }

    std::wstring Scan::VendorJson(const PlatformOrigin& origin, ULONG expectedCount, bool& qualified) const
    {
        const auto& vendors = *processorVendors;
        const Row& widthIssue = origin.logger && cpu.first.ordinal && ((cpu.first.flags ^ header.first.flags) & PointerFlags)
            ? cpu.first : vendorCpuWidthIssue;
        const bool anchored = origin.logger && origin.cpuArchitecture && !widthIssue.ordinal;
        bool allBound = true, consistent = true, different = false;
        const std::wstring* first = nullptr;
        std::wstring rows = L"[";
        for (const auto& [index, facts] : vendors)
        {
            const bool bound = anchored && !unplacedProcessor.unsupported && index < expectedCount && facts.first.logger == *origin.logger &&
                !((facts.first.flags ^ header.first.flags) & PointerFlags);
            allBound = allBound && bound;
            consistent = consistent && facts.Consistent();
            if (bound && facts.Consistent())
            {
                if (!first) { first = &facts.values; }
                else if (*first != facts.values) { different = true; }
            }
            if (rows.size() > 1) { rows += L","; }
            rows += L"{\"processor_index\":" + std::to_wstring(index) + L",\"vendor_evidence\":" + facts.Json(bound) + L"}";
        }
        const bool indices = expectedCount && vendors.size() == expectedCount && !unplacedProcessor.unsupported;
        qualified = origin.covered && anchored && indices && allBound && consistent;
        const auto status = vendors.empty() && !unplacedProcessor.unsupported ? L"not_observed" :
            !origin.covered ? L"etl_coverage_incomplete" : !anchored ? L"source_unattributed" :
            unplacedProcessor.unsupported ? L"unplaced_processor_records" : !consistent ? L"processor_records_unqualified" :
            !allBound ? L"processor_unattributed" : !indices ? L"processor_indices_incomplete" :
            different ? L"multiple_recorded_ids" : L"one_recorded_id";
        return L"{\"schema\":\"kn.etl_cpu_vendor.v1\",\"status\":" + Quote(status) +
            L",\"cpu_width_issue\":" + widthIssue.Json() + L",\"common_vendor_id\":" +
            (qualified && !different && first ? *first : L"null") +
            L",\"processors\":" + rows + L"]}";
    }

    std::wstring Scan::SourceJson(const std::wstring& digest, const TRACE_LOGFILE_HEADER& api,
        const EtlCapabilityCoverage& coverage, bool& complete, const BootEvent* event, const PlatformComparison* kernel,
        const CiPolicyEvent* policy, const WhqlEvent* whql, const PlatformComparison* driver, const CiEvaluation* evaluation,
        const WininitArchive* wininit, const BcdEvent* bcd, const DriverLoadEvent* load) const
    {
        const auto origin = Origin(api, coverage);
        const bool headerMatches = origin.logger.has_value();
        const bool anchored = headerMatches && !skipped;
        const auto attributable = [&](const Facts& f) { return anchored && f.first.logger == header.first.logger; };
        const bool countMatches = cpu.Consistent() && attributable(cpu) && cpuCount == api.NumberOfProcessors;
        const bool member = (coverage.LogMode & EVENT_TRACE_FILE_MODE_NEWFILE) != 0;
        complete = anchored && !member && !coverage.HasGap() && countMatches && !unplacedProcessor.unsupported &&
            processors.size() == api.NumberOfProcessors && integrity.Consistent() && attributable(integrity) &&
            virtualization.Consistent() && attributable(virtualization) && boot.Consistent() && attributable(boot);
        std::wstring features = L"[";
        for (const auto& [index, f] : processors)
        {
            if (features.size() > 1) { features += L","; }
            const bool bound = attributable(f) && index < api.NumberOfProcessors && !unplacedProcessor.unsupported;
            complete = complete && bound && f.Consistent();
            features += L"{\"processor_index\":" + std::to_wstring(index) + L",\"evidence\":" + f.Json(bound) + L"}";
        }
        std::wstring bootRevision;
        if (event && bootTrace)
        {
            bool bound = false;
            bootRevision = L",\"boot_revision\":" + bootTrace->Compare(*event, api, !skipped && !member && !coverage.HasGap(),
                cpu.Consistent() && cpuCount == api.NumberOfProcessors, bound);
            complete = complete && bound;
            if (event->vbs)
            {
                bootRevision += L",\"vbs_boot_policy\":" + CompareVbsBoot(*bootTrace, *event, bound, api, origin.covered,
                    cpu.Consistent() && cpuCount == api.NumberOfProcessors, complete);
            }
        }
        if (kernel) { complete = complete && kernel->qualified; }
        if (driver) { complete = complete && driver->qualified; }
        std::wstring policyLoad;
        if (policy && bootTrace)
        {
            bool matched = false;
            policyLoad = L",\"ci_policy_load\":" + bootTrace->ComparePolicy(*policy, api, origin.covered,
                cpu.Consistent() && cpuCount == api.NumberOfProcessors, matched);
            complete = complete && matched;
        }
        std::wstring whqlBoot;
        if (whql && bootTrace)
        {
            bool matched = false;
            whqlBoot = L",\"whql_boot\":" + bootTrace->CompareWhql(*whql, api, origin.covered,
                cpu.Consistent() && cpuCount == api.NumberOfProcessors, matched);
            complete = complete && matched;
        }
        std::wstring signing;
        if (evaluation && bootTrace)
        {
            bool matched = false;
            signing = L",\"ci_evaluation\":" + CompareEvaluation(*bootTrace, *evaluation, api, origin.covered,
                cpu.Consistent() && cpuCount == api.NumberOfProcessors, matched);
            complete = complete && matched;
        }
        std::wstring guard;
        if (wininit && bootTrace)
        {
            bool matched = false;
            guard = L",\"credential_guard\":" + CompareWininit(*bootTrace, *wininit, api, origin.covered,
                cpu.Consistent() && cpuCount == api.NumberOfProcessors, matched);
            complete = complete && matched;
        }
        std::wstring configuration;
        if (bcd && bootTrace)
        {
            configuration = L",\"boot_configuration_audit\":" + CompareBcd(*bootTrace, *bcd, api, origin.covered,
                cpu.Consistent() && cpuCount == api.NumberOfProcessors, complete);
        }
        std::wstring driverLoad;
        if (load && bootTrace)
        {
            driverLoad = L",\"driver_load_audit\":" + CompareDriverLoad(*bootTrace, *load, api, origin.covered,
                cpu.Consistent() && cpuCount == api.NumberOfProcessors, complete);
        }
        std::wstring vendor;
        if (processorVendors)
        {
            bool qualified = false;
            vendor = L",\"cpu_vendor\":" + VendorJson(origin, api.NumberOfProcessors, qualified);
            complete = complete && qualified;
        }
        return L"{\"source_sha256\":" + Quote(digest) + L",\"scope\":\"supplied_etl\",\"status\":" +
            Quote(complete ? L"available" : L"partial") + L",\"records_seen\":" + std::to_wstring(coverage.RecordsSeen) +
            L",\"trace_coverage_gap\":" + Boolean(coverage.HasGap()) + L",\"rotation_member\":" + Boolean(member) +
            L",\"platform_records_skipped\":" + std::to_wstring(skipped) + L",\"single_header_matches_open_trace\":" +
            Boolean(headerMatches) + L",\"cpu_count_matches_header\":" +
            (cpu.Consistent() && attributable(cpu) ? Boolean(countMatches) : L"null") + L",\"header\":" + header.Json(anchored) +
            L",\"cpu\":" + cpu.Json(attributable(cpu) && countMatches) + L",\"code_integrity\":" + integrity.Json(attributable(integrity)) +
            L",\"virtualization\":" + virtualization.Json(attributable(virtualization)) + L",\"boot\":" + boot.Json(attributable(boot)) +
            L",\"processor_features\":" + features + L"],\"unplaced_processors\":" + unplacedProcessor.Json(false) +
            L",\"not_probed\":[\"installed_servicing_revision\"," + (processorVendors ? L"" : L"\"cpu_vendor\",") +
            L"\"active_paging_mode\",\"kernel_image_hash\"," +
            (kernel ? L"\"captured_pdb_bytes\"," : L"\"pdb_identity\",") +
            L"\"vtl_visibility\",\"debugger_state\",\"protected_target\"," +
            (driver ? L"\"capture_time_driver_bytes\",\"driver_signer_trust\"," : L"\"driver_identity\",") +
            L"\"symbol_provider\"]" + bootRevision + (kernel ? L",\"kernel_build\":" + kernel->json : L"") +
            vendor + policyLoad + whqlBoot + (driver ? L",\"driver_metadata\":" + driver->json : L"") + signing + guard + configuration + driverLoad + L"}";
    }

    std::wstring Report::Json() const
    {
        return std::wstring(loadSelection ? L"{\"schema\":\"kn.etl_platform.v14\"" :
            bcdSelection ? L"{\"schema\":\"kn.etl_platform.v13\"" : vbsBootRecord ? L"{\"schema\":\"kn.etl_platform.v12\"" :
            wininitSelection ? L"{\"schema\":\"kn.etl_platform.v11\"" :
            evaluationSelection ? L"{\"schema\":\"kn.etl_platform.v10\"" :
            driverSelection && driverSelection->catalog ? L"{\"schema\":\"kn.etl_platform.v9\"" :
            driverSelection && driverSelection->verifySignature ? L"{\"schema\":\"kn.etl_platform.v8\"" :
            driverSelection ? L"{\"schema\":\"kn.etl_platform.v7\"" :
            whqlSelection ? L"{\"schema\":\"kn.etl_platform.v6\"" : policySelection ? L"{\"schema\":\"kn.etl_platform.v5\"" :
            cpuVendor ? L"{\"schema\":\"kn.etl_platform.v4\"" :
            kernelSelection ? L"{\"schema\":\"kn.etl_platform.v3\"" :
            bootSelection ? L"{\"schema\":\"kn.etl_platform.v2\"" : L"{\"schema\":\"kn.etl_platform.v1\"") +
            L",\"source\":" + (source.empty() ? L"null" : source) +
            L",\"source_evidence_sha256\":" + (digest.empty() ? L"null" : mcpjson::Quote(digest)) +
            L",\"expected_source_evidence_sha256\":" + (expected.empty() ? L"null" : mcpjson::Quote(expected)) +
            L",\"verification\":" + mcpjson::Quote(expected.empty() ? L"not_requested" : digest.empty() ? L"unavailable" :
                Matches() ? L"matched" : L"mismatch") + L",\"reader\":" + ReaderJson() + L"}";
    }
}
