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
    struct Cursor
    {
        ULONG ordinal = 0;
        bool failed = false;
        bool processorOnly = false;
        bool policyWindow = false;
        const wchar_t* driverName = nullptr;
        ULONGLONG expectedStart = 0;
        wchar_t expectedComputer[256]{};
    };

    void BootOracle(PEVENT_RECORD e, Cursor& cursor)
    {
        const auto& h = e->EventHeader;
        const bool header = IsEqualGUID(h.ProviderId, Header) && h.EventDescriptor.Opcode == 0;
        const bool cpu = IsEqualGUID(h.ProviderId, Config) && h.EventDescriptor.Opcode == 10 && h.EventDescriptor.Version == 3;
        if (!header && !cpu) { return; }
        PROPERTY_DATA_DESCRIPTOR prop{};
        if (header && cursor.policyWindow)
        {
            std::wcout << L"bounds " << cursor.ordinal;
            for (auto name : {L"BootTime", L"StartTime", L"EndTime"})
            {
                prop.PropertyName = reinterpret_cast<ULONG_PTR>(name);
                prop.ArrayIndex = ULONG_MAX;
                ULONGLONG ticks = 0;
                ULONG size = 0;
                if (TdhGetPropertySize(e, 0, nullptr, 1, &prop, &size) || size != sizeof(ticks) ||
                    TdhGetProperty(e, 0, nullptr, 1, &prop, size, reinterpret_cast<BYTE*>(&ticks))) { cursor.failed = true; return; }
                std::wcout << L' ' << ticks;
            }
            std::wcout << L'\n';
            return;
        }
        prop.PropertyName = reinterpret_cast<ULONG_PTR>(header ? L"BootTime" : L"ComputerName");
        prop.ArrayIndex = ULONG_MAX;
        ULONG size = 0;
        alignas(ULONGLONG) BYTE data[514]{};
        if (TdhGetPropertySize(e, 0, nullptr, 1, &prop, &size) || !size || size > 512 ||
            TdhGetProperty(e, 0, nullptr, 1, &prop, size, data)) { cursor.failed = true; return; }
        ULONGLONG start = 0;
        if (header && size != sizeof(start)) { cursor.failed = true; return; }
        if (header) { std::memcpy(&start, data, sizeof(start)); }
        auto match = header ? start == cursor.expectedStart : CompareStringOrdinal(
            reinterpret_cast<const wchar_t*>(data), -1, cursor.expectedComputer, -1, TRUE) == CSTR_EQUAL;
        std::wcout << (header ? L"header " : L"computer ") << cursor.ordinal << L' ' << match << L'\n';
    }

    std::vector<BYTE> DriverProperty(PEVENT_RECORD e, const wchar_t* name)
    {
        PROPERTY_DATA_DESCRIPTOR p{};
        p.PropertyName = reinterpret_cast<ULONG_PTR>(name);
        p.ArrayIndex = ULONG_MAX;
        DWORD size = 0;
        if (TdhGetPropertySize(e, 0, nullptr, 1, &p, &size) || !size || size > UINT16_MAX) { return {}; }
        std::vector<BYTE> data(size);
        if (TdhGetProperty(e, 0, nullptr, 1, &p, size, data.data())) { return {}; }
        return data;
    }

    void DriverOracle(PEVENT_RECORD e, Cursor& cursor)
    {
        static const GUID image = {0x2cb15d1d,0x5fc1,0x11d2,{0xab,0xe1,0x00,0xa0,0xc9,0x11,0xf5,0x18}};
        static const GUID merge = {0xb3e675d7,0x2554,0x4f18,{0x83,0x0b,0x27,0x62,0x73,0x25,0x60,0xde}};
        const auto& h = e->EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        const bool version = IsEqualGUID(h.ProviderId, merge) && op == 64 && !h.ProcessId;
        std::wstring name;
        if (version)
        {
            if (e->UserDataLength < 10 || e->UserDataLength % 2) { cursor.failed = true; return; }
            name.resize((e->UserDataLength - 8) / 2);
            std::memcpy(name.data(), static_cast<const BYTE*>(e->UserData) + 8, name.size() * 2);
            auto end = name.find(L'\0');
            if (end == name.npos) { cursor.failed = true; return; }
            name.resize(end);
        }
        else
        {
            if (!IsEqualGUID(h.ProviderId, image) || (op != 2 && op != 3 && op != 4 && op != 10)) { return; }
            const auto path = DriverProperty(e, L"FileName");
            if (path.size() < 2 || path.size() % 2 || path.back() || path[path.size() - 2]) { cursor.failed = true; return; }
            name.resize(path.size() / 2 - 1);
            if (!name.empty()) { std::memcpy(name.data(), path.data(), name.size() * 2); }
            const auto slash = name.find_last_of(L"\\/");
            if (slash != name.npos) { name.erase(0, slash + 1); }
        }
        if (_wcsicmp(name.c_str(), cursor.driverName)) { return; }
        ContentHash hash;
        if (!hash.Add(static_cast<const BYTE*>(e->UserData), e->UserDataLength)) { cursor.failed = true; return; }
        std::wcout << (version ? L"version " : L"loader ") << cursor.ordinal << L' ' << static_cast<unsigned>(op) << L' ' <<
            static_cast<unsigned>(h.EventDescriptor.Version) << L' ' << e->BufferContext.LoggerId << L' ' << e->UserDataLength <<
            L' ' << hash.Finish() << L' ' << h.TimeStamp.QuadPart;
        if (!version)
        {
            for (auto field : {L"ProcessId", L"ImageSize", L"TimeDateStamp", L"ImageChecksum", L"SignatureLevel", L"SignatureType"})
            {
                if (h.EventDescriptor.Version == 2 && (std::wstring_view(field) == L"SignatureLevel" || std::wstring_view(field) == L"SignatureType"))
                { std::wcout << L" -"; continue; }
                auto data = DriverProperty(e, field);
                uint64_t v = 0;
                if (data.empty() || data.size() > sizeof(v)) { cursor.failed = true; return; }
                std::memcpy(&v, data.data(), data.size());
                std::wcout << L' ' << v;
            }
        }
        std::wcout << L'\n';
    }

    void WINAPI Original(PEVENT_RECORD e)
    {
        auto& cursor = *static_cast<Cursor*>(e->UserContext);
        ++cursor.ordinal;
        if (cursor.driverName) { DriverOracle(e, cursor); return; }
        if (cursor.expectedStart || cursor.policyWindow) { BootOracle(e, cursor); return; }
        const auto& h = e->EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        if (cursor.processorOnly && (!IsEqualGUID(h.ProviderId, Config) || op != 35)) { return; }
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
        if (cursor.processorOnly)
        {
            PROPERTY_DATA_DESCRIPTOR vendor{};
            vendor.PropertyName = reinterpret_cast<ULONG_PTR>(L"VendorIdentifier");
            vendor.ArrayIndex = ULONG_MAX;
            BYTE data[32]{};
            ULONG bytes = 0;
            ContentHash propertyHash;
            if (TdhGetPropertySize(e, 0, nullptr, 1, &vendor, &bytes) || bytes != sizeof(data) ||
                TdhGetProperty(e, 0, nullptr, 1, &vendor, bytes, data) || !propertyHash.Add(data, bytes))
            { cursor.failed = true; }
            else { std::wcout << L" VendorIdentifierSha256=" << propertyHash.Finish(); }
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

    void VendorCases(bool includeVendors, bool driverWidths = false)
    {
        for (std::wstring name : {L"amd", L"different", L"missing", L"duplicate", L"conflict", L"other_logger",
            L"header_count", L"duplicate_header", L"cpu_other_logger", L"width32", L"wrong_width", L"duplicate_width",
            L"cpu_width", L"cpu_duplicate_width", L"version", L"short", L"index_range", L"unplaced", L"unplaced_short", L"empty",
            L"no_terminator", L"control", L"surrogate", L"custom_id", L"spaces", L"wrong_slot", L"padding",
            L"loss", L"rotation", L"budget"})
        {
            if (driverWidths && name != L"amd" && name != L"width32" && name != L"cpu_width" && name != L"cpu_duplicate_width")
            { continue; }
            etl_platform::Scan scan;
            if (includeVendors) { scan.processorVendors.emplace(); }
            const bool narrow = name == L"width32";
            const USHORT width = narrow ? EVENT_HEADER_FLAG_32_BIT_HEADER : EVENT_HEADER_FLAG_64_BIT_HEADER;
            TRACE_LOGFILE_HEADER api{};
            api.Version = 10; api.ProviderVersion = 10000; api.NumberOfProcessors = 2; api.PointerSize = narrow ? 4 : 8;
            TRACE_LOGFILE_HEADER64 header{};
            header.Version = api.Version; header.ProviderVersion = api.ProviderVersion;
            header.NumberOfProcessors = 2; header.PointerSize = api.PointerSize;
            if (narrow)
            {
                TRACE_LOGFILE_HEADER32 h32{};
                h32.Version = api.Version; h32.ProviderVersion = api.ProviderVersion;
                h32.NumberOfProcessors = 2; h32.PointerSize = 4;
                Row(scan, 1, true, 0, &h32, sizeof(h32), 8, 2, width);
            }
            else { Row(scan, 1, true, 0, &header, sizeof(header), 8, 2, width); }
            if (name == L"duplicate_header") { Row(scan, 2, true, 0, &header, sizeof(header), 8, 2, width); }
            if (name == L"header_count") { api.NumberOfProcessors = 3; }
            BYTE cpu[828]{};
            const auto cpuRow = [&](ULONG row, bool width32) {
                std::memset(cpu, 0, sizeof(cpu));
                cpu[4] = 2; cpu[width32 ? 808 : 816] = narrow ? 0 : 9;
                Row(scan, row, false, 10, cpu, width32 ? 820 : sizeof(cpu), name == L"cpu_other_logger" ? 9 : 8, 3,
                    width32 ? EVENT_HEADER_FLAG_32_BIT_HEADER : EVENT_HEADER_FLAG_64_BIT_HEADER);
            };
            cpuRow(3, narrow || name == L"cpu_width");
            if (name == L"cpu_duplicate_width") { cpuRow(4, true); }
            for (ULONG index = 0; index < 2; ++index)
            {
                if (index && name == L"missing") { break; }
                BYTE p[428]{};
                p[0] = static_cast<BYTE>(index && name == L"index_range" ? 2 : index);
                constexpr wchar_t amd[] = L"AuthenticAMD", intel[] = L"GenuineIntel";
                std::memcpy(p + 140, intel, sizeof(intel));
                std::memcpy(p + 396, index && name == L"different" ? intel : amd, sizeof(amd));
                if (name == L"empty" || name == L"wrong_slot") { std::memset(p + 396, 0, 32); }
                if (name == L"empty") { std::memset(p + 140, 0, 32); }
                if (name == L"no_terminator") { std::memset(p + 396, 65, 32); }
                if (name == L"control") { p[396] = 9; }
                if (name == L"surrogate") { p[397] = 0xdc; }
                if (name == L"custom_id") { constexpr WCHAR id[] = L"Acme \"\u03a9\""; std::memcpy(p + 396, id, sizeof(id)); }
                if (name == L"spaces") { constexpr WCHAR id[] = L"  Example  "; std::memcpy(p + 396, id, sizeof(id)); }
                if (name == L"padding") { p[426] = 'X'; }
                Row(scan, 5 + index, false, 35, p, name == L"short" ? 426 : sizeof(p),
                    index && name == L"other_logger" ? 9 : 8, name == L"version" ? 3 : 2,
                    index && name == L"wrong_width" ? EVENT_HEADER_FLAG_32_BIT_HEADER : width);
                if (index && (name == L"duplicate" || name == L"conflict" || name == L"duplicate_width"))
                {
                    if (name == L"conflict") { std::memcpy(p + 396, intel, sizeof(intel)); }
                    Row(scan, 7, false, 35, p, sizeof(p), 8, 2,
                        name == L"duplicate_width" ? EVENT_HEADER_FLAG_32_BIT_HEADER : width);
                }
            }
            if (name == L"unplaced") { BYTE p[428]{}; p[1] = 1; Row(scan, 8, false, 35, p, sizeof(p)); }
            if (name == L"unplaced_short") { ULONG index = 0; Row(scan, 8, false, 35, &index, sizeof(index)); }
            if (name == L"budget")
            {
                ULONG ci = 0;
                for (ULONG i = 10; i < 8300; ++i) { Row(scan, i, false, 29, &ci, sizeof(ci)); }
            }
            EtlCapabilityCoverage coverage;
            coverage.Accounting = etl_profile::BufferAccounting::Matched;
            if (name == L"loss") { coverage.EventsLost = 1; }
            if (name == L"rotation") { coverage.LogMode = EVENT_TRACE_FILE_MODE_NEWFILE; }
            if (driverWidths)
            {
                std::wcout << includeVendors << L' ' << name << L' ' << scan.Origin(api, coverage).cpuWidthConsistent << L'\n';
                continue;
            }
            bool complete = false;
            std::cout << mcpjson::WideToUtf8(name + L" " + scan.SourceJson(L"fixture", api, coverage, complete)) << '\n';
        }
    }

    int VbsBootMaps()
    {
        GUID provider = {0x15ca44ff,0x4d7a,0x4baa,{0xbb,0xa5,0x09,0x98,0x95,0x5e,0x53,0x1e}};
        ULONG size = 0;
        if (TdhEnumerateManifestProviderEvents(&provider, nullptr, &size) != ERROR_INSUFFICIENT_BUFFER) { return 1; }
        std::vector<BYTE> list(size);
        auto* events = reinterpret_cast<PROVIDER_EVENT_INFO*>(list.data());
        if (TdhEnumerateManifestProviderEvents(&provider, events, &size)) { return 1; }
        for (ULONG i = 0; i < events->NumberOfEvents; ++i)
        {
            auto descriptor = events->EventDescriptorsArray[i];
            if ((descriptor.Id != 153 && descriptor.Id != 156) || descriptor.Version) { continue; }
            ULONG bytes = 0;
            if (TdhGetManifestEventInformation(&provider, &descriptor, nullptr, &bytes) != ERROR_INSUFFICIENT_BUFFER) { return 1; }
            std::vector<BYTE> buffer(bytes);
            auto* info = reinterpret_cast<TRACE_EVENT_INFO*>(buffer.data());
            if (TdhGetManifestEventInformation(&provider, &descriptor, info, &bytes) || info->TopLevelPropertyCount != 3) { return 1; }
            EVENT_RECORD row{};
            row.EventHeader.ProviderId = provider; row.EventHeader.EventDescriptor = descriptor;
            for (ULONG j = 0; j < info->TopLevelPropertyCount; ++j)
            {
                const auto& field = info->EventPropertyInfoArray[j];
                const auto name = reinterpret_cast<wchar_t*>(buffer.data() + field.NameOffset);
                if (field.nonStructType.InType != TDH_INTYPE_UINT32) { return 1; }
                std::cout << descriptor.Id << '\t' << mcpjson::WideToUtf8(name) << "\tuint32\n";
                if (!field.nonStructType.MapNameOffset) { continue; }
                const auto mapName = reinterpret_cast<wchar_t*>(buffer.data() + field.nonStructType.MapNameOffset);
                ULONG mapBytes = 0;
                if (TdhGetEventMapInformation(&row, mapName, nullptr, &mapBytes) != ERROR_INSUFFICIENT_BUFFER) { return 1; }
                std::vector<BYTE> storage(mapBytes);
                auto* map = reinterpret_cast<EVENT_MAP_INFO*>(storage.data());
                if (TdhGetEventMapInformation(&row, mapName, map, &mapBytes)) { return 1; }
                for (ULONG k = 0; k < map->EntryCount; ++k)
                {
                    const auto& entry = map->MapEntryArray[k];
                    const auto label = reinterpret_cast<wchar_t*>(storage.data() + entry.OutputOffset);
                    std::cout << descriptor.Id << '\t' << mcpjson::WideToUtf8(name) << '\t' << entry.Value << '\t' << mcpjson::WideToUtf8(label) << '\n';
                }
            }
        }
        return 0;
    }

    enum class BootCaseKind { Revision, Policy, Whql, Wininit, VbsBoot, Bcd, DriverLoad };
    void BootCases(BootCaseKind kind = BootCaseKind::Revision)
    {
        std::vector<std::wstring> names{L"match", L"zero_revision", L"one_tick", L"other_host", L"short_host", L"case",
            L"wrong_build", L"wrong_minor", L"mixed_hosts", L"other_logger", L"loss", L"duplicate", L"api_time",
            L"unterminated", L"skipped", L"private_header", L"rotation", L"width32"};
        if (kind != BootCaseKind::Revision)
        {
            names = {L"match", L"at_boot", L"before_boot", L"at_start", L"at_end", L"after_end", L"end_disagrees", L"reversed",
                L"other_host", L"short_host", L"case", L"mixed_hosts", L"other_logger", L"loss", L"duplicate",
                L"api_time", L"unterminated", L"skipped", L"private_header", L"rotation", L"width32", L"mixed_width", L"cpu_width"};
            if (kind == BootCaseKind::Policy) { names.push_back(L"nonzero"); }
            else if (kind == BootCaseKind::DriverLoad)
            {
                names.insert(names.end(), {L"straddles_boot", L"straddles_start", L"last_millisecond", L"load_before_boot",
                    L"header_before_load", L"no_load_time", L"reference_match", L"reference_differs", L"reference_unavailable",
                    L"no_flat_hash", L"ambiguous_hash", L"other_driver", L"unsigned", L"unknown_signature", L"missing_record", L"no_archive"});
            }
            else if (kind == BootCaseKind::Bcd)
            { names.insert(names.end(), {L"other_settings", L"unknown_id", L"wrong_domain", L"unparsed_token",
                L"missing_audit", L"unavailable_archive", L"interrupted_lookup"}); }
            else if (kind == BootCaseKind::VbsBoot)
            {
                names.insert(names.end(), {L"disabled", L"nonzero", L"warning", L"unknown_reason", L"unknown_bits", L"gap", L"interrupted",
                    L"wrong_build", L"wrong_minor", L"one_tick", L"no_anchor", L"no_policy", L"policy_other_host"});
                for (DWORD i : {0u,1u,2u,3u,4u,5u,6u,7u,8u,100u,101u,102u,103u,104u,105u})
                { names.push_back(L"reason_" + std::to_wstring(i)); }
                for (DWORD bit : {0u,1u,2u,4u,8u,16u,32u,64u,128u,256u,512u,1024u,8192u})
                { names.push_back(L"flag_" + std::to_wstring(bit)); }
            }
            else if (kind == BootCaseKind::Wininit)
            { names.insert(names.end(), {L"all_kinds", L"config_only", L"unknown_config", L"mixed_hosts_in_selection", L"past_end_in_selection",
                L"missing_in_selection", L"unavailable_archive", L"incomplete_lookups"}); }
            else { names.insert(names.end(), {L"enforced", L"two_agree", L"opposite_first", L"opposite_last", L"opposite_partial",
                L"unclassified", L"no_anchor", L"changed_anchor", L"exact_limit", L"over_limit", L"deadline", L"no_history"}); }
        }
        for (const auto& name : names)
        {
            etl_platform::Scan scan;
            scan.bootTrace.emplace();
            TRACE_LOGFILE_HEADER api{};
            const bool narrow = name == L"width32";
            const USHORT widthFlag = narrow ? EVENT_HEADER_FLAG_32_BIT_HEADER : EVENT_HEADER_FLAG_64_BIT_HEADER;
            api.Version = 10; api.ProviderVersion = 10000; api.NumberOfProcessors = 1; api.PointerSize = narrow ? 4 : 8;
            api.StartTime.QuadPart = 900; api.BootTime.QuadPart = 100;
            api.EndTime.QuadPart = name == L"reversed" ? 899 : 1000;
            if (kind == BootCaseKind::DriverLoad)
            {
                api.BootTime.QuadPart = 1000000 + (name == L"straddles_boot" ? 1 : 0);
                api.StartTime.QuadPart = 9000000 + (name == L"straddles_start" ? 1 : 0);
                api.EndTime.QuadPart = api.EndTime.QuadPart * 10000 + (name == L"last_millisecond" ? 9999 : 0);
            }
            TRACE_LOGFILE_HEADER64 head{};
            head.Version = api.Version; head.ProviderVersion = api.ProviderVersion; head.NumberOfProcessors = 1;
            head.PointerSize = 8; head.StartTime = api.StartTime; head.BootTime = api.BootTime; head.EndTime = api.EndTime;
            if (narrow)
            {
                TRACE_LOGFILE_HEADER32 h32{};
                h32.Version = api.Version; h32.ProviderVersion = api.ProviderVersion; h32.NumberOfProcessors = 1;
                h32.PointerSize = 4; h32.StartTime = api.StartTime; h32.BootTime = api.BootTime; h32.EndTime = api.EndTime;
                Row(scan, 1, true, 0, &h32, sizeof(h32), 8, 2, widthFlag);
            }
            else { Row(scan, 1, true, 0, &head, sizeof(head), 8, name == L"private_header" ? 0 : 2); }
            if (name == L"duplicate") { Row(scan, 2, true, 0, &head, sizeof(head)); }
            if (name == L"api_time") { ++api.BootTime.QuadPart; }
            if (name == L"end_disagrees") { ++api.EndTime.QuadPart; }
            BYTE cpu[828]{};
            cpu[4] = 1; cpu[narrow ? 808 : 816] = narrow ? 0 : 9;
            constexpr wchar_t host[] = L"fixture.example";
            std::memcpy(cpu + 20, host, sizeof(host));
            if (name == L"unterminated") { std::memset(cpu + 20, 65, 512); }
            if (name != L"cpu_width") { Row(scan, 3, false, 10, cpu, narrow ? 820 : sizeof(cpu), name == L"other_logger" ? 9 : 8, 3, widthFlag); }
            if (name == L"mixed_width" || name == L"cpu_width")
            {
                cpu[808] = 9;
                Row(scan, 4, false, 10, cpu, 820, 8, 3, EVENT_HEADER_FLAG_32_BIT_HEADER);
            }
            if (name == L"mixed_hosts") { cpu[20] = 'X'; Row(scan, 4, false, 10, cpu, sizeof(cpu), 8, 3); }
            if (name == L"skipped")
            {
                BYTE v[4]{};
                for (ULONG i = 4; i < 8300; ++i) { Row(scan, i, false, 36, v, sizeof(v)); }
            }
            etl_platform::BootEvent ev;
            ev.status = L"read"; ev.pinnedAndStable = true; ev.record = 15;
            ev.values = etl_platform::BootValues{10, 0, 10000, 7, 100, host};
            if (name == L"wrong_build") { ++ev.values->build; }
            if (name == L"wrong_minor") { ++ev.values->minor; }
            if (name == L"one_tick") { ++ev.values->start; }
            if (name == L"zero_revision") { ev.values->revision = 0; }
            if (name == L"other_host") { ev.values->computer = L"another.example"; }
            if (name == L"short_host") { ev.values->computer = L"fixture"; }
            if (name == L"case") { ev.values->computer = L"FIXTURE.EXAMPLE"; }
            EtlCapabilityCoverage coverage;
            coverage.Accounting = etl_profile::BufferAccounting::Matched;
            if (name == L"loss") { ++coverage.EventsLost; }
            if (name == L"rotation") { coverage.LogMode = EVENT_TRACE_FILE_MODE_NEWFILE; }
            bool complete = false;
            const uint64_t eventTime = name == L"at_boot" ? 100 : name == L"before_boot" ? 99 : name == L"at_start" ? 900 :
                name == L"at_end" ? 1000 : name == L"after_end" ? 1001 : 500;
            if (kind == BootCaseKind::DriverLoad)
            {
                etl_platform::DriverLoadEvent load;
                load.record = 21; load.status = L"read"; load.pinnedAndStable = true;
                auto& v = load.values.emplace();
                v.eventId = 6; v.version = 4; v.xmlHash.assign(64, L'd'); v.computer = ev.values->computer;
                v.loadMillisecond = eventTime * 10000;
                v.time = *v.loadMillisecond;
                if (name == L"straddles_boot") { v.loadMillisecond = 1000000; }
                if (name == L"straddles_start") { v.loadMillisecond = 9000000; v.time = 9010000; }
                if (name == L"last_millisecond") { v.loadMillisecond = 10000000; v.time = 10009999; }
                if (name == L"load_before_boot") { v.loadMillisecond = 990000; }
                if (name == L"header_before_load") { --v.time; }
                if (name == L"no_load_time") { v.loadMillisecond.reset(); }
                v.imageLeaf = L"sample.sys"; v.signedText = L"true"; v.signature = L"Fixture"; v.signatureStatus = L"Valid";
                if (name == L"unsigned") { v.signedText = L"false"; v.signature = L"-"; v.signatureStatus = L"Unavailable"; }
                if (name == L"unknown_signature") { v.signedText = L"failed"; }
                v.hashStatus = L"decoded";
                const std::wstring sha(64, L'a');
                v.hashes.emplace_back(name == L"no_flat_hash" ? L"IMPHASH" : L"SHA256", name == L"no_flat_hash" ? std::wstring(32, L'a') : sha);
                if (name == L"ambiguous_hash") { v.hashStatus = L"duplicate_hash_algorithm"; v.hashes.clear(); }
                if (name == L"other_driver") { load.requestedName = L"other.sys"; }
                if (name.rfind(L"reference_", 0) == 0 || name == L"no_flat_hash")
                {
                    load.requestedName = L"SAMPLE.SYS";
                    load.referenceExpected = name == L"reference_differs" ? std::wstring(64, L'b') : sha;
                    load.referenceStable = name != L"reference_unavailable";
                    if (load.referenceStable) { load.referenceDigest = load.referenceExpected; }
                    load.referenceStatus = load.referenceStable ? L"read" : L"reference_unavailable";
                }
                if (name == L"missing_record") { load.values.reset(); load.status = L"record_not_found"; load.error = ERROR_NO_MORE_ITEMS; }
                if (name == L"no_archive") { load.values.reset(); load.pinnedAndStable = false; load.status = L"event_source_unavailable"; }
                std::wcout << name << L' ' << scan.SourceJson(L"fixture", api, coverage, complete, nullptr, nullptr, nullptr,
                    nullptr, nullptr, nullptr, nullptr, nullptr, &load) << L'\n';
            }
            else if (kind == BootCaseKind::Bcd)
            {
                etl_platform::BcdEvent audit;
                audit.record = 21;
                audit.status = L"read";
                audit.pinnedAndStable = true;
                auto& v = audit.values.emplace();
                v.eventId = 4826; v.time = eventTime; v.computer = ev.values->computer; v.xmlHash.assign(64, L'd');
                for (size_t i = 0; i < std::size(etl_platform::BcdFields); ++i)
                {
                    using Domain = etl_platform::BcdDomain;
                    const auto domain = etl_platform::BcdFields[i].domain;
                    if (domain == Domain::Switch) { v.messageIds[i] = name == L"other_settings" ? 1842 : 1843; }
                    if (domain == Domain::Access) { v.messageIds[i] = name == L"other_settings" ? 1847 : 1846; }
                    if (domain == Domain::Launch) { v.messageIds[i] = name == L"other_settings" ? 1848 : 1849; }
                }
                if (name == L"unknown_id") { v.messageIds[8] = MAXDWORD; }
                if (name == L"wrong_domain") { v.messageIds[8] = 1849; }
                if (name == L"unparsed_token") { v.messageIds[8].reset(); }
                if (name == L"unavailable_archive") { audit.pinnedAndStable = false; audit.status = L"event_source_changed"; }
                if (name == L"missing_audit") { audit.values.reset(); audit.status = L"record_not_found"; audit.error = ERROR_NO_MORE_ITEMS; }
                if (name == L"interrupted_lookup") { audit.values.reset(); audit.status = L"event_query_failed"; audit.error = ERROR_TIMEOUT; }
                std::wcout << name << L' ' << scan.SourceJson(L"fixture", api, coverage, complete, nullptr, nullptr, nullptr,
                    nullptr, nullptr, nullptr, nullptr, &audit) << L'\n';
            }
            else if (kind == BootCaseKind::VbsBoot)
            {
                auto& p = ev.vbs.emplace();
                p.record = 18; p.status = L"read"; p.readsComplete = name != L"interrupted";
                p.interval = name == L"gap" ? L"record_not_found" : L"continuous_saved_system_records";
                auto& v = p.values.emplace();
                v.time = eventTime; v.computer = name == L"policy_other_host" ? L"elsewhere.example" : ev.values->computer;
                v.eventId = name == L"warning" ? 156 : 153; v.xmlHash.assign(64, L'b');
                v.status = name == L"nonzero" ? 0xc0000001 : 0;
                v.reason = name == L"unknown_reason" ? 99 : name == L"disabled" ? 4 : 100;
                v.policy = name == L"unknown_bits" ? 0x80002283 : 0x2283;
                if (name.compare(0, 7, L"reason_") == 0) { v.reason = std::stoul(name.substr(7)); }
                if (name.compare(0, 5, L"flag_") == 0) { v.policy = std::stoul(name.substr(5)); }
                if (name == L"no_anchor") { ev.values.reset(); ev.status = L"record_not_found"; p.interval = L"endpoints_unavailable"; }
                if (name == L"no_policy") { p.values.reset(); p.status = L"record_not_found"; p.interval = L"endpoints_unavailable"; }
                std::wcout << name << L' ' << scan.SourceJson(L"fixture", api, coverage, complete, &ev) << L'\n';
            }
            else if (kind == BootCaseKind::Policy)
            {
                etl_platform::CiPolicyEvent row;
                row.pinnedAndStable = true; row.record = 22; row.status = L"read";
                auto& fields = row.values.emplace();
                fields.computer = ev.values->computer;
                fields.version = 2; fields.options = 0x80000001; fields.optionsV2 = 0; fields.hash = L"0080ff";
                fields.status = name == L"nonzero" ? 0xc0000001 : 0;
                fields.time = eventTime;
                std::wcout << name << L' ' << scan.SourceJson(L"fixture", api, coverage, complete, nullptr, nullptr, &row) << L'\n';
            }
            else if (kind == BootCaseKind::Wininit)
            {
                etl_platform::WininitArchive archive;
                archive.pinnedAndStable = name != L"unavailable_archive";
                archive.readsComplete = archive.pinnedAndStable && name != L"incomplete_lookups";
                archive.status = !archive.pinnedAndStable ? L"event_source_unavailable" :
                    archive.readsComplete ? L"read" : L"record_lookup_deadline";
                const auto append = [&](unsigned id) {
                    auto& row = archive.rows.emplace_back();
                    row.record = 20 + archive.rows.size();
                    row.status = L"read";
                    auto& v = row.values.emplace();
                    v.eventId = id; v.time = eventTime; v.computer = ev.values->computer;
                    v.xmlHash.assign(64, L'a');
                    if (id == 14) { v.config = name == L"unknown_config" ? 3 : 2; v.testMode = 0; v.autoEnabled = 1; }
                    if (id == 16 || id == 17) { v.level = 0xc0000001; }
                };
                append(14);
                if (name != L"config_only" && name != L"unknown_config")
                {
                    append(15);
                    auto& second = archive.rows.back();
                    if (name == L"mixed_hosts_in_selection") { second.values->computer = L"other.example"; }
                    if (name == L"past_end_in_selection") { second.values->time = 1001; }
                    if (name == L"missing_in_selection") { second.values.reset(); second.status = L"record_not_found"; }
                    if (name == L"all_kinds") { append(13); append(16); append(17); }
                }
                std::wcout << name << L' ' << scan.SourceJson(L"fixture", api, coverage, complete,
                    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &archive) << L'\n';
            }
            else if (kind == BootCaseKind::Whql)
            {
                etl_platform::WhqlEvent row;
                row.pinnedAndStable = true; row.record = 22; row.status = L"read";
                auto& fields = row.values.emplace();
                fields.eventId = name == L"enforced" || name == L"opposite_last" ? 3084 : 3085;
                fields.computer = ev.values->computer; fields.time = eventTime;
                fields.settings = 0x80000001; fields.exemption = 255;
                if (name != L"no_history" && scan.bootTrace->BoundsMatch(api) && fields.time >= 100 && fields.time <= 1000)
                {
                    auto& history = row.history.emplace();
                    auto other = fields;
                    other.eventId = fields.Enforced() ? 3085 : 3084; other.time = 600;
                    auto observe = [&](uint64_t record, const etl_platform::WhqlValues& v) {
                        history.TakeCandidate();
                        history.Observe(record, v, row.record, fields);
                    };
                    if (name == L"opposite_first") { observe(21, other); }
                    if (name == L"changed_anchor") { observe(22, other); }
                    else if (name != L"no_anchor") { observe(22, fields); }
                    if (name == L"opposite_last" || name == L"opposite_partial") { observe(24, other); }
                    if (name == L"two_agree") { other.eventId = fields.eventId; other.settings = 0; observe(24, other); }
                    if (name == L"unclassified") { history.TakeCandidate(); history.Unresolved(23, L"unsupported_event_template"); }
                    if (name == L"exact_limit" || name == L"over_limit")
                    {
                        while (history.examined < history.MaxCandidates) { history.TakeCandidate(); }
                        if (name == L"over_limit") { history.TakeCandidate(); }
                    }
                    if (name == L"deadline" || name == L"opposite_partial") { history.failure = L"deadline_reached"; }
                    history.exhausted = !history.failure;
                }
                std::wcout << name << L' ' << scan.SourceJson(L"fixture", api, coverage, complete, nullptr, nullptr, nullptr, &row) << L'\n';
            }
            else { std::wcout << name << L' ' << scan.SourceJson(L"fixture", api, coverage, complete, &ev) << L'\n'; }
        }
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 1) { Cases(); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--vendor-cases") { VendorCases(true); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--vendor-base-cases") { VendorCases(false); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--driver-cpu-widths") { VendorCases(false, true); VendorCases(true, true); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--boot-cases") { BootCases(); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--vbs-boot-cases") { BootCases(BootCaseKind::VbsBoot); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--bcd-cases") { BootCases(BootCaseKind::Bcd); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--driver-load-cases") { BootCases(BootCaseKind::DriverLoad); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--vbs-boot-maps") { return VbsBootMaps(); }
    if (argc == 2 && std::wstring(argv[1]) == L"--wininit-cases") { BootCases(BootCaseKind::Wininit); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--policy-cases") { BootCases(BootCaseKind::Policy); return 0; }
    if (argc == 2 && std::wstring(argv[1]) == L"--whql-cases") { BootCases(BootCaseKind::Whql); return 0; }
    Cursor cursor;
    const bool bootOracle = argc == 3 && std::wstring(argv[1]) == L"--boot-rows";
    cursor.policyWindow = argc == 3 && std::wstring(argv[1]) == L"--policy-rows";
    cursor.processorOnly = argc == 3 && std::wstring(argv[1]) == L"--processor-rows";
    if (argc == 4 && std::wstring(argv[1]) == L"--driver-rows") { cursor.driverName = argv[2]; }
    if (argc != 2 && !bootOracle && !cursor.policyWindow && !cursor.processorOnly && !cursor.driverName) { return 2; }
    if (bootOracle || cursor.policyWindow)
    {
        wchar_t time[24]{};
        const auto n = GetEnvironmentVariableW(L"KN_TEST_BOOT_COMPUTER", cursor.expectedComputer, 256);
        const auto t = GetEnvironmentVariableW(L"KN_TEST_BOOT_FILETIME", time, 24);
        if (!n || n >= 256 || (bootOracle && (!t || t >= 24 || !(cursor.expectedStart = _wcstoui64(time, nullptr, 10))))) { return 2; }
    }
    EVENT_TRACE_LOGFILEW log{};
    log.LogFileName = argv[argc - 1];
    log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    log.EventRecordCallback = Original;
    log.Context = &cursor;
    auto trace = OpenTraceW(&log);
    if (trace == INVALID_PROCESSTRACE_HANDLE) { return 1; }
    const auto status = ProcessTrace(&trace, 1, nullptr, nullptr);
    CloseTrace(trace);
    return status || cursor.failed ? 1 : 0;
}
