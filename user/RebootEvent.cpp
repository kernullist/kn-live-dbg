#include "RebootEvent.h"
#include "WheaEvent.h"
#include "WerReports.h"
#include "McpJson.h"
#include "SavedEtlInput.h"
#include "EtlBootEvent.h"
#include "CiSigningEvent.h"

#include <winevt.h>
#include <objbase.h>
#include <algorithm>
#include <cstring>
#include <memory>
#include <set>
#include <string_view>
#include <type_traits>
#include <vector>

#pragma comment(lib, "wevtapi.lib")

namespace
{
    using EventHandle = std::unique_ptr<void, decltype(&EvtClose)>;
    using mcpjson::Quote;
    constexpr uint64_t MaxLogBytes = 256ull << 20;
    constexpr DWORD MaxRenderedBytes = 256u << 10;

    const wchar_t* CheckArchive(const etl_profile::SavedEtlInput& archive, const std::wstring& pin,
        std::wstring& digest, uint64_t& bytes)
    {
        digest = archive.File.Sha256;
        bytes = archive.File.Bytes();
        if (digest != pin) { return L"event_digest_mismatch"; }
        std::array<char, 8> signature{};
        DWORD used = 0;
        if (!approved_file::ReadAt(archive.File.Handle(), 0, signature.data(), static_cast<DWORD>(signature.size()), &used) ||
            used != signature.size() || std::memcmp(signature.data(), "ElfFile", signature.size()) != 0)
        { return L"unsupported_event_archive"; }
        return nullptr;
    }

    const wchar_t* OpenEventArchive(etl_profile::SavedEtlInput& archive, const std::wstring& name, const std::wstring& pin,
        std::wstring& digest, uint64_t& bytes, std::optional<DWORD>* error, bool admitted = false)
    {
        if (admitted)
        {
            if (!name.empty() || archive.PinnedVolumePath().empty()) { return L"event_source_unavailable"; }
            return CheckArchive(archive, pin, digest, bytes);
        }
        DWORD code = 0;
        if (!archive.Open(name, MaxLogBytes, error ? &code : nullptr))
        {
            if (error && code) { *error = code; }
            return L"event_source_unavailable";
        }
        return CheckArchive(archive, pin, digest, bytes);
    }

    std::wstring RecordIdQuery(uint64_t first, uint64_t last, bool quotedId = false)
    {
        if (last == UINT64_MAX)
        {
            // Windows rejects the maximum numeric literal and quoted equality can miss a stored record.
            // The admitted first ID is positive, so this includes exactly [first, UINT64_MAX].
            return L"*[System[EventRecordID > " + std::to_wstring(first - 1) + L"]]";
        }
        const auto decimal = std::to_wstring(first);
        if (first == last)
        {
            return L"*[System[EventRecordID=" + (quotedId ? L"'" + decimal + L"'" : decimal) + L"]]";
        }
        return L"*[System[(EventRecordID >= " + decimal + L" and EventRecordID <= " + std::to_wstring(last) + L")]]";
    }

    struct SelectedRecord
    {
        EventHandle query{nullptr, EvtClose}, event{nullptr, EvtClose};
        const wchar_t* Open(const std::wstring& path, uint64_t id, std::optional<DWORD>& error, bool quotedId = false, ULONGLONG deadline = 0)
        {
            const auto filter = RecordIdQuery(id, id, quotedId);
            query.reset(EvtQuery(nullptr, path.c_str(), filter.c_str(), EvtQueryFilePath | EvtQueryForwardDirection));
            if (!query) { error = GetLastError(); return L"event_query_failed"; }
            EVT_HANDLE raw = nullptr;
            DWORD count = 0;
            const auto next = [&] {
                DWORD wait = 5000;
                if (deadline)
                {
                    const auto now = GetTickCount64();
                    if (now >= deadline) { SetLastError(ERROR_TIMEOUT); return FALSE; }
                    wait = static_cast<DWORD>((std::min<ULONGLONG>)(wait, deadline - now));
                }
                return EvtNext(query.get(), 1, &raw, wait, 0, &count);
            };
            if (!next())
            {
                error = GetLastError();
                return *error == ERROR_NO_MORE_ITEMS ? L"record_not_found" : L"event_query_failed";
            }
            event.reset(raw);
            if (!event || count != 1) { return L"event_query_failed"; }
            raw = nullptr;
            if (next())
            {
                EventHandle other(raw, EvtClose);
                return L"ambiguous_record_id";
            }
            const DWORD end = GetLastError();
            if (end != ERROR_NO_MORE_ITEMS) { error = end; return L"event_query_failed"; }
            return nullptr;
        }
    };

    void ReadFileTime(EVT_HANDLE event, EVT_HANDLE context, std::optional<uint64_t>& time, std::optional<DWORD>& error)
    {
        EVT_VARIANT value{};
        DWORD used = 0, count = 0;
        if (!EvtRender(context, event, EvtRenderEventValues, sizeof(value), &value, &used, &count))
        { error = GetLastError(); return; }
        if (used != sizeof(value) || count != 1 || value.Type != EvtVarTypeFileTime)
        { error = ERROR_INVALID_DATA; return; }
        time = value.FileTimeVal;
    }

    void ReadEventTime(EVT_HANDLE event, RebootEventComparison& result)
    {
        LPCWSTR path = L"Event/System/TimeCreated/@SystemTime";
        EventHandle context(EvtCreateRenderContext(1, &path, EvtRenderContextValues), EvtClose);
        if (!context) { result.timeError = GetLastError(); return; }
        ReadFileTime(event, context.get(), result.typedFileTime, result.timeError);
    }

    const wchar_t* RenderXml(EVT_HANDLE event, std::vector<wchar_t>& xml, std::optional<DWORD>& error)
    {
        DWORD size = 0, properties = 0;
        if (EvtRender(nullptr, event, EvtRenderEventXml, 0, nullptr, &size, &properties)) { return L"event_render_failed"; }
        const DWORD probe = GetLastError();
        if (probe != ERROR_INSUFFICIENT_BUFFER) { error = probe; return L"event_render_failed"; }
        if (size > MaxRenderedBytes || size < 2 * sizeof(wchar_t) || size % sizeof(wchar_t)) { return L"event_render_size_invalid"; }
        xml.resize(size / sizeof(wchar_t));
        DWORD used = 0;
        if (!EvtRender(nullptr, event, EvtRenderEventXml, size, xml.data(), &used, &properties))
        { error = GetLastError(); return L"event_render_failed"; }
        if (used != size || xml.back() != L'\0' || std::find(xml.begin(), xml.end() - 1, L'\0') != xml.end() - 1)
        { return L"event_render_size_invalid"; }
        return nullptr;
    }

    const wchar_t* ReadChange(EVT_HANDLE event, EVT_HANDLE times, RebootClockChange& change)
    {
        std::vector<wchar_t> xml;
        if (auto failure = RenderXml(event, xml, change.error)) { return failure; }
        const auto xmlStatus = DecodeRebootClockChange(reinterpret_cast<const BYTE*>(xml.data()),
            static_cast<UINT>((xml.size() - 1) * sizeof(wchar_t)), change);
        EVT_VARIANT values[2]{};
        DWORD used = 0, count = 0;
        if (!EvtRender(times, event, EvtRenderEventValues, sizeof(values), values, &used, &count))
        { change.error = GetLastError(); return xmlStatus ? xmlStatus : L"clock_render_failed"; }
        if (used == sizeof(values) && count == 2)
        {
            if (values[0].Type == EvtVarTypeFileTime) { change.typedOldTime = values[0].FileTimeVal; }
            if (values[1].Type == EvtVarTypeFileTime) { change.typedNewTime = values[1].FileTimeVal; }
        }
        if (xmlStatus) { return xmlStatus; }
        if (!change.typedOldTime || !change.typedNewTime) { return L"clock_fields_unavailable"; }
        return change.typedOldTime == change.oldTime && change.typedNewTime == change.newTime ? L"observed" : L"clock_fields_conflict";
    }

    const wchar_t* ReadBootStart(EVT_HANDLE event, EVT_HANDLE context, RebootBootStart& start)
    {
        std::vector<wchar_t> xml;
        if (auto failure = RenderXml(event, xml, start.error)) { return failure; }
        const auto xmlStatus = DecodeRebootBootStart(reinterpret_cast<const BYTE*>(xml.data()),
            static_cast<UINT>((xml.size() - 1) * sizeof(wchar_t)), start);
        if (context) { ReadFileTime(event, context, start.typedTime, start.error); }
        if (xmlStatus) { return xmlStatus; }
        if (!start.typedTime) { return L"start_time_unavailable"; }
        return start.xmlTime == start.typedTime ? L"observed" : L"start_time_conflict";
    }

    bool RenderValues(EVT_HANDLE context, EVT_HANDLE event, std::vector<EVT_VARIANT>& values, std::optional<DWORD>& error,
        DWORD expectedCount = EvtSystemPropertyIdEND, DWORD limit = 65536, DWORD* renderedBytes = nullptr)
    {
        DWORD used = 0, count = 0;
        auto render = [&] { return EvtRender(context, event, EvtRenderEventValues,
            static_cast<DWORD>(values.size() * sizeof(EVT_VARIANT)), values.data(), &used, &count); };
        if (!render())
        {
            DWORD code = GetLastError();
            if (code != ERROR_INSUFFICIENT_BUFFER || used > limit) { error = code; return false; }
            values.resize((used + sizeof(EVT_VARIANT) - 1) / sizeof(EVT_VARIANT));
            if (!render()) { error = GetLastError(); return false; }
        }
        if (count != expectedCount || used < count * sizeof(EVT_VARIANT) || used > values.size() * sizeof(EVT_VARIANT))
        { error = ERROR_INVALID_DATA; return false; }
        if (renderedBytes) { *renderedBytes = used; }
        return true;
    }

    std::wstring_view EventString(const EVT_VARIANT& value)
    {
        return value.Type == EvtVarTypeString && value.StringVal ? value.StringVal : L"";
    }

    using etl_platform::GeneralGuid;
    using etl_platform::PowerGuid;
    constexpr GUID SystemWerGuid = {0xabce23e7,0xde45,0x4366,{0x86,0x31,0x84,0xfa,0x6c,0x52,0x59,0x52}};
    constexpr GUID ApplicationWerGuid = {0x0ead09bd,0x2157,0x539a,{0x8d,0x6d,0xc8,0x7f,0x95,0xb6,0x4d,0x70}};

    bool MatchesGuid(const EVT_VARIANT& value, const GUID& expected)
    {
        return value.Type == EvtVarTypeGuid && value.GuidVal && IsEqualGUID(*value.GuidVal, expected);
    }

    const wchar_t* ReadBootFields(EVT_HANDLE event, etl_platform::BootEvent& result)
    {
        EventHandle sys(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
        if (!sys) { result.error = GetLastError(); return L"event_render_failed"; }
        std::vector<EVT_VARIANT> metadata(EvtSystemPropertyIdEND);
        if (!RenderValues(sys.get(), event, metadata, result.error)) { return L"event_render_failed"; }
        if (!MatchesGuid(metadata[EvtSystemProviderGuid], GeneralGuid) ||
            EventString(metadata[EvtSystemProviderName]) != L"Microsoft-Windows-Kernel-General" ||
            EventString(metadata[EvtSystemChannel]) != L"System") { return L"different_event_source"; }
        if (metadata[EvtSystemEventID].Type != EvtVarTypeUInt16 || metadata[EvtSystemEventID].UInt16Val != 12 ||
            metadata[EvtSystemVersion].Type != EvtVarTypeByte || metadata[EvtSystemVersion].ByteVal != 0)
        { return L"unsupported_event_template"; }
        if (metadata[EvtSystemEventRecordId].Type != EvtVarTypeUInt64 ||
            metadata[EvtSystemEventRecordId].UInt64Val != result.record) { return L"record_id_mismatch"; }

        std::vector<wchar_t> xml;
        if (auto failure = RenderXml(event, xml, result.error)) { return failure; }
        etl_platform::BootValues fields;
        if (auto failure = etl_platform::DecodeBootRevisionXml(reinterpret_cast<const BYTE*>(xml.data()),
            static_cast<UINT>((xml.size() - 1) * sizeof(wchar_t)), result.record, fields)) { return failure; }
        EventHandle body(EvtCreateRenderContext(0, nullptr, EvtRenderContextUser), EvtClose);
        if (!body) { result.error = GetLastError(); return L"event_render_failed"; }
        EVT_VARIANT values[7]{};
        DWORD used = 0, count = 0;
        if (!EvtRender(body.get(), event, EvtRenderEventValues, sizeof(values), values, &used, &count))
        { result.error = GetLastError(); return L"boot_fields_unavailable"; }
        if (count != 7 || used != sizeof(values) || values[0].Type != EvtVarTypeUInt32 ||
            values[1].Type != EvtVarTypeUInt32 || values[2].Type != EvtVarTypeUInt32 ||
            values[3].Type != EvtVarTypeUInt32 || values[4].Type != EvtVarTypeUInt16 ||
            values[5].Type != EvtVarTypeUInt32 || values[6].Type != EvtVarTypeFileTime)
        { return L"unsupported_event_template"; }
        if (fields.major != values[0].UInt32Val || fields.minor != values[1].UInt32Val ||
            fields.build != values[2].UInt32Val || fields.revision != values[3].UInt32Val ||
            fields.start != values[6].FileTimeVal || EventString(metadata[EvtSystemComputer]) != fields.computer)
        { return L"event_fields_disagree"; }
        result.values = std::move(fields);
        return L"read";
    }

    template<class Event, class Fields, class Check>
    const wchar_t* ReadManifestFields(EVT_HANDLE event, const std::vector<EVT_VARIANT>& meta, Event& result,
        const wchar_t* (*decode)(const BYTE*, UINT, uint64_t, Fields&), Check check,
        const etl_platform::ManifestProvider& provider = etl_platform::CodeIntegrityManifest)
    {
        if (!MatchesGuid(meta[EvtSystemProviderGuid], provider.guid) || EventString(meta[EvtSystemProviderName]) != provider.name ||
            EventString(meta[EvtSystemChannel]) != provider.channel) { return L"different_event_source"; }
        if (meta[EvtSystemEventID].Type != EvtVarTypeUInt16 || meta[EvtSystemVersion].Type != EvtVarTypeByte ||
            !Fields::Supports(meta[EvtSystemEventID].UInt16Val, meta[EvtSystemVersion].ByteVal))
        { return L"unsupported_event_template"; }
        if (meta[EvtSystemEventRecordId].Type != EvtVarTypeUInt64 || meta[EvtSystemEventRecordId].UInt64Val != result.record)
        { return L"record_id_mismatch"; }

        std::vector<wchar_t> xml;
        if (auto failure = RenderXml(event, xml, result.error)) { return failure; }
        Fields fields;
        if (auto failure = decode(reinterpret_cast<const BYTE*>(xml.data()),
            static_cast<UINT>((xml.size() - 1) * sizeof(wchar_t)), result.record, fields)) { return failure; }
        if (fields.eventId != meta[EvtSystemEventID].UInt16Val || fields.version != meta[EvtSystemVersion].ByteVal ||
            meta[EvtSystemTimeCreated].Type != EvtVarTypeFileTime ||
            meta[EvtSystemTimeCreated].FileTimeVal != fields.time || EventString(meta[EvtSystemComputer]) != fields.computer)
        { return L"event_fields_disagree"; }
        if constexpr (std::is_same_v<Fields, etl_platform::CiSigningXml>)
        {
            GUID activity{};
            if (FAILED(CLSIDFromString((L"{" + fields.activity + L"}").c_str(), &activity)) ||
                !MatchesGuid(meta[EvtSystemActivityID], activity)) { return L"event_activity_disagrees"; }
        }

        EventHandle body(EvtCreateRenderContext(0, nullptr, EvtRenderContextUser), EvtClose);
        if (!body) { result.error = GetLastError(); return L"event_render_failed"; }
        const DWORD count = fields.PropertyCount();
        std::vector<EVT_VARIANT> v((std::max)(count, 1ul));
        if (!RenderValues(body.get(), event, v, result.error, count, MaxRenderedBytes))
        { return std::is_same_v<Fields, etl_platform::WininitValues> ? L"wininit_fields_unavailable" : L"policy_fields_unavailable"; }
        if (auto failure = check(fields, v.data(), count)) { return failure; }
        result.values.emplace(std::move(fields));
        return L"read";
    }

    template<class Event, class Fields, class Check>
    const wchar_t* ReadManifestRecord(EVT_HANDLE event, Event& result, const wchar_t* (*decode)(const BYTE*, UINT, uint64_t, Fields&),
        Check check, const etl_platform::ManifestProvider& provider = etl_platform::CodeIntegrityManifest)
    {
        EventHandle sys(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
        if (!sys) { result.error = GetLastError(); return L"event_render_failed"; }
        std::vector<EVT_VARIANT> meta(EvtSystemPropertyIdEND);
        if (!RenderValues(sys.get(), event, meta, result.error)) { return L"event_render_failed"; }
        return ReadManifestFields(event, meta, result, decode, check, provider);
    }

    void ReadSigningGroup(const std::wstring& path, etl_platform::CiEvaluation& selected)
    {
        using namespace etl_platform;
        auto& group = selected.group.emplace();
        const auto& anchor = *selected.values;
        const auto id = L"{" + anchor.activity + L"}";
        GUID activity{};
        if (FAILED(CLSIDFromString(id.c_str(), &activity))) { group.failure = L"activity_id_unavailable"; return; }
        const auto filter = L"*[System[Correlation[@ActivityID='" + id + L"']]]";
        EventHandle query(EvtQuery(nullptr, path.c_str(), filter.c_str(), EvtQueryFilePath | EvtQueryForwardDirection), EvtClose);
        if (!query) { group.error = GetLastError(); group.failure = L"activity_query_failed"; return; }
        EventHandle sys(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
        if (!sys) { group.error = GetLastError(); group.failure = L"activity_metadata_unavailable"; return; }
        std::vector<EVT_VARIANT> meta(EvtSystemPropertyIdEND);
        const auto deadline = GetTickCount64() + 15000;
        size_t retainedUnits = 0;
        for (;;)
        {
            const auto now = GetTickCount64();
            if (now >= deadline) { group.failure = L"activity_deadline_reached"; return; }
            DWORD n = 0;
            EVT_HANDLE raw = nullptr;
            if (!EvtNext(query.get(), 1, &raw, static_cast<DWORD>(deadline - now), 0, &n))
            {
                const DWORD code = GetLastError();
                if (code == ERROR_NO_MORE_ITEMS) { group.exhausted = true; }
                else { group.error = code; group.failure = code == ERROR_TIMEOUT ? L"activity_deadline_reached" : L"activity_query_failed"; }
                return;
            }
            EventHandle row(raw, EvtClose);
            if (n != 1 || !row) { group.failure = L"activity_query_failed"; return; }
            if (group.examined == CiSigningGroup::MaxRecords) { group.failure = L"activity_record_limit"; return; }
            ++group.examined;
            if (!RenderValues(sys.get(), row.get(), meta, group.error)) { group.failure = L"activity_metadata_unavailable"; return; }
            const auto host = EventString(meta[EvtSystemComputer]), channel = EventString(meta[EvtSystemChannel]);
            const auto name = EventString(meta[EvtSystemProviderName]);
            const auto& guid = meta[EvtSystemProviderGuid];
            const bool haveGuid = guid.Type == EvtVarTypeGuid && guid.GuidVal;
            const bool ciGuid = MatchesGuid(guid, CiProvider);
            const auto hostComparison = host.empty() ? 0 : CompareStringOrdinal(host.data(), -1, anchor.computer.c_str(), -1, TRUE);
            if ((!channel.empty() && channel != CiChannel) || (!name.empty() && name != CiName && haveGuid && !ciGuid) ||
                hostComparison == CSTR_LESS_THAN || hostComparison == CSTR_GREATER_THAN) { ++group.outside; continue; }
            const auto& number = meta[EvtSystemEventID];
            const auto& seq = meta[EvtSystemEventRecordId];
            const auto record = seq.Type == EvtVarTypeUInt64 ? seq.UInt64Val : 0;
            if (!record || channel != CiChannel || name != CiName || !ciGuid || hostComparison != CSTR_EQUAL ||
                number.Type != EvtVarTypeUInt16 || !MatchesGuid(meta[EvtSystemActivityID], activity))
            { group.Unresolved(record, L"activity_metadata_unqualified"); continue; }
            if (number.UInt16Val != 3089 && !CiSigningRecord::Decision(number.UInt16Val))
            {
                if (!group.otherEvents++) { group.firstOtherRecord = record; group.firstOtherEvent = number.UInt16Val; }
                continue;
            }
            ArchivedEvent<CiSigningRecord> member;
            member.record = record;
            const auto issue = ReadManifestFields(row.get(), meta, member, DecodeCiSigningXml, CheckCiSigningProperties);
            if (!member.values) { group.Unresolved(record, issue); continue; }
            retainedUnits += member.values->fields.size() + member.values->file.size();
            if (retainedUnits > (2u << 20)) { group.failure = L"activity_size_limit"; return; }
            group.records.push_back(std::move(*member.values));
        }
    }

    void ReadWhqlHistory(const std::wstring& path, etl_platform::WhqlEvent& selected, uint64_t boot, uint64_t end)
    {
        auto& h = selected.history.emplace();
        const auto& anchor = *selected.values;
        constexpr auto filter = L"*[System[(EventID=3084 or EventID=3085)]]";
        EventHandle query(EvtQuery(nullptr, path.c_str(), filter, EvtQueryFilePath | EvtQueryForwardDirection), EvtClose);
        if (!query) { h.error = GetLastError(); h.failure = L"query_failed"; return; }
        EventHandle sys(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
        if (!sys) { h.error = GetLastError(); h.failure = L"metadata_unavailable"; return; }
        std::vector<EVT_VARIANT> meta(EvtSystemPropertyIdEND);
        std::set<uint64_t> seen;
        const auto deadline = GetTickCount64() + 15000;
        for (;;)
        {
            const auto now = GetTickCount64();
            if (now >= deadline) { h.failure = L"deadline_reached"; return; }
            DWORD count = 0;
            EVT_HANDLE raw = nullptr;
            if (!EvtNext(query.get(), 1, &raw, static_cast<DWORD>(deadline - now), 0, &count))
            {
                const DWORD error = GetLastError();
                if (error == ERROR_NO_MORE_ITEMS) { h.exhausted = true; }
                else { h.error = error; h.failure = error == ERROR_TIMEOUT ? L"deadline_reached" : L"query_failed"; }
                return;
            }
            EventHandle row(raw, EvtClose);
            if (!row || count != 1) { h.failure = L"query_failed"; return; }
            if (!h.TakeCandidate()) { return; }
            if (!RenderValues(sys.get(), row.get(), meta, h.error)) { h.failure = L"metadata_unavailable"; return; }
            const auto scope = etl_platform::ClassifyWhqlCandidate(meta.data(), EvtSystemPropertyIdEND, anchor.computer, boot, end);
            if (scope == etl_platform::WhqlScope::Other) { continue; }
            etl_platform::WhqlEvent candidate;
            if (meta[EvtSystemEventRecordId].Type == EvtVarTypeUInt64) { candidate.record = meta[EvtSystemEventRecordId].UInt64Val; }
            if (!candidate.record || scope == etl_platform::WhqlScope::Unresolved)
            { h.Unresolved(candidate.record, L"record_metadata_unqualified"); continue; }
            if (!seen.insert(candidate.record).second) { h.Unresolved(candidate.record, L"ambiguous_record_id"); continue; }
            const auto status = ReadManifestFields(row.get(), meta, candidate, etl_platform::DecodeWhqlXml, etl_platform::CheckWhqlProperties);
            if (!candidate.values) { h.Unresolved(candidate.record, status); continue; }
            h.Observe(candidate.record, *candidate.values, selected.record, anchor);
        }
    }

    void ObserveBootMarker(RebootBootWindow& boots, EVT_HANDLE event, const std::vector<EVT_VARIANT>& values,
        EVT_HANDLE startTimes, std::optional<DWORD> contextError, uint64_t endpoint, std::optional<unsigned> endpointVersion)
    {
        const auto number = values[EvtSystemEventID].UInt16Val;
        const bool anchor = boots.lastRead == endpoint;
        if (anchor && number != 41) { boots.contiguousFrom = 0; }
        if (number != 12 && number != 13 && number != 41) { return; }
        const auto provider = EventString(values[EvtSystemProviderName]);
        const bool power = number == 41;
        const bool named = provider == (power ? L"Microsoft-Windows-Kernel-Power" : L"Microsoft-Windows-Kernel-General");
        const bool identified = MatchesGuid(values[EvtSystemProviderGuid], power ? PowerGuid : GeneralGuid);
        std::optional<unsigned> version;
        if (values[EvtSystemVersion].Type == EvtVarTypeByte) { version = values[EvtSystemVersion].ByteVal; }
        if (anchor && (!named || !identified || !version || version != endpointVersion)) { boots.contiguousFrom = 0; }
        if (!named && !identified) { return; }
        if (number == 12)
        {
            boots.previousStart = boots.receivingStart;
            auto& start = boots.receivingStart.emplace();
            start.recordId = boots.lastRead;
            start.version = version;
            start.error = contextError;
            start.status = named && identified ? ReadBootStart(event, startTimes, start) : L"provider_identity_conflict";
        }
        else if (!named || !identified || (number == 13 && version != 0u)) { boots.contiguousFrom = 0; }
        else if (number == 13) { boots.lastShutdown = boots.lastRead; }
        else if (!anchor) { boots.earlierRestart = boots.lastRead; }
    }

    const wchar_t* ReadStorageReset(EVT_HANDLE event, const std::vector<EVT_VARIANT>& meta,
        const std::wstring& computer, StorageResetEvent& row)
    {
        if (EventString(meta[EvtSystemProviderName]) != L"stornvme" || meta[EvtSystemProviderGuid].Type != EvtVarTypeNull ||
            meta[EvtSystemEventID].Type != EvtVarTypeUInt16 || meta[EvtSystemEventID].UInt16Val != 129)
        { return L"different_event_source"; }
        if (meta[EvtSystemVersion].Type != EvtVarTypeByte || meta[EvtSystemVersion].ByteVal ||
            meta[EvtSystemLevel].Type != EvtVarTypeByte || meta[EvtSystemLevel].ByteVal != 3 ||
            meta[EvtSystemQualifiers].Type != EvtVarTypeUInt16 || meta[EvtSystemQualifiers].UInt16Val != 32772 ||
            meta[EvtSystemTimeCreated].Type != EvtVarTypeFileTime)
        { return L"unsupported_storage_template"; }
        row.typedTime = meta[EvtSystemTimeCreated].FileTimeVal;

        EventHandle body(EvtCreateRenderContext(0, nullptr, EvtRenderContextUser), EvtClose);
        if (!body) { row.error = GetLastError(); return L"event_render_failed"; }
        std::vector<EVT_VARIANT> fields(2);
        DWORD used = 0;
        if (!RenderValues(body.get(), event, fields, row.error, 2, MaxRenderedBytes, &used))
        { return L"event_properties_unavailable"; }
        const auto offset = [&](const void* p) {
            return reinterpret_cast<uintptr_t>(p) - reinterpret_cast<uintptr_t>(fields.data());
        };
        if (fields[0].Type != EvtVarTypeString || !fields[0].StringVal ||
            fields[1].Type != EvtVarTypeBinary || !fields[1].BinaryVal || fields[1].Count != 64)
        { return L"unsupported_storage_fields"; }
        const auto name = offset(fields[0].StringVal), raw = offset(fields[1].BinaryVal);
        if (name < 2 * sizeof(EVT_VARIANT) || (name & 1) || name >= used ||
            raw < 2 * sizeof(EVT_VARIANT) || raw > used || fields[1].Count > used - raw)
        { return L"event_properties_invalid"; }
        const auto begin = fields[0].StringVal;
        const auto end = begin + (used - name) / sizeof(wchar_t);
        const auto nul = std::find(begin, end, L'\0');
        if (nul == end || nul - begin > 64 || (name < raw + fields[1].Count && raw < offset(nul + 1)))
        { return L"event_properties_invalid"; }
        std::vector<wchar_t> xml;
        if (auto issue = RenderXml(event, xml, row.error)) { return issue; }
        return DecodeStorageReset(reinterpret_cast<const BYTE*>(xml.data()),
            static_cast<UINT>((xml.size() - 1) * sizeof(wchar_t)), row, computer, std::wstring(begin, nul),
            std::vector<uint8_t>(fields[1].BinaryVal, fields[1].BinaryVal + fields[1].Count));
    }

    void ReadHistory(const std::wstring& path, EVT_HANDLE anchor, RebootClockHistory& h, std::optional<unsigned> endpointVersion)
    {
        if (!RebootClockHistory::ValidWindow(h.first, h.last)) { h.status = L"invalid_record_window"; return; }
        h.status = L"history_query_failed";
        EventHandle system(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
        if (!system) { h.error = GetLastError(); return; }
        std::vector<EVT_VARIANT> values(64);
        if (!RenderValues(system.get(), anchor, values, h.error)) { return; }
        const std::wstring computer(EventString(values[EvtSystemComputer]));
        if (computer.empty() || EventString(values[EvtSystemChannel]) != L"System" ||
            values[EvtSystemEventRecordId].Type != EvtVarTypeUInt64 || values[EvtSystemEventRecordId].UInt64Val != h.last)
        { h.status = L"restart_record_unavailable"; return; }

        LPCWSTR fields[] = {L"Event/EventData/Data[@Name='OldTime']", L"Event/EventData/Data[@Name='NewTime']"};
        EventHandle times(EvtCreateRenderContext(2, fields, EvtRenderContextValues), EvtClose);
        if (!times) { h.error = GetLastError(); return; }
        EventHandle startTimes(nullptr, EvtClose);
        std::optional<DWORD> startContextError;
        if (h.boots)
        {
            LPCWSTR startTime = L"Event/EventData/Data[@Name='StartTime']";
            startTimes.reset(EvtCreateRenderContext(1, &startTime, EvtRenderContextValues));
            if (!startTimes) { startContextError = GetLastError(); }
        }
        const auto filter = RecordIdQuery(h.first, h.last);
        EventHandle query(EvtQuery(nullptr, path.c_str(), filter.c_str(), EvtQueryFilePath | EvtQueryForwardDirection), EvtClose);
        if (!query) { h.error = GetLastError(); return; }
        const auto deadline = GetTickCount64() + 15000;
        uint64_t previous = 0;
        for (;;)
        {
            const auto now = GetTickCount64();
            if (now >= deadline) { h.status = L"history_deadline_reached"; return; }
            EVT_HANDLE raw = nullptr;
            DWORD count = 0;
            if (!EvtNext(query.get(), 1, &raw, static_cast<DWORD>(deadline - now), 0, &count))
            {
                const DWORD end = GetLastError();
                if (end == ERROR_NO_MORE_ITEMS) { break; }
                if (end == ERROR_TIMEOUT) { h.status = L"history_deadline_reached"; }
                h.error = end;
                return;
            }
            EventHandle event(raw, EvtClose);
            if (!event || count != 1) { h.error = ERROR_INVALID_DATA; return; }
            ++h.recordsRead;
            if (!RenderValues(system.get(), event.get(), values, h.error)) { return; }
            const auto& id = values[EvtSystemEventRecordId];
            if (id.Type != EvtVarTypeUInt64 || id.UInt64Val < h.first || id.UInt64Val > h.last || id.UInt64Val <= previous)
            {
                // Individual record IDs cease to uniquely locate these findings.
                h.changes.clear();
                if (h.boots) { h.boots.emplace(); }
                h.status = L"invalid_record_sequence";
                return;
            }
            previous = id.UInt64Val;
            const auto& eventId = values[EvtSystemEventID];
            const auto provider = EventString(values[EvtSystemProviderName]);
            const bool scoped = EventString(values[EvtSystemChannel]) == L"System" && EventString(values[EvtSystemComputer]) == computer;
            const bool classified = eventId.Type == EvtVarTypeUInt16 && !provider.empty();
            if (h.boots) { h.boots->ObserveRecord(previous, scoped && classified); }
            if (h.storage && previous == h.storage->recordId)
            {
                h.storage->status = scoped && classified ? ReadStorageReset(event.get(), values, computer, *h.storage) :
                    L"outside_restart_scope";
            }
            if (!scoped) { continue; }
            ++h.scopedRecords;
            if (!classified) { ++h.unclassified; continue; }
            const auto number = eventId.UInt16Val;
            if (h.boots) { ObserveBootMarker(*h.boots, event.get(), values, startTimes.get(), startContextError, h.last, endpointVersion); }
            if (number != 1) { continue; }
            const bool generalGuid = MatchesGuid(values[EvtSystemProviderGuid], GeneralGuid);
            const bool generalName = provider == L"Microsoft-Windows-Kernel-General";
            if (!generalName && !generalGuid) { continue; }
            auto& change = h.changes.emplace_back();
            change.recordId = previous;
            if (values[EvtSystemVersion].Type == EvtVarTypeByte) { change.version = values[EvtSystemVersion].ByteVal; }
            change.status = generalGuid && generalName ?
                ReadChange(event.get(), times.get(), change) : L"provider_identity_conflict";
        }
        h.complete = h.scopedRecords == h.last - h.first + 1 && !h.unclassified &&
            std::all_of(h.changes.begin(), h.changes.end(), [](const auto& c) { return c.Delta().has_value(); });
        h.status = h.complete ? L"saved_window_observed" : L"partial_saved_window";
    }

    void ReadRecord(const std::wstring& path, RebootEventComparison& result, bool readTime, RebootClockHistory* history)
    {
        SelectedRecord selected;
        if (auto failure = selected.Open(path, result.recordId, result.win32Error)) { result.status = failure; return; }
        const auto& event = selected.event;
        std::vector<wchar_t> xml;
        if (auto failure = RenderXml(event.get(), xml, result.win32Error)) { result.status = failure; return; }
        DecodeRebootEvent(reinterpret_cast<const BYTE*>(xml.data()), static_cast<UINT>((xml.size() - 1) * sizeof(wchar_t)), result);
        if (readTime) { ReadEventTime(event.get(), result); }
        if (history && result.xmlFileTime) { ReadHistory(path, event.get(), *history, result.eventVersion); }
    }

    // Field counts for the version-zero WHEA-Logger templates ending in Length, RawData.
    DWORD WheaPropertyCount(unsigned id)
    {
        switch (id)
        {
        case 1: case 2: case 3: return 2;
        case 16: case 17: case 22: case 23: case 40: case 41: case 46: case 47: return 25;
        case 18: case 19: return 17;
        case 20: case 21: return 9;
        case 24: case 25: case 42: case 43: return 16;
        case 26: case 27: case 44: case 45: return 14;
        case 28: case 29: return 21;
        default: return 0;
        }
    }

    const wchar_t* ReadWheaRecord(const std::wstring& path, WheaArchive& row)
    {
        SelectedRecord selected;
        if (auto failure = selected.Open(path, row.recordId, row.error)) { return failure; }
        const auto event = selected.event.get();
        EventHandle sys(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
        if (!sys) { row.error = GetLastError(); return L"event_render_failed"; }
        std::vector<EVT_VARIANT> meta(EvtSystemPropertyIdEND);
        if (!RenderValues(sys.get(), event, meta, row.error)) { return L"event_render_failed"; }
        constexpr GUID provider = {0xc26c4f3c,0x3f66,0x4e99,{0x8f,0x8a,0x39,0x40,0x5c,0xfe,0xd2,0x20}};
        if (!MatchesGuid(meta[EvtSystemProviderGuid], provider) ||
            EventString(meta[EvtSystemProviderName]) != L"Microsoft-Windows-WHEA-Logger" ||
            EventString(meta[EvtSystemChannel]) != L"System") { return L"different_event_source"; }
        if (meta[EvtSystemEventRecordId].Type != EvtVarTypeUInt64 ||
            meta[EvtSystemEventRecordId].UInt64Val != row.recordId) { return L"record_id_mismatch"; }
        if (meta[EvtSystemEventID].Type != EvtVarTypeUInt16 || meta[EvtSystemVersion].Type != EvtVarTypeByte ||
            meta[EvtSystemTimeCreated].Type != EvtVarTypeFileTime) { return L"event_metadata_incomplete"; }
        row.eventId = meta[EvtSystemEventID].UInt16Val;
        row.version = meta[EvtSystemVersion].ByteVal;
        row.fileTime = meta[EvtSystemTimeCreated].FileTimeVal;
        const DWORD count = WheaPropertyCount(row.eventId);
        if (row.version || !count) { return L"unsupported_event_template"; }
        EventHandle body(EvtCreateRenderContext(0, nullptr, EvtRenderContextUser), EvtClose);
        if (!body) { row.error = GetLastError(); return L"event_render_failed"; }
        std::vector<EVT_VARIANT> fields(count);
        DWORD used = 0;
        if (!RenderValues(body.get(), event, fields, row.error, count, MaxRenderedBytes, &used))
        { return L"event_properties_unavailable"; }
        const auto& length = fields[count - 2];
        const auto& raw = fields[count - 1];
        if (length.Type != EvtVarTypeUInt32 || raw.Type != EvtVarTypeBinary || !raw.BinaryVal ||
            !raw.Count || length.UInt32Val != raw.Count) { return L"event_properties_invalid"; }
        const auto offset = reinterpret_cast<uintptr_t>(raw.BinaryVal) - reinterpret_cast<uintptr_t>(fields.data());
        if (offset < count * sizeof(EVT_VARIANT) || offset > used || raw.Count > used - offset)
        { return L"event_properties_invalid"; }
        row.propertyCount = count;
        row.payload.assign(raw.BinaryVal, raw.BinaryVal + raw.Count);
        std::vector<wchar_t> xml;
        if (auto failure = RenderXml(event, xml, row.error)) { return failure; }
        const auto data = reinterpret_cast<const uint8_t*>(xml.data());
        row.xml.assign(data, data + (xml.size() - 1) * sizeof(wchar_t));
        return nullptr;
    }

    void ReadWerRecord(const std::wstring& path, WerRecordKind kind, WerRecord& row)
    {
        SelectedRecord selected;
        if (auto failure = selected.Open(path, row.id, row.error)) { row.status = failure; return; }
        std::vector<wchar_t> xml;
        if (auto failure = RenderXml(selected.event.get(), xml, row.error)) { row.status = failure; return; }
        const auto data = reinterpret_cast<const BYTE*>(xml.data());
        const auto bytes = static_cast<UINT>((xml.size() - 1) * sizeof(wchar_t));
        const bool restart = kind == WerRecordKind::Restart, application = kind == WerRecordKind::ApplicationReport;
        if (restart)
        {
            RebootEventComparison parsed;
            parsed.recordId = row.id;
            DecodeRebootEvent(data, bytes, parsed, &row.computer);
            row.time = parsed.xmlFileTime;
            row.version = parsed.eventVersion;
            if (parsed.eventStop && parsed.eventStop->code) { row.stop = parsed.eventStop; }
            row.status = row.stop ? L"observed" : parsed.status;
        }
        else { DecodeWerReport(data, bytes, kind, row); }
        if (!row.version) { return; }

        EventHandle context(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
        if (!context) { row.error = GetLastError(); }
        std::vector<EVT_VARIANT> v(EvtSystemPropertyIdEND);
        const auto provider = restart ? L"Microsoft-Windows-Kernel-Power" :
            application ? L"Windows Error Reporting" : L"Microsoft-Windows-WER-SystemErrorReporting";
        if (context && RenderValues(context.get(), selected.event.get(), v, row.error) &&
            v[EvtSystemEventRecordId].Type == EvtVarTypeUInt64 && v[EvtSystemEventRecordId].UInt64Val == row.id &&
            v[EvtSystemEventID].Type == EvtVarTypeUInt16 && v[EvtSystemEventID].UInt16Val == (restart ? 41 : 1001) &&
            v[EvtSystemVersion].Type == EvtVarTypeByte && row.version == v[EvtSystemVersion].ByteVal &&
            EventString(v[EvtSystemProviderName]) == provider &&
            MatchesGuid(v[EvtSystemProviderGuid], restart ? PowerGuid : application ? ApplicationWerGuid : SystemWerGuid) &&
            EventString(v[EvtSystemChannel]) == (application ? L"Application" : L"System") &&
            !row.computer.empty() && std::none_of(row.computer.begin(), row.computer.end(), [](wchar_t c) { return c <= L' ' || c == 0x7f; }) &&
            EventString(v[EvtSystemComputer]) == row.computer &&
            row.time && *row.time && *row.time <= INT64_MAX &&
            v[EvtSystemTimeCreated].Type == EvtVarTypeFileTime && v[EvtSystemTimeCreated].FileTimeVal == *row.time) { return; }
        const auto error = row.error;
        row = WerRecord{row.id};
        row.error = error;
        row.status = L"event_identity_unqualified";
    }

    void ReadWerInterval(const std::wstring& path, const WerRecord& report, WerRestartInterval& span)
    {
        const auto& restart = span.restart;
        if (!report.time || !restart.time || report.computer.empty() || restart.computer.empty()) { return; }
        if (report.computer != restart.computer) { span.status = L"different_computer_labels"; return; }
        if (restart.id >= report.id) { span.status = L"record_order_conflict"; return; }
        if (!RebootClockHistory::ValidWindow(restart.id, report.id)) { span.status = L"record_window_limit"; return; }
        const auto filter = RecordIdQuery(restart.id, report.id);
        span.status = L"interval_query_failed";
        EventHandle context(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
        if (!context) { span.error = GetLastError(); return; }
        EventHandle query(EvtQuery(nullptr, path.c_str(), filter.c_str(), EvtQueryFilePath | EvtQueryForwardDirection), EvtClose);
        if (!query) { span.error = GetLastError(); return; }
        std::vector<EVT_VARIANT> v(EvtSystemPropertyIdEND);
        const auto deadline = GetTickCount64() + 15000;
        uint64_t previous = 0;
        for (;;)
        {
            const auto now = GetTickCount64();
            if (now >= deadline) { span.status = L"interval_deadline_reached"; return; }
            EVT_HANDLE raw = nullptr;
            DWORD count = 0;
            if (!EvtNext(query.get(), 1, &raw, static_cast<DWORD>(deadline - now), 0, &count))
            {
                const DWORD end = GetLastError();
                if (end == ERROR_NO_MORE_ITEMS) { break; }
                span.error = end;
                if (end == ERROR_TIMEOUT) { span.status = L"interval_deadline_reached"; }
                return;
            }
            EventHandle event(raw, EvtClose);
            if (!event || count != 1) { span.error = ERROR_INVALID_DATA; return; }
            ++span.recordsRead;
            if (!RenderValues(context.get(), event.get(), v, span.error)) { return; }
            const auto& id = v[EvtSystemEventRecordId];
            if (id.Type != EvtVarTypeUInt64 || id.UInt64Val < restart.id || id.UInt64Val > report.id || id.UInt64Val <= previous)
            { span.status = L"invalid_record_sequence"; return; }
            previous = id.UInt64Val;
            const auto provider = EventString(v[EvtSystemProviderName]);
            const auto& number = v[EvtSystemEventID];
            if (EventString(v[EvtSystemChannel]) != L"System" || EventString(v[EvtSystemComputer]) != report.computer ||
                provider.empty() || number.Type != EvtVarTypeUInt16) { continue; }
            ++span.classifiedRecords;
            if (previous == restart.id || previous == report.id || span.interveningRecord) { continue; }
            const auto& guid = v[EvtSystemProviderGuid];
            if (((number.UInt16Val == 12 || number.UInt16Val == 13) && (provider == L"Microsoft-Windows-Kernel-General" || MatchesGuid(guid, GeneralGuid))) ||
                (number.UInt16Val == 41 && (provider == L"Microsoft-Windows-Kernel-Power" || MatchesGuid(guid, PowerGuid))) ||
                (number.UInt16Val == 1001 && (provider == L"Microsoft-Windows-WER-SystemErrorReporting" || MatchesGuid(guid, SystemWerGuid))))
            { span.interveningRecord = previous; }
        }
        if (span.classifiedRecords != report.id - restart.id + 1) { span.status = L"incomplete_record_coverage"; }
        else if (span.interveningRecord) { span.status = L"intervening_restart_shutdown_or_report"; }
        else if (*restart.time > *report.time) { span.status = L"recorded_clock_order_conflict"; }
        else { span.status = L"continuous_saved_system_records"; }
    }
}

template<class Event, class Decode>
static Event ReadPlatformEvent(const etl_platform::EventSelection& selection, bool quotedId, Decode decode)
{
    Event result;
    result.expected = selection.pin;
    result.record = selection.record;
    etl_profile::SavedEtlInput archive;
    if (auto failure = OpenEventArchive(archive, selection.file, selection.pin, result.digest, result.bytes, &result.error))
    { result.status = failure; return result; }
    SelectedRecord row;
    if (auto failure = row.Open(archive.PinnedVolumePath(), result.record, result.error, quotedId)) { result.status = failure; }
    else { result.status = decode(archive.PinnedVolumePath(), row.event.get(), result); }
    result.pinnedAndStable = archive.Revalidated();
    if (!result.pinnedAndStable) { result.status = L"event_source_changed"; result.values.reset(); }
    return result;
}

static void ReadVbsBootInterval(const std::wstring& path, const etl_platform::BootEvent& anchor,
    etl_platform::VbsBootRecord& policy, ULONGLONG deadline)
{
    if (!anchor.values || !policy.values) { return; }
    if (CompareStringOrdinal(anchor.values->computer.c_str(), -1, policy.values->computer.c_str(), -1, TRUE) != CSTR_EQUAL)
    { policy.interval = L"endpoint_computer_mismatch"; return; }
    if (anchor.record >= policy.record) { policy.interval = L"endpoint_record_order_conflict"; return; }
    if (policy.values->time < anchor.values->start) { policy.interval = L"policy_before_selected_boot"; return; }
    if (policy.record - anchor.record > policy.MaxRecordDistance) { policy.interval = L"record_distance_limit"; return; }
    EventHandle sys(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
    if (!sys) { policy.intervalError = GetLastError(); policy.interval = L"interval_read_failed"; policy.readsComplete = false; return; }
    std::vector<EVT_VARIANT> meta(EvtSystemPropertyIdEND);
    for (uint64_t id = anchor.record + 1; id < policy.record; ++id)
    {
        SelectedRecord row;
        if (const auto issue = row.Open(path, id, policy.intervalError, true, deadline))
        {
            policy.interval = issue;
            policy.firstIssue = id;
            if (!etl_platform::RecordedReadCompleted(issue, policy.intervalError)) { policy.readsComplete = false; }
            return;
        }
        if (!RenderValues(sys.get(), row.event.get(), meta, policy.intervalError))
        { policy.interval = L"interval_read_failed"; policy.firstIssue = id; policy.readsComplete = false; return; }
        ++policy.checked;
        if (const auto issue = etl_platform::ClassifyVbsBootIntervalRow(meta.data(), EvtSystemPropertyIdEND, id, anchor.values->computer))
        {
            policy.interval = issue;
            policy.firstIssue = id;
            if (meta[EvtSystemEventID].Type == EvtVarTypeUInt16) { policy.issueEventId = meta[EvtSystemEventID].UInt16Val; }
            return;
        }
    }
    policy.interval = L"continuous_saved_system_records";
}

etl_platform::BootEvent etl_platform::ReadBootEvent(const EventSelection& selection, uint64_t vbsRecord)
{
    if (!vbsRecord)
    {
        return ReadPlatformEvent<BootEvent>(selection, false,
            [](const std::wstring&, EVT_HANDLE row, BootEvent& event) { return ReadBootFields(row, event); });
    }
    BootEvent result;
    result.expected = selection.pin;
    result.record = selection.record;
    auto& policy = result.vbs.emplace();
    policy.record = vbsRecord;
    etl_profile::SavedEtlInput archive;
    if (const auto issue = OpenEventArchive(archive, selection.file, selection.pin, result.digest, result.bytes, &result.error))
    { result.status = issue; return result; }
    const auto path = archive.PinnedVolumePath();
    const auto deadline = GetTickCount64() + 15000;
    SelectedRecord boot, selected;
    const auto bootIssue = boot.Open(path, result.record, result.error, true, deadline);
    result.status = bootIssue ? bootIssue : ReadBootFields(boot.event.get(), result);
    const auto issue = selected.Open(path, policy.record, policy.error, true, deadline);
    policy.status = issue ? issue : ReadManifestRecord(selected.event.get(), policy, DecodeVbsBootXml, CheckVbsBootProperties, KernelBootManifest);
    policy.readsComplete = RecordedReadCompleted(result.status, result.error) && RecordedReadCompleted(policy.status, policy.error);
    ReadVbsBootInterval(path, result, policy, deadline);
    result.pinnedAndStable = archive.Revalidated();
    if (!result.pinnedAndStable)
    {
        result.status = L"event_source_changed";
        result.error.reset();
        result.values.reset();
        policy = VbsBootRecord{};
        policy.record = vbsRecord;
        policy.status = result.status;
    }
    return result;
}

etl_platform::BcdEvent etl_platform::ReadBcdEvent(const EventSelection& selection)
{
    return ReadPlatformEvent<BcdEvent>(selection, true, [](const std::wstring&, EVT_HANDLE row, BcdEvent& result) {
        return ReadManifestRecord(row, result, DecodeBcdXml, CheckBcdProperties, SecurityAuditManifest);
    });
}

etl_platform::DriverLoadEvent etl_platform::ReadDriverLoadEvent(const EventSelection& selection)
{
    return ReadPlatformEvent<DriverLoadEvent>(selection, true, [](const std::wstring&, EVT_HANDLE row, DriverLoadEvent& result) {
        return ReadManifestRecord(row, result, DecodeDriverLoadXml, CheckDriverLoadProperties, SysmonManifest);
    });
}

etl_platform::CiPolicyEvent etl_platform::ReadCiPolicyEvent(const EventSelection& selection)
{
    return ReadPlatformEvent<CiPolicyEvent>(selection, true, [](const std::wstring&, EVT_HANDLE row, CiPolicyEvent& event) {
        return ReadManifestRecord(row, event, DecodeCiPolicyXml, CheckCiPolicyProperties);
    });
}

etl_platform::WininitArchive etl_platform::ReadWininitArchive(const WininitSelection& selection)
{
    WininitArchive result;
    result.expected = selection.pin;
    for (auto id : selection.records) { result.rows.push_back(WininitRecord{id}); }
    etl_profile::SavedEtlInput archive;
    if (const auto issue = OpenEventArchive(archive, selection.file, selection.pin, result.digest, result.bytes, &result.error))
    { result.status = issue; return result; }

    const auto path = archive.PinnedVolumePath();
    const auto deadline = GetTickCount64() + 15000;
    EventHandle sys(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
    if (!sys) { result.error = GetLastError(); result.status = L"event_render_failed"; }
    else
    {
        std::vector<EVT_VARIANT> meta(EvtSystemPropertyIdEND);
        result.readsComplete = true;
        result.status = L"read";
        for (auto& r : result.rows)
        {
            if (GetTickCount64() >= deadline)
            { result.readsComplete = false; result.status = L"record_lookup_deadline"; break; }
            SelectedRecord selected;
            if (const auto issue = selected.Open(path, r.record, r.error, true, deadline))
            { r.status = issue; }
            else if (!RenderValues(sys.get(), selected.event.get(), meta, r.error)) { r.status = L"event_render_failed"; }
            else { r.status = ReadManifestFields(selected.event.get(), meta, r, DecodeWininitXml, CheckWininitProperties, WininitManifest); }
            if (!r.ReadCompleted()) { result.readsComplete = false; result.status = L"record_read_incomplete"; }
        }
    }
    result.pinnedAndStable = archive.Revalidated();
    if (!result.pinnedAndStable)
    {
        result.status = L"event_source_changed";
        result.readsComplete = false;
        for (auto& r : result.rows) { r.status = result.status; r.values.reset(); r.error.reset(); }
    }
    return result;
}

etl_platform::CiEvaluation etl_platform::ReadCiEvaluation(const EventSelection& selection)
{
    return ReadPlatformEvent<CiEvaluation>(selection, true, [](const std::wstring& path, EVT_HANDLE row, CiEvaluation& result) {
        const auto issue = ReadManifestRecord(row, result, DecodeCiSigningXml, CheckCiSigningProperties);
        if (result.values) { ReadSigningGroup(path, result); }
        return issue;
    });
}

etl_platform::WhqlEvent etl_platform::ReadWhqlEvent(const EventSelection& selection, uint64_t boot, uint64_t end)
{
    return ReadPlatformEvent<WhqlEvent>(selection, true, [&](const std::wstring& path, EVT_HANDLE row, WhqlEvent& event) {
        const auto result = ReadManifestRecord(row, event, DecodeWhqlXml, CheckWhqlProperties);
        if (event.values && boot && boot <= event.values->time && event.values->time <= end)
        { ReadWhqlHistory(path, event, boot, end); }
        return result;
    });
}

bool ParseEventRecordId(const std::wstring& decimal, uint64_t& result)
{
    if (decimal.empty() || decimal.size() > 20) { return false; }
    uint64_t value = 0;
    for (const auto c : decimal)
    {
        if (c < L'0' || c > L'9') { return false; }
        const auto digit = static_cast<unsigned>(c - L'0');
        if (value > (UINT64_MAX - digit) / 10) { return false; }
        value = value * 10 + digit;
    }
    result = value;
    return value != 0;
}

const wchar_t* OpenResidentEventArchive(etl_profile::SavedEtlInput& archive, HANDLE source, const std::wstring& pin)
{
    if (!archive.File.OpenResidentLocalHandle(source, MaxLogBytes)) { return L"event_source_unavailable"; }
    std::wstring digest;
    uint64_t bytes = 0;
    if (auto failure = CheckArchive(archive, pin, digest, bytes)) { return failure; }
    return archive.PinResidentArchive() ? nullptr : L"event_source_unavailable";
}

WheaArchive ReadWheaArchive(const std::wstring& name, const std::wstring& pin, uint64_t recordId,
    etl_profile::SavedEtlInput* admitted)
{
    WheaArchive result;
    result.recordId = recordId;
    etl_profile::SavedEtlInput local;
    auto& archive = admitted ? *admitted : local;
    if (auto failure = OpenEventArchive(archive, name, pin, result.digest, result.bytes, &result.error, admitted != nullptr))
    { result.failure = failure; return result; }
    result.failure = ReadWheaRecord(archive.PinnedVolumePath(), result);
    if (!admitted && !archive.Revalidated())
    {
        result = WheaArchive{};
        result.recordId = recordId;
        result.failure = L"event_source_changed_or_unreadable";
    }
    return result;
}

const wchar_t* OpenNamedWerArchive(etl_profile::SavedEtlInput& archive, const std::wstring& name, const std::wstring& pin)
{
    std::wstring digest;
    uint64_t bytes = 0;
    return OpenEventArchive(archive, name, pin, digest, bytes, nullptr);
}

WerArchive ReadAdmittedWerArchive(const etl_profile::SavedEtlInput& archive, WerRecordKind kind,
    uint64_t reportId, uint64_t restartId)
{
    WerArchive result;
    result.report.id = reportId;
    if (restartId) { result.interval.emplace().restart.id = restartId; }
    result.digest = archive.File.Sha256;
    result.bytes = archive.File.Bytes();
    if (result.digest.empty() || archive.PinnedVolumePath().empty()) { return result; }
    const auto& path = archive.PinnedVolumePath();
    ReadWerRecord(path, kind, result.report);
    if (result.interval)
    {
        ReadWerRecord(path, WerRecordKind::Restart, result.interval->restart);
        ReadWerInterval(path, result.report, *result.interval);
    }
    result.status = L"pinned_archive_read";
    return result;
}

WerArchive ReadWerArchive(const std::wstring& name, const std::wstring& pin, WerRecordKind kind, uint64_t reportId, uint64_t restartId)
{
    WerArchive result;
    result.report.id = reportId;
    if (restartId) { result.interval.emplace().restart.id = restartId; }
    etl_profile::SavedEtlInput archive;
    if (auto failure = OpenEventArchive(archive, name, pin, result.digest, result.bytes, &result.error))
    { result.status = failure; return result; }
    result = ReadAdmittedWerArchive(archive, kind, reportId, restartId);
    if (!archive.Revalidated())
    {
        result = WerArchive{};
        result.report.id = reportId;
        if (restartId) { result.interval.emplace().restart.id = restartId; }
        result.status = L"event_source_changed_or_unreadable";
        return result;
    }
    return result;
}

RebootEventComparison CompareSavedRebootEvent(const std::wstring& name, const std::wstring& pin,
    uint64_t recordId, const SavedCrashStop* qualifiedDumpStop, bool readTime, RebootClockHistory* history, WheaArchive* whea,
    etl_profile::SavedEtlInput* admitted)
{
    RebootEventComparison result;
    result.recordId = recordId;
    result.dumpQualified = qualifiedDumpStop != nullptr;
    etl_profile::SavedEtlInput local;
    auto& archive = admitted ? *admitted : local;
    const auto failure = OpenEventArchive(archive, name, pin, result.logDigest, result.logBytes,
        history ? &result.win32Error : nullptr, admitted != nullptr);
    const auto hardwareId = whea ? whea->recordId : 0;
    if (whea)
    {
        // Both lookups and the ordered history scan use the same lease and final revalidation.
        *whea = WheaArchive{};
        whea->recordId = hardwareId;
        whea->digest = result.logDigest;
        whea->bytes = result.logBytes;
        whea->error = result.win32Error;
        whea->failure = failure ? failure : ReadWheaRecord(archive.PinnedVolumePath(), *whea);
    }
    if (failure) { result.status = failure; return result; }
    ReadRecord(archive.PinnedVolumePath(), result, readTime, history);
    if (history && history->storage && !history->complete)
    {
        // An incomplete or out-of-order walk cannot establish a unique selection.
        const auto id = history->storage->recordId;
        auto& row = history->storage.emplace();
        row.recordId = id;
        row.status = L"incomplete_record_history";
    }
    if (!admitted && !archive.Revalidated())
    {
        RebootEventComparison changed;
        changed.recordId = recordId;
        changed.dumpQualified = result.dumpQualified;
        changed.status = L"event_source_changed_or_unreadable";
        if (whea)
        {
            *whea = WheaArchive{};
            whea->recordId = hardwareId;
            whea->failure = changed.status;
        }
        if (history)
        {
            const bool readBoots = history->boots.has_value();
            *history = RebootClockHistory{history->first, recordId};
            if (readBoots) { history->boots.emplace(); }
        }
        return changed;
    }
    if (result.eventCode.value_or(0) && qualifiedDumpStop) { result.sameCode = *result.eventCode == qualifiedDumpStop->code; }
    if (result.eventStop && result.eventStop->code)
    {
        if (!qualifiedDumpStop) { result.status = L"dump_stop_unqualified"; }
        else
        {
            result.sameStop = *qualifiedDumpStop == *result.eventStop;
            result.status = *result.sameStop ? L"matching_stop_tuple" : L"different_stop_tuple";
        }
    }
    return result;
}

std::wstring RebootEventComparison::Json() const
{
    return L"{\"schema\":\"kn.reboot_event_comparison.v1\",\"status\":" + Quote(status) +
        L",\"log_sha256\":" + (logDigest.empty() ? L"null" : Quote(logDigest)) +
        L",\"log_bytes\":" + (logDigest.empty() ? L"null" : std::to_wstring(logBytes)) +
        L",\"requested_record_id\":" + Quote(std::to_wstring(recordId)) +
        L",\"win32_error\":" + (win32Error ? std::to_wstring(*win32Error) : L"null") +
        L",\"event\":" + metadata + L",\"bugcheck_code_decimal\":" + (eventCode ? std::to_wstring(*eventCode) : L"null") +
        L",\"bugcheck\":" + (eventStop ? eventStop->Json() : L"null") +
        L",\"same_stop_code\":" + (sameCode ? (*sameCode ? L"true" : L"false") : L"null") +
        L",\"same_stop_tuple\":" + (sameStop ? (*sameStop ? L"true" : L"false") : L"null") +
        L",\"source_authenticated\":false,\"same_host_boot_verified\":false}";
}

std::wstring RebootEventComparison::Hypothesis(const RebootTimeline* timing, const RebootBootAssessment* boots) const
{
    const std::wstring evidence = L"[\"/header/bugcheck\",\"/dbgeng/bugcheck\",\"/reboot_event/log_sha256\","
        L"\"/reboot_event/event\",\"/reboot_event/bugcheck\"]";
    const bool match = sameStop.value_or(false);
    const bool codeConflict = sameCode && !*sameCode && !sameStop;
    std::wstring missing;
    if (!dumpQualified) { missing = L"\"/status\",\"/header\",\"/dbgeng/initial_stop\""; }
    if (!eventStop || !eventStop->code) { missing += (missing.empty() ? L"" : L",") + Quote(L"/reboot_event/status"); }
    const wchar_t* next = !dumpQualified ? L"obtain_an_ordinary_dump_with_a_qualified_stop" :
        (!eventStop || !eventStop->code) ? L"locate_the_original_record_with_full_stop_fields" : L"verify_host_boot_and_incident_provenance";
    const wchar_t* state = codeConflict ? L"contradicted_by_stop_code" : !sameStop ? L"unresolved" :
        match ? L"supported_by_stop_tuples" : L"conflicting_stop_tuples";
    std::wstring support = match ? evidence : L"[]";
    std::wstring contrary = codeConflict ?
        L"[\"/header/bugcheck/code\",\"/dbgeng/bugcheck/code\",\"/reboot_event/log_sha256\",\"/reboot_event/bugcheck_code_decimal\"]" :
        sameStop && !match ? evidence : L"[]";
    const auto cite = [](std::wstring& array, const wchar_t* pointer) {
        array.pop_back();
        if (array.size() > 1) { array += L","; }
        array += Quote(pointer) + L"]";
    };
    if (timing)
    {
        if (timing->order == RebootTimeline::Order::AfterEvent)
        {
            state = codeConflict || (sameStop && !match) ? L"conflicting_stop_and_recorded_order" : L"conflicting_recorded_order";
            cite(contrary, L"/reboot_timeline/event_minus_dump_100ns");
            next = L"check_clock_changes_and_verify_incident_provenance";
        }
        else if (timing->order == RebootTimeline::Order::BeforeEvent && match)
        { state = L"consistent_stop_and_recorded_order"; cite(support, L"/reboot_timeline/event_minus_dump_100ns"); }
        else if (match) { state = L"matching_stop_order_unresolved"; }
        if (timing->order == RebootTimeline::Order::Unknown || timing->order == RebootTimeline::Order::SameSecond)
        { missing += (missing.empty() ? L"" : L",") + Quote(L"/reboot_timeline/status"); }
        missing += (missing.empty() ? L"" : L",") + Quote(L"/reboot_event/same_host_boot_verified") +
            L",\"/reboot_timeline/clock_correspondence_verified\"";
    }
    if (boots)
    {
        const auto citeComparison = [&](std::optional<bool> value, const wchar_t* pointer) {
            if (value) { cite(*value ? support : contrary, pointer); }
            else { missing += (missing.empty() ? L"" : L",") + Quote(pointer); }
        };
        citeComparison(boots->insidePrevious, L"/boot_window/dump_position");
        citeComparison(boots->previousStartInEstimate, L"/boot_window/previous_start_in_estimated_boot");
        for (const bool supporting : {true, false})
        {
            auto& facts = supporting ? support : contrary;
            if (boots->insidePrevious == supporting || boots->previousStartInEstimate == supporting)
            { cite(facts, L"/boot_window/previous_start"); }
            if (boots->insidePrevious == supporting)
            {
                cite(facts, L"/boot_window/receiving_start");
                cite(facts, L"/reboot_timeline/dbgeng_unix_seconds");
            }
            if (boots->previousStartInEstimate == supporting) { cite(facts, L"/reboot_timeline/estimated_dump_boot_filetime"); }
        }
        if (boots->insidePrevious == false || boots->previousStartInEstimate == false)
        {
            state = L"conflicting_recorded_boot_evidence";
            next = L"verify_dump_origin_and_boot_clock_history";
        }
        else if (match && boots->insidePrevious == true) { state = L"consistent_stop_and_previous_boot_window"; }
        else if (match && timing && timing->order != RebootTimeline::Order::AfterEvent) { state = L"matching_stop_boot_window_unresolved"; }
    }
    return L"{\"candidate\":\"same_recorded_stop_at_restart\",\"state\":" + Quote(state) +
        L",\"support\":" + support + L",\"contrary\":" + contrary +
        L",\"missing\":[" + missing + L"],\"next\":" + Quote(next) + L"}";
}
