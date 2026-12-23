#include "WheaEvent.h"
#include "WheaRecord.h"
#include "RebootEvent.h"
#include "EtlBootEvent.h"
#include "CiSigningEvent.h"
#include "WerReports.h"
#include "SchemaArtifact.h"
#include "SymbolArtifactCache.h"
#include "McpJson.h"

#include <Shlwapi.h>
#include <xmllite.h>
#include <winevt.h>
#include <wrl/client.h>
#include <array>
#include <string_view>

#pragma comment(lib, "xmllite.lib")
#pragma comment(lib, "shlwapi.lib")

namespace
{
    using Microsoft::WRL::ComPtr;
    using mcpjson::Quote;
    using View = std::wstring_view;
    constexpr size_t MaxPayload = 1u << 20;
    constexpr View EventNamespace = L"http://schemas.microsoft.com/win/2004/08/events/event";
    constexpr wchar_t WheaProvider[] = L"{c26c4f3c-3f66-4e99-8f8a-39405cfed220}";
    constexpr wchar_t PowerProvider[] = L"{331c3b3a-2005-44c2-ac5e-77220c37d6b4}";
    constexpr wchar_t GeneralProvider[] = L"{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}";

    bool XmlSpace(wchar_t c) { return c == L' ' || c == L'\t' || c == L'\n' || c == L'\r'; }

    std::optional<uint64_t> Decimal(View text, uint64_t limit)
    {
        while (!text.empty() && XmlSpace(text.front())) { text.remove_prefix(1); }
        while (!text.empty() && XmlSpace(text.back())) { text.remove_suffix(1); }
        if (text.empty()) { return {}; }
        uint64_t value = 0;
        for (wchar_t c : text)
        {
            if (c < L'0' || c > L'9') { return {}; }
            const auto digit = static_cast<unsigned>(c - L'0');
            if (value > limit / 10 || (value == limit / 10 && digit > limit % 10)) { return {}; }
            value = value * 10 + digit;
        }
        return value;
    }

    bool UtcTimestamp(View t, std::optional<uint64_t>& fileTime)
    {
        if (t.size() < 20 || t.size() > 30 || t[4] != L'-' || t[7] != L'-' || t[10] != L'T' ||
            t[13] != L':' || t[16] != L':' || t.back() != L'Z') { return false; }
        if (t.size() != 20 && (t.size() < 22 || t[19] != L'.')) { return false; }
        for (size_t i = 0; i + 1 < t.size(); ++i)
        {
            if (i == 4 || i == 7 || i == 10 || i == 13 || i == 16 || i == 19) { continue; }
            if (t[i] < L'0' || t[i] > L'9') { return false; }
        }
        SYSTEMTIME st{};
        auto n = [&](size_t at, size_t count) { return static_cast<WORD>(*Decimal(t.substr(at, count), 9999)); };
        st.wYear = n(0, 4); st.wMonth = n(5, 2); st.wDay = n(8, 2);
        st.wHour = n(11, 2); st.wMinute = n(14, 2); st.wSecond = n(17, 2);
        FILETIME ft{};
        if (!SystemTimeToFileTime(&st, &ft)) { return false; }
        uint64_t fraction = 0, place = 1000000;
        for (size_t i = 20; i + 1 < t.size(); ++i)
        {
            // Keep valid sub-100 ns XML for older reports. Its exact value cannot be a FILETIME.
            if (!place && t[i] != L'0') { return true; }
            fraction += (t[i] - L'0') * place;
            place /= 10;
        }
        fileTime = ((static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime) + fraction;
        return true;
    }

    enum class Group { Other, System, Data };
    enum Field { None, Provider, Time, Id, Version, RecordId, Channel, Length, Raw,
        StopCode, Parameter1, Parameter2, Parameter3, Parameter4, OldTime, NewTime, StartTime, Computer, ReportGuid, EventName,
        OsMajor, OsMinor, OsBuild, OsRevision, PolicyNameLength, PolicyName, PolicyIdLength, PolicyId,
        PolicyType, PolicyGuid, PolicyStatus, PolicyOptions, PolicyHashSize, PolicyHash, PolicyOptionsV2,
        WhqlSettings, WhqlExemption, Correlation, NamedProperty, Port, StorageLevel, Count };

    constexpr View PolicyNames[] = {L"PolicyNameLength", L"PolicyNameBuffer", L"PolicyIdLength", L"PolicyIdBuffer",
        L"TypeOfPolicy", L"PolicyGUID", L"Status", L"Options", L"PolicyHashSize", L"PolicyHash", L"OptionsV2"};

    bool Attribute(IXmlReader& reader, const wchar_t* name, std::wstring& out)
    {
        if (reader.MoveToAttributeByName(name, L"") != S_OK) { return false; }
        const wchar_t* text = nullptr;
        UINT size = 0;
        const bool ok = reader.GetValue(&text, &size) == S_OK && size <= 256;
        if (ok) { out.assign(text, size); }
        return reader.MoveToElement() == S_OK && ok;
    }

    int Nibble(wchar_t c)
    {
        if (c >= L'0' && c <= L'9') { return c - L'0'; }
        if (c >= L'A' && c <= L'F') { return c - L'A' + 10; }
        if (c >= L'a' && c <= L'f') { return c - L'a' + 10; }
        return -1;
    }

    struct Event
    {
        enum class Kind { Whea, Reboot, Storage, Clock, BootStart, BootRevision, CiPolicy, Whql, CiSigning, SystemManifest, WerSystem, WerApplication };
        Kind kind = Kind::Whea;
        bool readComputer = false;
        Group group = Group::Other;
        Field field = None;
        bool sawSystem = false, sawData = false, otherPayload = false;
        std::array<bool, Count> seen{};
        std::array<std::wstring, Count> text;
        std::vector<std::pair<std::wstring, std::wstring>> namedData;
        size_t manifestPropertyLimit = 3;
        std::wstring qualifiers;
        std::wstring providerGuid, xmlDigest, payloadDigest, metadata = L"null";
        const WheaArchive* archive = nullptr;
        unsigned propertyIndex = 0;
        std::vector<uint8_t> payload;
        int high = -1;
        const wchar_t* payloadError = nullptr;
        uint64_t xmlBytes = 0;
        std::optional<uint64_t> declaredBytes, decodedBytes;
        std::optional<bool> samePayload;
        const wchar_t* status = L"malformed_event_xml";

        bool Reject(const wchar_t* why) { status = why; return false; }

        bool Start(IXmlReader& reader, UINT depth, View name, bool namespaced)
        {
            if (depth == 0)
            { return (namespaced && name == L"Event") || Reject(L"unsupported_event_document"); }
            if (depth == 1)
            {
                group = Group::Other;
                if ((kind == Kind::SystemManifest || kind == Kind::Storage) && (!namespaced || (name != L"System" && name != L"EventData" && name != L"RenderingInfo")))
                { return Reject(L"unsupported_event_document"); }
                if (namespaced && name == L"System")
                {
                    if (sawSystem) { return Reject(L"ambiguous_event_fields"); }
                    sawSystem = true; group = Group::System;
                }
                if (namespaced && name == L"EventData")
                {
                    if (!sawSystem) { return Reject(L"unsupported_event_document"); }
                    if (sawData || otherPayload) { return Reject(L"ambiguous_event_fields"); }
                    sawData = true; group = Group::Data;
                }
                else if (namespaced && (name == L"UserData" || name == L"DebugData" || name == L"BinaryEventData" ||
                    name == L"ProcessingErrorData"))
                {
                    if (sawData || otherPayload) { return Reject(L"ambiguous_event_fields"); }
                    otherPayload = true;
                }
                return true;
            }
            if (depth > 2) { return field == None || Reject(L"nested_event_value"); }
            field = None;
            const bool strictData = archive || kind == Kind::CiPolicy || kind == Kind::Whql || kind == Kind::CiSigning || kind == Kind::SystemManifest;
            if (kind == Kind::Storage && group == Group::Data)
            {
                if (!namespaced || (name != L"Data" && name != L"Binary")) { return Reject(L"unsupported_event_template"); }
                if (name == L"Binary")
                {
                    if (!seen[Port]) { return Reject(L"event_property_order_mismatch"); }
                    field = Raw;
                }
            }
            if (strictData && group == Group::Data && (!namespaced || name != L"Data"))
            { return Reject(L"unsupported_event_template"); }
            if (!namespaced) { return true; }
            if (group == Group::System)
            {
                if (name == L"Provider") { field = Provider; }
                else if (name == L"TimeCreated") { field = Time; }
                else if (name == L"EventID")
                {
                    field = Id;
                    if (kind == Kind::Storage && !Attribute(reader, L"Qualifiers", qualifiers))
                    { return Reject(L"event_qualifiers_unavailable"); }
                }
                else if (kind == Kind::Storage && name == L"Level") { field = StorageLevel; }
                else if (name == L"Version") { field = Version; }
                else if (name == L"EventRecordID") { field = RecordId; }
                else if (name == L"Channel") { field = Channel; }
                else if (readComputer && name == L"Computer") { field = Computer; }
                else if (kind == Kind::CiSigning && name == L"Correlation") { field = Correlation; }
            }
            if (group == Group::Data && name == L"Data")
            {
                std::wstring key;
                const bool named = Attribute(reader, L"Name", key);
                if (kind == Kind::Storage)
                {
                    if (named || seen[Raw]) { return Reject(L"unsupported_event_template"); }
                    field = Port;
                }
                if (archive)
                {
                    ++propertyIndex;
                    if (!named || key.empty() || propertyIndex > archive->propertyCount ||
                        (key == L"Length") != (propertyIndex + 1 == archive->propertyCount) ||
                        (key == L"RawData") != (propertyIndex == archive->propertyCount))
                    { return Reject(L"event_property_order_mismatch"); }
                }
                if (named)
                {
                    if (kind == Kind::Reboot)
                    {
                        if (key == L"BugcheckCode") { field = StopCode; }
                        else if (key == L"BugcheckParameter1") { field = Parameter1; }
                        else if (key == L"BugcheckParameter2") { field = Parameter2; }
                        else if (key == L"BugcheckParameter3") { field = Parameter3; }
                        else if (key == L"BugcheckParameter4") { field = Parameter4; }
                    }
                    else if (kind == Kind::Clock)
                    {
                        if (key == L"OldTime") { field = OldTime; }
                        else if (key == L"NewTime") { field = NewTime; }
                    }
                    else if (kind == Kind::BootStart || kind == Kind::BootRevision)
                    {
                        if (key == L"StartTime") { field = StartTime; }
                        else if (kind == Kind::BootRevision)
                        {
                            if (key == L"MajorVersion") { field = OsMajor; }
                            else if (key == L"MinorVersion") { field = OsMinor; }
                            else if (key == L"BuildVersion") { field = OsBuild; }
                            else if (key == L"QfeVersion") { field = OsRevision; }
                        }
                    }
                    else if (kind == Kind::CiSigning || kind == Kind::SystemManifest)
                    {
                        const size_t limit = kind == Kind::SystemManifest ? manifestPropertyLimit : 64;
                        if (key.empty() || namedData.size() >= limit) { return Reject(L"unsupported_event_template"); }
                        namedData.emplace_back(std::move(key), L"");
                        field = reader.IsEmptyElement() ? None : NamedProperty;
                        return true;
                    }
                    else if (kind == Kind::CiPolicy)
                    {
                        const auto last = std::end(PolicyNames);
                        const auto it = std::find(std::begin(PolicyNames), last, View(key));
                        if (it == last) { return Reject(L"unsupported_event_template"); }
                        field = static_cast<Field>(PolicyNameLength + (it - std::begin(PolicyNames)));
                    }
                    else if (kind == Kind::Whql)
                    {
                        if (key == L"Settings") { field = WhqlSettings; }
                        else if (key == L"Exemption") { field = WhqlExemption; }
                        else { return Reject(L"unsupported_event_template"); }
                    }
                    else if (kind == Kind::WerSystem)
                    {
                        if (key == L"param1") { field = StopCode; }
                        else if (key == L"param3") { field = ReportGuid; }
                    }
                    else if (kind == Kind::WerApplication)
                    {
                        if (key == L"EventName") { field = EventName; }
                        else if (key == L"ReportId") { field = ReportGuid; }
                        else if (key.size() == 2 && key[0] == L'P' && key[1] >= L'1' && key[1] <= L'5')
                        { field = static_cast<Field>(StopCode + (key[1] - L'1')); }
                    }
                    else if (key == L"RawData") { field = Raw; }
                    else if (key == L"Length") { field = Length; }
                }
                else if (strictData) { return Reject(L"unsupported_event_template"); }
            }
            if (field == None) { return true; }
            if (seen[field]) { return Reject(L"ambiguous_event_fields"); }
            seen[field] = true;
            if (field == Provider)
            {
                if (!Attribute(reader, L"Name", text[Provider])) { return Reject(L"provider_identity_unavailable"); }
                // The supported classic storage provider has no manifest GUID.
                if (kind == Kind::Storage ? reader.MoveToAttributeByName(L"Guid", L"") != S_FALSE :
                    !Attribute(reader, L"Guid", providerGuid)) { return Reject(L"provider_identity_unavailable"); }
            }
            if (field == Time && !Attribute(reader, L"SystemTime", text[Time])) { return Reject(L"event_metadata_incomplete"); }
            if (field == Correlation && !Attribute(reader, L"ActivityID", text[Correlation])) { return Reject(L"activity_id_unavailable"); }
            if (reader.IsEmptyElement()) { field = None; }
            return true;
        }

        bool Value(View value)
        {
            if (kind == Kind::SystemManifest && group == Group::Data && field == None)
            { return std::all_of(value.begin(), value.end(), XmlSpace) || Reject(L"unsupported_event_template"); }
            if (field == None) { return true; }
            if (field == NamedProperty)
            {
                auto& target = namedData.back().second;
                if (value.size() > 2ull * UINT16_MAX - target.size()) { return Reject(L"event_field_limit"); }
                target.append(value);
                return true;
            }
            if (field == Provider || field == Time || field == Correlation)
            {
                for (wchar_t c : value) { if (!XmlSpace(c)) { return Reject(L"unexpected_metadata_text"); } }
                return true;
            }
            if (field != Raw)
            {
                const size_t limit = field == PolicyName || field == PolicyId ? UINT16_MAX :
                    field == PolicyHash ? 2u * UINT16_MAX : 256;
                if (value.size() > limit - text[field].size()) { return Reject(L"event_field_limit"); }
                text[field].append(value);
                return true;
            }
            if (payloadError) { return true; }
            for (wchar_t c : value)
            {
                if (XmlSpace(c)) { continue; }
                const int nibble = Nibble(c);
                if (nibble < 0) { payloadError = L"invalid_payload_hex"; break; }
                if (high < 0) { high = nibble; continue; }
                if (payload.size() == MaxPayload) { payloadError = L"event_payload_limit"; break; }
                payload.push_back(static_cast<uint8_t>(high * 16 + nibble));
                high = -1;
            }
            return true;
        }

        bool Read(IXmlReader& reader)
        {
            XmlNodeType type{};
            HRESULT hr;
            unsigned nodes = 0;
            while ((hr = reader.Read(&type)) == S_OK)
            {
                if (++nodes > 4096) { return Reject(L"event_node_limit"); }
                UINT depth = 0;
                if (reader.GetDepth(&depth) != S_OK) { return false; }
                if (type == XmlNodeType_Element)
                {
                    const wchar_t *local = nullptr, *ns = nullptr;
                    UINT nl = 0, nn = 0;
                    if (reader.GetLocalName(&local, &nl) != S_OK || reader.GetNamespaceUri(&ns, &nn) != S_OK ||
                        !Start(reader, depth, View(local, nl), View(ns ? ns : L"", nn) == EventNamespace)) { return false; }
                }
                else if (type == XmlNodeType_EndElement)
                {
                    // XmlLite reports a closing tag one level deeper than its opening tag.
                    if (depth <= 3) { field = None; }
                    if (depth <= 2) { group = Group::Other; }
                }
                else if ((field != None || (kind == Kind::SystemManifest && group == Group::Data)) &&
                    (type == XmlNodeType_Text || type == XmlNodeType_CDATA || type == XmlNodeType_Whitespace))
                {
                    const wchar_t* value = nullptr;
                    UINT size = 0;
                    if (reader.GetValue(&value, &size) != S_OK || !Value(View(value, size))) { return false; }
                }
            }
            return hr == S_FALSE;
        }

        struct Identity { uint64_t id, version, recordId; std::optional<uint64_t> fileTime; };

        std::optional<Identity> Metadata(const wchar_t* name, const wchar_t* guid, const wchar_t* channel = L"System")
        {
            if (!seen[Provider] || text[Provider] != name || providerGuid.size() != 38 ||
                CompareStringOrdinal(providerGuid.c_str(), 38, guid, 38, TRUE) != CSTR_EQUAL ||
                text[Channel] != channel) { status = L"different_event_source"; return {}; }
            const auto id = Decimal(text[Id], UINT16_MAX), version = Decimal(text[Version], UINT8_MAX);
            const auto recordId = Decimal(text[RecordId], UINT64_MAX);
            std::optional<uint64_t> time;
            if (!id || !version || !recordId || !*recordId || !UtcTimestamp(text[Time], time))
            { status = L"event_metadata_incomplete"; return {}; }
            metadata = L"{\"provider\":" + Quote(name) + L",\"channel\":" + Quote(channel) + L",\"event_id\":" +
                std::to_wstring(*id) + L",\"version\":" + std::to_wstring(*version) + L",\"event_record_id\":" +
                Quote(std::to_wstring(*recordId)) + L",\"system_time_utc\":" + Quote(text[Time]) + L"}";
            return Identity{*id, *version, *recordId, time};
        }

        void Compare(const WheaRecord& dump)
        {
            const auto identity = Metadata(L"Microsoft-Windows-WHEA-Logger", WheaProvider);
            if (!identity) { return; }
            if (archive && (identity->recordId != archive->recordId || identity->id != archive->eventId ||
                identity->version != archive->version || identity->fileTime != archive->fileTime))
            { status = L"event_metadata_disagreement"; return; }
            const auto id = identity->id;
            // Version-zero WHEA-Logger manifest templates expose Length and RawData together.
            if (identity->version != 0 || !((id >= 1 && id <= 3) || (id >= 16 && id <= 29) || (id >= 40 && id <= 47)))
            { status = L"unsupported_event_template"; return; }
            if (seen[Length]) { declaredBytes = Decimal(text[Length], UINT32_MAX); }
            if (!sawData || !seen[Raw]) { status = L"event_payload_missing"; return; }
            if (payloadError) { status = payloadError; return; }
            if (high >= 0) { status = L"invalid_payload_hex"; return; }
            decodedBytes = payload.size();
            if (!seen[Length]) { status = L"event_payload_missing"; return; }
            if (!declaredBytes || !*declaredBytes || *declaredBytes != *decodedBytes)
            { status = L"event_length_mismatch"; return; }
            if (archive && (propertyIndex != archive->propertyCount || payload != archive->payload))
            { status = L"event_payload_disagreement"; return; }
            payloadDigest = ContentHash::Bytes(payload);
            if (payloadDigest.empty()) { status = L"event_hash_unavailable"; return; }
            if (dump.status != L"linked") { status = L"dump_record_unavailable"; return; }
            samePayload = dump.captured == payload.size() && dump.digest == payloadDigest;
            status = *samePayload ? L"matching_payload_bytes" : L"different_payload_bytes";
        }

        WheaEventComparison Result(const WheaRecord& dump) const
        {
            std::wstring prefix = L"{\"schema\":\"kn.whea_event_comparison.v1\"";
            if (archive)
            {
                const auto& a = *archive;
                prefix = L"{\"schema\":\"kn.whea_event_comparison.v2\",\"whea_archive\":{\"log_sha256\":" +
                    (a.digest.empty() ? L"null" : Quote(a.digest)) + L",\"log_bytes\":" +
                    (a.digest.empty() ? L"null" : std::to_wstring(a.bytes)) + L",\"requested_record_id\":" +
                    Quote(std::to_wstring(a.recordId)) + L",\"win32_error\":" +
                    (a.error ? std::to_wstring(*a.error) : L"null") + L",\"typed_whea_fields\":";
                if (a.propertyCount)
                {
                    const auto hash = ContentHash::Bytes(a.payload);
                    prefix += L"{\"event_id\":" + std::to_wstring(a.eventId) + L",\"version\":" +
                        std::to_wstring(a.version) + L",\"filetime_100ns\":" + Quote(std::to_wstring(a.fileTime)) +
                        L",\"property_count\":" + std::to_wstring(a.propertyCount) + L",\"payload_bytes\":" +
                        std::to_wstring(a.payload.size()) + L",\"payload_sha256\":" +
                        (hash.empty() ? L"null" : Quote(hash)) + L"}";
                }
                else { prefix += L"null"; }
                prefix += L"}";
            }
            return {prefix + L",\"status\":" + Quote(status) +
                L",\"xml_sha256\":" + (xmlDigest.empty() ? L"null" : Quote(xmlDigest)) + L",\"xml_bytes\":" +
                (xmlDigest.empty() ? L"null" : std::to_wstring(xmlBytes)) + L",\"event\":" + metadata +
                L",\"declared_payload_bytes\":" + (declaredBytes ? std::to_wstring(*declaredBytes) : L"null") +
                L",\"payload_bytes\":" + (decodedBytes ? std::to_wstring(*decodedBytes) : L"null") +
                L",\"payload_sha256\":" + (payloadDigest.empty() ? L"null" : Quote(payloadDigest)) +
                L",\"dump_record_sha256\":" + (dump.status == L"linked" ? Quote(dump.digest) : L"null") +
                L",\"same_payload_bytes\":" + (samePayload ? (*samePayload ? L"true" : L"false") : L"null") +
                L",\"source_authenticated\":false}", samePayload, dump.status == L"linked", !payloadDigest.empty(), archive != nullptr};
        }
    };

    bool Parse(const BYTE* bytes, UINT count, Event& event)
    {
        const HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(initialized)) { return event.Reject(L"xml_reader_unavailable"); }
        struct Apartment { ~Apartment() { CoUninitialize(); } } apartment;
        ComPtr<IStream> stream;
        stream.Attach(SHCreateMemStream(bytes, count));
        ComPtr<IXmlReader> reader;
        if (!stream || FAILED(CreateXmlReader(__uuidof(IXmlReader), reinterpret_cast<void**>(reader.GetAddressOf()), nullptr)) ||
            FAILED(reader->SetProperty(XmlReaderProperty_ConformanceLevel, XmlConformanceLevel_Document)) ||
            FAILED(reader->SetProperty(XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit)) ||
            FAILED(reader->SetProperty(XmlReaderProperty_XmlResolver, 0)) ||
            FAILED(reader->SetProperty(XmlReaderProperty_MaxElementDepth, 32)) || FAILED(reader->SetInput(stream.Get())))
        { return event.Reject(L"xml_reader_unavailable"); }
        return event.Read(*reader.Get());
    }
}

const wchar_t* DecodeStorageReset(const BYTE* xml, UINT byteCount, StorageResetEvent& row,
    const std::wstring& computer, const std::wstring& port, const std::vector<uint8_t>& binary)
{
    Event event;
    event.kind = Event::Kind::Storage;
    event.readComputer = true;
    if (!Parse(xml, byteCount, event)) { return event.status; }
    if (event.text[Provider] != L"stornvme" || event.text[Channel] != L"System" || computer.empty() ||
        event.text[Computer] != computer) { return L"different_event_source"; }
    if (event.text[Id] != L"129" || event.qualifiers != L"32772" || event.text[StorageLevel] != L"3" ||
        event.text[Version] != L"0" || event.text[RecordId] != std::to_wstring(row.recordId))
    { return L"storage_metadata_mismatch"; }
    if (!UtcTimestamp(event.text[Time], row.xmlTime) || !row.xmlTime || !*row.xmlTime ||
        row.xmlTime != row.typedTime || *row.xmlTime > INT64_MAX) { return L"storage_time_mismatch"; }
    if (!event.seen[Raw] || event.high >= 0 || event.payloadError || event.payload != binary ||
        binary.size() != 64 || event.text[Port] != port) { return L"storage_fields_mismatch"; }
    constexpr View prefix = L"\\Device\\RaidPort";
    if (port.compare(0, prefix.size(), prefix) != 0) { return L"unsupported_port_name"; }
    const auto number = Decimal(View(port).substr(prefix.size()), UINT32_MAX);
    if (!number || port != std::wstring(prefix) + std::to_wstring(*number)) { return L"unsupported_port_name"; }
    row.payloadDigest = ContentHash::Bytes(binary);
    ContentHash hash;
    if (row.payloadDigest.empty() || !hash.Add(xml, byteCount) || (row.xmlDigest = hash.Finish()).empty())
    { return L"storage_hash_unavailable"; }
    row.port = static_cast<unsigned>(*number);
    return L"observed";
}

void DecodeRebootEvent(const BYTE* xml, UINT byteCount, RebootEventComparison& result, std::wstring* computer)
{
    Event event;
    event.kind = Event::Kind::Reboot;
    event.readComputer = computer != nullptr;
    if (computer) { computer->clear(); }
    if (!Parse(xml, byteCount, event)) { result.status = event.status; return; }
    const auto id = event.Metadata(L"Microsoft-Windows-Kernel-Power", PowerProvider);
    if (!id) { result.status = event.status; return; }
    result.metadata = event.metadata;
    if (id->recordId != result.recordId) { result.status = L"record_id_mismatch"; return; }
    if (id->id != 41 || id->version > 10) { result.status = L"unsupported_event_template"; return; }
    if (computer) { *computer = event.text[Computer]; }
    result.eventVersion = static_cast<unsigned>(id->version);
    result.xmlFileTime = id->fileTime;
    if (!id->version) { result.status = L"event_stop_code_unavailable"; return; }
    SavedCrashStop stop;
    const auto code = Decimal(event.text[StopCode], UINT32_MAX);
    if (!code) { result.status = L"event_stop_fields_invalid"; return; }
    stop.code = static_cast<ULONG>(*code);
    result.eventCode = stop.code;
    // The version-one manifest has a code but no bugcheck parameters.
    if (id->version == 1) { result.status = stop.code ? L"event_code_only" : L"event_stop_code_unavailable"; return; }
    for (size_t i = 0; i < stop.args.size(); ++i)
    {
        const auto& text = event.text[Parameter1 + i];
        if (text.size() < 3 || text.size() > 18 || text[0] != L'0' || (text[1] != L'x' && text[1] != L'X'))
        { result.status = L"event_stop_fields_invalid"; return; }
        for (size_t j = 2; j < text.size(); ++j)
        {
            const auto digit = Nibble(text[j]);
            if (digit < 0) { result.status = L"event_stop_fields_invalid"; return; }
            stop.args[i] = (stop.args[i] << 4) | static_cast<unsigned>(digit);
        }
    }
    result.eventStop = stop;
    result.status = stop.code ? L"dump_stop_unqualified" : L"event_stop_code_unavailable";
}

namespace
{
    View Trim(View v)
    {
        while (!v.empty() && XmlSpace(v.front())) { v.remove_prefix(1); }
        while (!v.empty() && XmlSpace(v.back())) { v.remove_suffix(1); }
        return v;
    }

    std::optional<uint64_t> WerHex(View v, bool prefixed, size_t maxDigits)
    {
        v = Trim(v);
        if (prefixed)
        {
            if (v.size() < 2 || v[0] != L'0' || (v[1] != L'x' && v[1] != L'X')) { return {}; }
            v.remove_prefix(2);
        }
        if (v.empty() || v.size() > maxDigits) { return {}; }
        uint64_t value = 0;
        for (const auto c : v)
        {
            const auto digit = Nibble(c);
            if (digit < 0) { return {}; }
            value = (value << 4) | static_cast<unsigned>(digit);
        }
        return value;
    }

    std::optional<SavedCrashStop> WerStop(const Event& event, bool system)
    {
        std::array<View, 5> words{};
        if (system)
        {
            View packed = Trim(event.text[StopCode]);
            auto open = packed.find(L'(');
            if (open == View::npos || packed.back() != L')') { return {}; }
            words[0] = packed.substr(0, open);
            packed.remove_prefix(open + 1);
            packed.remove_suffix(1);
            for (size_t i = 1; i < words.size() - 1; ++i)
            {
                const auto comma = packed.find(L',');
                if (comma == View::npos) { return {}; }
                words[i] = packed.substr(0, comma);
                packed.remove_prefix(comma + 1);
            }
            words.back() = packed;
        }
        else
        {
            for (size_t i = 0; i < words.size(); ++i) { words[i] = event.text[StopCode + i]; }
        }
        SavedCrashStop stop;
        const auto code = WerHex(words[0], system, 8);
        if (!code || !*code) { return {}; }
        stop.code = static_cast<ULONG>(*code);
        for (size_t i = 0; i < stop.args.size(); ++i)
        {
            const auto value = WerHex(words[i + 1], system, 16);
            if (!value) { return {}; }
            stop.args[i] = *value;
        }
        return stop;
    }

    std::wstring ReportId(View v, bool allowZero = false)
    {
        if (v.size() == 38 && v.front() == L'{' && v.back() == L'}') { v = v.substr(1, 36); }
        if (v.size() != 36) { return {}; }
        std::wstring canonical(v);
        bool nonzero = false;
        for (size_t i = 0; i < v.size(); ++i)
        {
            if (i == 8 || i == 13 || i == 18 || i == 23)
            { if (v[i] != L'-') { return {}; } continue; }
            const auto digit = Nibble(v[i]);
            if (digit < 0) { return {}; }
            canonical[i] = L"0123456789abcdef"[digit];
            nonzero = nonzero || digit != 0;
        }
        return nonzero || allowZero ? canonical : L"";
    }
}

void DecodeWerReport(const BYTE* xml, UINT byteCount, WerRecordKind kind, WerRecord& row)
{
    row = WerRecord{row.id};
    if (kind == WerRecordKind::Restart) { row.status = L"unsupported_event_template"; return; }
    const bool system = kind == WerRecordKind::SystemReport;
    Event event;
    event.kind = system ? Event::Kind::WerSystem : Event::Kind::WerApplication;
    event.readComputer = true;
    if (!Parse(xml, byteCount, event)) { row.status = event.status; return; }
    const auto id = system ? event.Metadata(L"Microsoft-Windows-WER-SystemErrorReporting", L"{abce23e7-de45-4366-8631-84fa6c525952}") :
        event.Metadata(L"Windows Error Reporting", L"{0ead09bd-2157-539a-8d6d-c87f95b64d70}", L"Application");
    if (!id) { row.status = event.status; return; }
    if (id->recordId != row.id) { row.status = L"record_id_mismatch"; return; }
    if (id->id != 1001 || id->version != (system ? 1u : 0u)) { row.status = L"unsupported_event_template"; return; }
    if (!system && event.text[EventName] != L"BlueScreen") { row.status = L"other_report_type"; return; }
    row.version = static_cast<unsigned>(id->version);
    row.time = id->fileTime;
    row.computer = event.text[Computer];
    row.reportGuid = ReportId(event.text[ReportGuid]);
    row.stop = WerStop(event, system);
    row.status = !row.stop ? L"stop_tuple_unavailable" : row.reportGuid.empty() ? L"report_identifier_unavailable" : L"observed";
}

const wchar_t* DecodeRebootClockChange(const BYTE* xml, UINT byteCount, RebootClockChange& change)
{
    Event event;
    event.kind = Event::Kind::Clock;
    if (!Parse(xml, byteCount, event)) { return event.status; }
    const auto id = event.Metadata(L"Microsoft-Windows-Kernel-General", GeneralProvider);
    if (!id) { return event.status; }
    if (id->recordId != change.recordId) { return L"record_id_mismatch"; }
    if (id->id != 1 || id->version > 4 || id->version != change.version) { return L"unsupported_event_template"; }
    UtcTimestamp(event.text[OldTime], change.oldTime);
    UtcTimestamp(event.text[NewTime], change.newTime);
    if (!change.oldTime || !change.newTime || !*change.oldTime || !*change.newTime ||
        *change.oldTime > INT64_MAX || *change.newTime > INT64_MAX) { return L"clock_fields_invalid"; }
    return nullptr;
}

const wchar_t* DecodeRebootBootStart(const BYTE* xml, UINT byteCount, RebootBootStart& start)
{
    start.xmlTime.reset();
    Event event;
    event.kind = Event::Kind::BootStart;
    if (!Parse(xml, byteCount, event)) { return event.status; }
    const auto id = event.Metadata(L"Microsoft-Windows-Kernel-General", GeneralProvider);
    if (!id) { return event.status; }
    if (id->recordId != start.recordId) { return L"record_id_mismatch"; }
    if (id->id != 12 || id->version != 0 || start.version != id->version) { return L"unsupported_event_template"; }
    UtcTimestamp(event.text[StartTime], start.xmlTime);
    if (!start.xmlTime || !*start.xmlTime || *start.xmlTime > INT64_MAX) { return L"start_time_invalid"; }
    return nullptr;
}

const wchar_t* etl_platform::DecodeBootRevisionXml(const BYTE* xml, UINT size, uint64_t record, BootValues& fields)
{
    fields = {};
    Event event;
    event.kind = Event::Kind::BootRevision;
    event.readComputer = true;
    if (!Parse(xml, size, event)) { return event.status; }
    const auto id = event.Metadata(L"Microsoft-Windows-Kernel-General", GeneralProvider);
    if (!id) { return event.status; }
    if (id->recordId != record) { return L"record_id_mismatch"; }
    if (id->id != 12 || id->version != 0) { return L"unsupported_event_template"; }
    const auto major = Decimal(event.text[OsMajor], ULONG_MAX), minor = Decimal(event.text[OsMinor], ULONG_MAX);
    const auto build = Decimal(event.text[OsBuild], ULONG_MAX), revision = Decimal(event.text[OsRevision], ULONG_MAX);
    std::optional<uint64_t> start;
    if (!major || !*major || !minor || !build || !*build || !revision ||
        !UtcTimestamp(event.text[StartTime], start) || !start || !*start || *start > INT64_MAX ||
        event.text[Computer].empty() || event.text[Computer].size() > 255) { return L"boot_fields_unavailable"; }
    fields = {static_cast<ULONG>(*major), static_cast<ULONG>(*minor), static_cast<ULONG>(*build),
        static_cast<ULONG>(*revision), *start, event.text[Computer]};
    return nullptr;
}

namespace
{
    template<class Fields>
    const wchar_t* ReadManifestIdentity(const BYTE* xml, UINT size, uint64_t record, Event& event, Fields& fields,
        const etl_platform::ManifestProvider& provider = etl_platform::CodeIntegrityManifest)
    {
        event.readComputer = true;
        if (!Parse(xml, size, event)) { return event.status; }
        const auto meta = event.Metadata(provider.name, provider.guidText, provider.channel);
        if (!meta) { return event.status; }
        if (meta->recordId != record) { return L"record_id_mismatch"; }
        fields.eventId = static_cast<unsigned>(meta->id);
        fields.version = static_cast<unsigned>(meta->version);
        if (!Fields::Supports(fields.eventId, fields.version)) { return L"unsupported_event_template"; }
        fields.time = meta->fileTime.value_or(0);
        fields.computer = std::move(event.text[Computer]);
        return nullptr;
    }

    bool HasClockAndComputer(const etl_platform::RecordedEventIdentity& fields)
    {
        return fields.time && fields.time <= INT64_MAX && !fields.computer.empty() && fields.computer.size() <= 255;
    }

    std::optional<DWORD> NamedDword(const Event& event, size_t index, const wchar_t* name, bool allowHex = false)
    {
        if (index >= event.namedData.size() || event.namedData[index].first != name) { return std::nullopt; }
        const auto& s = event.namedData[index].second;
        const auto parsed = allowHex && s.size() > 2 && s[0] == L'0' && (s[1] == L'x' || s[1] == L'X') ?
            WerHex(s, true, 8) : Decimal(s, UINT32_MAX);
        if (!parsed) { return std::nullopt; }
        return static_cast<DWORD>(*parsed);
    }
}

const wchar_t* etl_platform::DecodeWininitXml(const BYTE* xml, UINT size, uint64_t record, WininitValues& fields)
{
    fields = {};
    Event event;
    event.kind = Event::Kind::SystemManifest;
    WininitValues value;
    if (auto issue = ReadManifestIdentity(xml, size, record, event, value, WininitManifest)) { return issue; }
    if (!HasClockAndComputer(value)) { return L"event_metadata_incomplete"; }
    if (event.otherPayload) { return L"unsupported_event_template"; }
    const auto& body = event.namedData;
    const auto number = [&](size_t index, const wchar_t* key, std::optional<DWORD>& dest, bool allowHex = false) {
        dest = NamedDword(event, index, key, allowHex);
        return dest.has_value();
    };
    if (value.eventId == 14)
    {
        if ((body.size() != 2 && body.size() != 3) || !number(0, L"Config", value.config, true) ||
            !number(1, L"IsTestConfig", value.testMode) || (body.size() == 3 && !number(2, L"IsAutoEnabled", value.autoEnabled)))
        { return L"unsupported_event_template"; }
    }
    else if (!body.empty() || value.eventId == 16 || value.eventId == 17)
    {
        // Older version-zero 13 and 15 templates also carried Level.
        if (body.size() != 1 || !number(0, L"Level", value.level)) { return L"unsupported_event_template"; }
    }
    ContentHash hash;
    if (!hash.Add(xml, size) || (value.xmlHash = hash.Finish()).empty()) { return L"event_xml_digest_unavailable"; }
    fields = std::move(value);
    return nullptr;
}

const wchar_t* etl_platform::CheckWininitProperties(const WininitValues& fields, const EVT_VARIANT* values, DWORD count)
{
    if (!WininitValues::Supports(fields.eventId, fields.version) || count != fields.PropertyCount() || (count && !values))
    { return L"unsupported_event_template"; }
    DWORD i = 0;
    for (const auto& expected : {fields.config, fields.testMode, fields.autoEnabled, fields.level})
    {
        if (!expected) { continue; }
        const auto& v = values[i++];
        if (v.Type != EvtVarTypeUInt32 && !(fields.config && i == 1 && v.Type == EvtVarTypeHexInt32)) { return L"unsupported_event_template"; }
        if (v.UInt32Val != *expected) { return L"event_fields_disagree"; }
    }
    return nullptr;
}

const wchar_t* etl_platform::DecodeVbsBootXml(const BYTE* xml, UINT size, uint64_t record, VbsBootValues& fields)
{
    fields = {};
    Event event;
    event.kind = Event::Kind::SystemManifest;
    VbsBootValues value;
    if (auto issue = ReadManifestIdentity(xml, size, record, event, value, KernelBootManifest)) { return issue; }
    if (!HasClockAndComputer(value)) { return L"event_metadata_incomplete"; }
    const auto status = NamedDword(event, 0, L"Status", true);
    const auto reason = NamedDword(event, 1, L"EnableDisableReason");
    const auto policy = NamedDword(event, 2, L"VsmPolicy");
    if (event.otherPayload || event.namedData.size() != 3 || !status || !reason || !policy) { return L"unsupported_event_template"; }
    value.status = *status;
    value.reason = *reason;
    value.policy = *policy;
    ContentHash hash;
    if (!hash.Add(xml, size) || (value.xmlHash = hash.Finish()).empty()) { return L"event_xml_digest_unavailable"; }
    fields = std::move(value);
    return nullptr;
}

const wchar_t* etl_platform::CheckVbsBootProperties(const VbsBootValues& v, const EVT_VARIANT* fields, DWORD count)
{
    if (!VbsBootValues::Supports(v.eventId, v.version) || !fields || count != v.PropertyCount()) { return L"unsupported_event_template"; }
    const DWORD expected[] = {v.status, v.reason, v.policy};
    for (DWORD i = 0; i < count; ++i)
    {
        if (fields[i].Type != EvtVarTypeUInt32) { return L"unsupported_event_template"; }
        if (fields[i].UInt32Val != expected[i]) { return L"event_fields_disagree"; }
    }
    return nullptr;
}

namespace
{
    using DriverFields = std::vector<std::pair<std::wstring, std::wstring>>;

    bool DriverLayout(const DriverFields& fields, unsigned version)
    {
        auto matches = [&](std::initializer_list<View> names) {
            return fields.size() == names.size() && std::equal(names.begin(), names.end(), fields.begin(),
                [](View name, const auto& field) { return name == field.first; });
        };
        if (version == 2) { return matches({L"SequenceNumber",L"UtcTime",L"ImageLoaded",L"Hashes",L"Signed",L"Signature"}); }
        if (matches({L"RuleName",L"UtcTime",L"ImageLoaded",L"Hashes",L"Signed",L"Signature",L"SignatureStatus"})) { return true; }
        return version == 3 && (matches({L"UtcTime",L"ImageLoaded",L"Hashes",L"Signed",L"Signature",L"SignatureStatus"}) ||
            matches({L"UtcTime",L"ImageLoaded",L"Hashes",L"Signed",L"SignatureStatus",L"Signature"}) ||
            matches({L"UtcTime",L"ImageLoaded",L"Hashes",L"Signed",L"Signature"}));
    }

    const wchar_t* DriverHashes(View text, DriverFields& hashes)
    {
        if (text.empty() || text == L"-") { return L"not_recorded"; }
        const auto hex = [](View value) {
            return !value.empty() && value.size() <= 128 && value.size() % 2 == 0 &&
                std::all_of(value.begin(), value.end(), [](wchar_t c) { return Nibble(c) >= 0; });
        };
        const auto normalized = [](View value) {
            std::wstring lower(value);
            for (auto& c : lower) { if (c >= L'A' && c <= L'F') { c += L'a' - L'A'; } }
            return lower;
        };
        if (hex(text)) { hashes.emplace_back(L"", normalized(text)); return L"unlabelled_hash"; }
        DriverFields parsed;
        for (;;)
        {
            if (parsed.size() == 16) { return L"hash_list_limit"; }
            const auto comma = text.find(L',');
            const auto token = text.substr(0, comma);
            const auto eq = token.find(L'=');
            if (eq == View::npos || !eq || eq > 16) { return L"invalid_hash_list"; }
            std::wstring algorithm(token.substr(0, eq));
            for (auto& c : algorithm)
            {
                if (c >= L'a' && c <= L'z') { c -= L'a' - L'A'; }
                else if (!((c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9'))) { return L"invalid_hash_list"; }
            }
            const auto value = token.substr(eq + 1);
            size_t width = algorithm == L"SHA256" ? 64 : algorithm == L"SHA1" ? 40 :
                algorithm == L"MD5" || algorithm == L"IMPHASH" ? 32 : 0;
            if (!hex(value) || (width && width != value.size())) { return L"invalid_hash_list"; }
            if (std::any_of(parsed.begin(), parsed.end(), [&](const auto& entry) { return entry.first == algorithm; }))
            { return L"duplicate_hash_algorithm"; }
            parsed.emplace_back(std::move(algorithm), normalized(value));
            if (comma == View::npos) { break; }
            text.remove_prefix(comma + 1);
        }
        hashes = std::move(parsed);
        return L"decoded";
    }
}

const wchar_t* etl_platform::DecodeDriverLoadXml(const BYTE* xml, UINT size, uint64_t record, DriverLoadXml& fields)
{
    fields = {};
    Event event;
    event.kind = Event::Kind::SystemManifest;
    event.manifestPropertyLimit = 7;
    DriverLoadXml row;
    if (auto issue = ReadManifestIdentity(xml, size, record, event, row, SysmonManifest)) { return issue; }
    if (!HasClockAndComputer(row)) { return L"event_metadata_incomplete"; }
    if (event.otherPayload || !DriverLayout(event.namedData, row.version)) { return L"unsupported_event_template"; }
    for (const auto& [name, value] : event.namedData)
    {
        if (name == L"SequenceNumber")
        {
            row.sequence = Decimal(value, UINT64_MAX);
            if (!row.sequence) { return L"event_fields_disagree"; }
        }
        else if (name == L"UtcTime" && value.size() == 23 && value[10] == L' ' && value[19] == L'.')
        {
            auto utc = value + L"Z";
            utc[10] = L'T';
            std::optional<uint64_t> tick;
            if (UtcTimestamp(utc, tick) && tick && *tick && *tick <= INT64_MAX - 9999) { row.loadMillisecond = tick; }
        }
        else if (name == L"ImageLoaded")
        {
            const auto slash = value.find_last_of(L"\\/");
            row.imageLeaf = slash == value.npos ? value : value.substr(slash + 1);
        }
        else if (name == L"Hashes") { row.hashStatus = DriverHashes(value, row.hashes); }
        else if (name == L"Signed") { row.signedText = value; }
        else if (name == L"Signature") { row.signature = value; }
        else if (name == L"SignatureStatus") { row.signatureStatus = value; }
    }
    ContentHash hash;
    if (!hash.Add(xml, size) || (row.xmlHash = hash.Finish()).empty()) { return L"event_xml_digest_unavailable"; }
    row.properties = std::move(event.namedData);
    fields = std::move(row);
    return nullptr;
}

const wchar_t* etl_platform::CheckDriverLoadProperties(const DriverLoadXml& row, const EVT_VARIANT* values, DWORD count)
{
    if (!values || !row.Supports(row.eventId, row.version) || count != row.properties.size() ||
        !DriverLayout(row.properties, row.version)) { return L"unsupported_event_template"; }
    for (DWORD i = 0; i < count; ++i)
    {
        if (row.properties[i].first == L"SequenceNumber")
        {
            if (values[i].Type != EvtVarTypeUInt64 || row.sequence != values[i].UInt64Val) { return L"event_fields_disagree"; }
        }
        else if (values[i].Type != EvtVarTypeString || !values[i].StringVal || row.properties[i].second != values[i].StringVal)
        { return L"event_fields_disagree"; }
    }
    return nullptr;
}

const wchar_t* etl_platform::DecodeBcdXml(const BYTE* xml, UINT size, uint64_t record, BcdXml& fields)
{
    fields = {};
    Event event;
    event.kind = Event::Kind::SystemManifest;
    event.manifestPropertyLimit = std::size(BcdFields);
    BcdXml row;
    if (auto issue = ReadManifestIdentity(xml, size, record, event, row, SecurityAuditManifest)) { return issue; }
    if (!HasClockAndComputer(row)) { return L"event_metadata_incomplete"; }
    if (event.otherPayload || event.namedData.size() != std::size(BcdFields)) { return L"unsupported_event_template"; }
    for (size_t i = 0; i < std::size(BcdFields); ++i)
    {
        auto& [name, text] = event.namedData[i];
        if (name != BcdFields[i].name) { return L"unsupported_event_template"; }
        if (BcdFields[i].domain == BcdDomain::Unreported) { continue; }
        if (text.size() <= 12 && text.compare(0, 2, L"%%") == 0)
        {
            const auto id = Decimal(View(text).substr(2), UINT32_MAX);
            if (id && text == L"%%" + std::to_wstring(*id)) { row.messageIds[i] = static_cast<DWORD>(*id); }
        }
        row.tokens[i] = std::move(text);
    }
    ContentHash hash;
    if (!hash.Add(xml, size) || (row.xmlHash = hash.Finish()).empty()) { return L"event_xml_digest_unavailable"; }
    fields = std::move(row);
    return nullptr;
}

const wchar_t* etl_platform::CheckBcdProperties(const BcdXml& row, const EVT_VARIANT* values, DWORD count)
{
    if (!values || !BcdValues::Supports(row.eventId, row.version) || count != row.PropertyCount()) { return L"unsupported_event_template"; }
    for (DWORD i = 0; i < count; ++i)
    {
        const auto type = i == 0 ? EvtVarTypeSid : i == 3 ? EvtVarTypeHexInt64 : EvtVarTypeString;
        if (values[i].Type != static_cast<DWORD>(type)) { return L"unsupported_event_template"; }
        if (BcdFields[i].domain != BcdDomain::Unreported && (!values[i].StringVal || row.tokens[i] != values[i].StringVal))
        { return L"event_fields_disagree"; }
    }
    return nullptr;
}

const wchar_t* etl_platform::ClassifyVbsBootIntervalRow(const EVT_VARIANT* meta, DWORD count, uint64_t record, const std::wstring& computer)
{
    if (!meta || count != EvtSystemPropertyIdEND) { return L"interval_metadata_unqualified"; }
    const auto text = [&](unsigned i) -> View {
        return meta[i].Type == EvtVarTypeString && meta[i].StringVal ? meta[i].StringVal : L"";
    };
    const auto provider = text(EvtSystemProviderName), host = text(EvtSystemComputer);
    const auto& number = meta[EvtSystemEventID];
    const auto& guid = meta[EvtSystemProviderGuid];
    if (text(EvtSystemChannel) != L"System" || provider.empty() || host.empty() || number.Type != EvtVarTypeUInt16 ||
        meta[EvtSystemEventRecordId].Type != EvtVarTypeUInt64 || meta[EvtSystemEventRecordId].UInt64Val != record ||
        (guid.Type != EvtVarTypeNull && (guid.Type != EvtVarTypeGuid || !guid.GuidVal)))
    { return L"interval_metadata_unqualified"; }
    if (CompareStringOrdinal(host.data(), -1, computer.c_str(), -1, TRUE) != CSTR_EQUAL) { return L"interval_computer_mismatch"; }
    const auto matches = [&](const GUID& expected) { return guid.Type == EvtVarTypeGuid && IsEqualGUID(*guid.GuidVal, expected); };
    const bool general = matches(GeneralGuid), power = matches(PowerGuid), kernelBoot = matches(KernelBootManifest.guid);
    if (general != (provider == L"Microsoft-Windows-Kernel-General") || power != (provider == L"Microsoft-Windows-Kernel-Power") ||
        kernelBoot != (provider == KernelBootManifest.name)) { return L"interval_provider_identity_conflict"; }
    const auto id = number.UInt16Val;
    if (general)
    {
        if (id == 1) { return L"intervening_clock_change"; }
        if (id == 12 || id == 13) { return L"intervening_boot_or_shutdown"; }
    }
    if (id == 41 && power) { return L"intervening_boot_or_shutdown"; }
    if ((id == 153 || id == 156) && kernelBoot) { return L"intervening_vbs_report"; }
    return nullptr;
}

const wchar_t* etl_platform::DecodeCiSigningXml(const BYTE* xml, UINT size, uint64_t record, CiSigningXml& fields)
{
    fields = {};
    Event event;
    event.kind = Event::Kind::CiSigning;
    CiSigningXml data;
    if (auto failure = ReadManifestIdentity(xml, size, record, event, data)) { return failure; }
    if (!HasClockAndComputer(data)) { return L"event_metadata_incomplete"; }
    data.activity = ReportId(event.text[Correlation]);
    if (data.activity.empty()) { return L"activity_id_unavailable"; }
    if (!event.sawData || event.namedData.empty()) { return L"unsupported_event_template"; }
    ContentHash hash;
    if (!hash.Add(xml, size) || (data.xmlHash = hash.Finish()).empty()) { return L"event_xml_digest_unavailable"; }
    data.record = record;
    data.data = std::move(event.namedData);
    fields = std::move(data);
    return nullptr;
}

bool etl_platform::CiSigningValueMatches(const EVT_VARIANT& v, const std::wstring& xml)
{
    switch (v.Type)
    {
    case EvtVarTypeByte: return Decimal(xml, UINT8_MAX) == v.ByteVal;
    case EvtVarTypeUInt16: return Decimal(xml, UINT16_MAX) == v.UInt16Val;
    case EvtVarTypeUInt32: return Decimal(xml, UINT32_MAX) == v.UInt32Val;
    case EvtVarTypeUInt64: return Decimal(xml, UINT64_MAX) == v.UInt64Val;
    case EvtVarTypeHexInt32: return WerHex(xml, true, 8) == v.UInt32Val;
    case EvtVarTypeBoolean: return xml == (v.BooleanVal ? L"true" : L"false");
    case EvtVarTypeString: return xml == (v.StringVal ? v.StringVal : L"");
    case EvtVarTypeAnsiString:
    {
        if (!v.AnsiStringVal || !*v.AnsiStringVal) { return xml.empty(); }
        // Windows manifest AnsiString uses the system code page. Require a lossless typed/XML comparison.
        const int n = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, v.AnsiStringVal, -1, nullptr, 0);
        if (n <= 0 || static_cast<size_t>(n - 1) != xml.size()) { return false; }
        std::wstring value(n, L'\0');
        return MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, v.AnsiStringVal, -1, value.data(), n) == n &&
            View(value.data(), n - 1) == xml;
    }
    case EvtVarTypeFileTime:
    {
        std::optional<uint64_t> ticks;
        return UtcTimestamp(xml, ticks) && ticks == v.FileTimeVal;
    }
    case EvtVarTypeGuid:
    {
        const auto id = ReportId(xml, true);
        GUID parsed{};
        return v.GuidVal && !id.empty() && SUCCEEDED(CLSIDFromString((L"{" + id + L"}").c_str(), &parsed)) && IsEqualGUID(parsed, *v.GuidVal);
    }
    case EvtVarTypeBinary:
        if (xml.size() != 2ull * v.Count || (v.Count && !v.BinaryVal)) { return false; }
        for (DWORD i = 0; i < v.Count; ++i)
        {
            if (Nibble(xml[2 * i]) != (v.BinaryVal[i] >> 4) || Nibble(xml[2 * i + 1]) != (v.BinaryVal[i] & 15)) { return false; }
        }
        return true;
    default: return false;
    }
}

const wchar_t* etl_platform::DecodeCiPolicyXml(const BYTE* xml, UINT size, uint64_t record, CiPolicyXml& fields)
{
    fields = {};
    Event event;
    event.kind = Event::Kind::CiPolicy;
    CiPolicyXml data;
    if (auto failure = ReadManifestIdentity(xml, size, record, event, data)) { return failure; }
    for (unsigned field = PolicyNameLength; field <= PolicyOptionsV2; ++field)
    {
        const bool required = field == PolicyType ? data.version == 0 : field == PolicyGuid ? data.version >= 1 :
            field == PolicyOptionsV2 ? data.version == 2 : true;
        if (event.seen[field] != required) { return L"unsupported_event_template"; }
    }
    if (!HasClockAndComputer(data)) { return L"event_metadata_incomplete"; }
    data.name = std::move(event.text[PolicyName]);
    data.id = std::move(event.text[PolicyId]);
    const auto status = WerHex(event.text[PolicyStatus], true, 8), options = WerHex(event.text[PolicyOptions], true, 8);
    const auto bytes = Decimal(event.text[PolicyHashSize], UINT16_MAX);
    if (Decimal(event.text[PolicyNameLength], UINT16_MAX) != data.name.size() ||
        Decimal(event.text[PolicyIdLength], UINT16_MAX) != data.id.size() || !status || !options ||
        !bytes || event.text[PolicyHash].size() != *bytes * 2) { return L"policy_fields_invalid"; }
    data.status = static_cast<DWORD>(*status);
    data.options = static_cast<DWORD>(*options);
    data.hash = std::move(event.text[PolicyHash]);
    for (auto& c : data.hash)
    {
        const auto digit = Nibble(c);
        if (digit < 0) { return L"policy_fields_invalid"; }
        c = L"0123456789abcdef"[digit];
    }
    if (!data.version)
    {
        const auto type = Decimal(event.text[PolicyType], UINT32_MAX);
        if (!type) { return L"policy_fields_invalid"; }
        data.type = static_cast<DWORD>(*type);
    }
    else
    {
        data.guid = ReportId(event.text[PolicyGuid], true);
        if (data.guid.empty()) { return L"policy_fields_invalid"; }
    }
    if (data.version == 2)
    {
        const auto extra = WerHex(event.text[PolicyOptionsV2], true, 8);
        if (!extra) { return L"policy_fields_invalid"; }
        data.optionsV2 = static_cast<DWORD>(*extra);
    }
    fields = std::move(data);
    return nullptr;
}

const wchar_t* etl_platform::CheckCiPolicyProperties(const CiPolicyXml& fields, const EVT_VARIANT* v, DWORD count)
{
    if (!v || fields.version > 2 || count != (fields.version == 2 ? 10u : 9u) ||
        v[0].Type != EvtVarTypeUInt16 || v[1].Type != EvtVarTypeString || v[2].Type != EvtVarTypeUInt16 ||
        v[3].Type != EvtVarTypeString || v[4].Type != static_cast<DWORD>(fields.version ? EvtVarTypeGuid : EvtVarTypeUInt32) ||
        v[5].Type != EvtVarTypeHexInt32 || v[6].Type != EvtVarTypeHexInt32 || v[7].Type != EvtVarTypeUInt32 ||
        v[8].Type != EvtVarTypeBinary || (fields.version == 2 && v[9].Type != EvtVarTypeHexInt32))
    { return L"unsupported_event_template"; }
    if (v[0].UInt16Val != fields.name.size() || fields.name != (v[1].StringVal ? v[1].StringVal : L"") ||
        v[2].UInt16Val != fields.id.size() || fields.id != (v[3].StringVal ? v[3].StringVal : L"") ||
        v[5].UInt32Val != fields.status || v[6].UInt32Val != fields.options || v[7].UInt32Val != v[8].Count ||
        fields.hash.size() != 2ull * v[8].Count || (v[8].Count && !v[8].BinaryVal) ||
        (fields.version == 2 && v[9].UInt32Val != fields.optionsV2)) { return L"event_fields_disagree"; }
    if (fields.version)
    {
        GUID xmlGuid{};
        if (!v[4].GuidVal || fields.guid.size() != 36 || FAILED(CLSIDFromString((L"{" + fields.guid + L"}").c_str(), &xmlGuid)) ||
            !IsEqualGUID(*v[4].GuidVal, xmlGuid)) { return L"event_fields_disagree"; }
    }
    else if (v[4].UInt32Val != fields.type) { return L"event_fields_disagree"; }
    for (size_t i = 0; i < v[8].Count; ++i)
    {
        const BYTE b = v[8].BinaryVal[i];
        if (Nibble(fields.hash[2 * i]) != (b >> 4) || Nibble(fields.hash[2 * i + 1]) != (b & 15)) { return L"event_fields_disagree"; }
    }
    return nullptr;
}

const wchar_t* etl_platform::DecodeWhqlXml(const BYTE* xml, UINT size, uint64_t record, WhqlValues& fields)
{
    fields = {};
    Event event;
    event.kind = Event::Kind::Whql;
    WhqlValues data;
    if (auto failure = ReadManifestIdentity(xml, size, record, event, data)) { return failure; }
    if (!HasClockAndComputer(data)) { return L"event_metadata_incomplete"; }
    if (!event.seen[WhqlSettings] || !event.seen[WhqlExemption]) { return L"unsupported_event_template"; }
    const auto settings = WerHex(event.text[WhqlSettings], true, 8);
    const auto exemption = Decimal(event.text[WhqlExemption], UINT8_MAX);
    if (!settings || !exemption) { return L"whql_fields_invalid"; }
    data.settings = static_cast<DWORD>(*settings);
    data.exemption = static_cast<BYTE>(*exemption);
    fields = std::move(data);
    return nullptr;
}

const wchar_t* etl_platform::CheckWhqlProperties(const WhqlValues& fields, const EVT_VARIANT* v, DWORD count)
{
    if (!v || count != 2 || !WhqlValues::Supports(fields.eventId, fields.version) ||
        v[0].Type != EvtVarTypeHexInt32 || v[1].Type != EvtVarTypeByte) { return L"unsupported_event_template"; }
    return v[0].UInt32Val == fields.settings && v[1].ByteVal == fields.exemption ? nullptr : L"event_fields_disagree";
}

etl_platform::WhqlScope etl_platform::ClassifyWhqlCandidate(const EVT_VARIANT* meta, DWORD count,
    const std::wstring& computer, uint64_t boot, uint64_t end)
{
    if (!meta || count != EvtSystemPropertyIdEND || !boot || end < boot || computer.empty()) { return WhqlScope::Unresolved; }
    const auto text = [&](unsigned i) -> View {
        return meta[i].Type == EvtVarTypeString && meta[i].StringVal ? meta[i].StringVal : L"";
    };
    const auto channel = text(EvtSystemChannel), name = text(EvtSystemProviderName), host = text(EvtSystemComputer);
    const auto& guid = meta[EvtSystemProviderGuid];
    const bool haveGuid = guid.Type == EvtVarTypeGuid && guid.GuidVal;
    const bool ciGuid = haveGuid && IsEqualGUID(*guid.GuidVal, CiProvider);
    const auto& clock = meta[EvtSystemTimeCreated];
    const bool haveTime = clock.Type == EvtVarTypeFileTime && clock.FileTimeVal && clock.FileTimeVal <= INT64_MAX;
    const auto comparison = host.empty() ? 0 : CompareStringOrdinal(host.data(), -1, computer.c_str(), -1, TRUE);
    if ((!channel.empty() && channel != CiChannel) || (!name.empty() && name != CiName && haveGuid && !ciGuid) ||
        (haveTime && (clock.FileTimeVal < boot || clock.FileTimeVal > end)) ||
        comparison == CSTR_LESS_THAN || comparison == CSTR_GREATER_THAN) { return WhqlScope::Other; }
    return channel == CiChannel && name == CiName && ciGuid && haveTime && comparison == CSTR_EQUAL ?
        WhqlScope::InWindow : WhqlScope::Unresolved;
}

std::wstring WheaEventComparison::Hypothesis() const
{
    const std::wstring source = archived ?
        L"\"/whea_event/whea_archive/log_sha256\",\"/whea_event/whea_archive/requested_record_id\","
        L"\"/whea_event/whea_archive/typed_whea_fields\"," : L"";
    const std::wstring paths = L"[" + source + L"\"/whea_record/captured_sha256\",\"/whea_event/xml_sha256\","
        L"\"/whea_event/event\",\"/whea_event/payload_sha256\"]";
    const bool same = samePayload.value_or(false);
    std::wstring missing;
    if (!dumpAvailable) { missing = Quote(L"/whea_record/status"); }
    if (!eventAvailable) { missing += (missing.empty() ? L"" : L",") + Quote(L"/whea_event/status"); }
    return L"{\"candidate\":" + Quote(archived ? L"same_whea_record_bytes_in_saved_log" :
        L"same_whea_record_bytes_in_event_export") + L",\"state\":" +
        Quote(!samePayload ? L"unresolved" : same ? L"supported_by_payloads" : L"different_payloads") +
        L",\"support\":" + (same ? paths : L"[]") + L",\"contrary\":" + (samePayload && !same ? paths : L"[]") +
        L",\"missing\":[" + missing + L"]" +
        L",\"next\":" + Quote(same ? L"verify_event_origin_host_boot_and_time" : L"locate_the_original_event_for_the_saved_record") + L"}";
}

WheaEventComparison CompareWheaArchive(const WheaArchive& archive, const WheaRecord& dump)
{
    Event event;
    event.archive = &archive;
    if (archive.failure) { event.status = archive.failure; }
    else if (archive.xml.empty() || archive.xml.size() > MaxWheaXmlBytes || archive.digest.empty() ||
        archive.propertyCount < 2 || archive.payload.empty()) { event.status = L"event_properties_unavailable"; }
    else
    {
        event.xmlBytes = archive.xml.size();
        event.xmlDigest = ContentHash::Bytes(archive.xml);
        if (event.xmlDigest.empty()) { event.status = L"event_hash_unavailable"; }
        else if (Parse(archive.xml.data(), static_cast<UINT>(event.xmlBytes), event)) { event.Compare(dump); }
    }
    return event.Result(dump);
}

WheaEventComparison CompareSavedWheaEvent(const std::wstring& name, const std::wstring& pin, const WheaRecord& dump,
    SchemaArtifact* admitted)
{
    std::filesystem::path path;
    symbol_artifacts::Directories parents;
    SchemaArtifact local;
    auto& file = admitted ? *admitted : local;
    Event event;
    if (admitted ? (!name.empty() || !file.Bytes() || file.Bytes() > MaxWheaXmlBytes) :
        (!symbol_artifacts::LocalRoot(name, &path) || !parents.Pin(path.parent_path(), false) || !file.Open(path.wstring(), MaxWheaXmlBytes)))
    { event.status = L"event_source_unavailable"; return event.Result(dump); }
    event.xmlDigest = file.Sha256;
    event.xmlBytes = file.Bytes();
    if (event.xmlDigest != pin) { event.status = L"event_digest_mismatch"; return event.Result(dump); }
    std::vector<uint8_t> bytes(static_cast<size_t>(event.xmlBytes));
    DWORD used = 0;
    if (bytes.empty() || !approved_file::ReadAt(file.Handle(), 0, bytes.data(), static_cast<DWORD>(bytes.size()), &used) ||
        used != bytes.size()) { event.status = L"event_source_unreadable"; return event.Result(dump); }
    if (Parse(bytes.data(), static_cast<UINT>(bytes.size()), event)) { event.Compare(dump); }
    // The restricted caller holds and revalidates all inputs together before publishing.
    if (!admitted && !file.Unchanged())
    {
        Event changed;
        changed.status = L"event_source_changed_or_unreadable";
        return changed.Result(dump);
    }
    return event.Result(dump);
}
