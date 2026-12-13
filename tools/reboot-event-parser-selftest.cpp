#include "../user/RebootEvent.h"
#include "../user/WheaEvent.h"
#include "../user/WheaRecord.h"
#include "../user/EtlBootEvent.h"
#include "../user/ContentHash.h"
#include <filesystem>
#include <fstream>
#include <winevt.h>
#include <iostream>
#include <stdexcept>
#include <utility>

namespace
{
    unsigned checked = 0;
    void Check(bool ok, const char* label)
    {
        if (!ok) { throw std::runtime_error(label); }
        ++checked;
    }

    void CheckWheaArchive()
    {
        // Separate copies let the two Windows projections disagree in this test.
        const std::wstring xml =
            L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            L"<Provider Name='Microsoft-Windows-WHEA-Logger' Guid='{C26C4F3C-3F66-4E99-8F8A-39405CFED220}'/>"
            L"<EventID>1</EventID><Version>0</Version><TimeCreated SystemTime='2020-12-30T00:00:00.1234567Z'/>"
            L"<EventRecordID>214527</EventRecordID><Channel>System</Channel></System><EventData>"
            L"<Data Name='Length'>3</Data><Data Name='RawData'>0123ab</Data></EventData></Event>";
        WheaArchive row;
        row.failure = nullptr;
        row.recordId = 214527;
        row.eventId = 1;
        row.fileTime = 132537600001234567;
        row.propertyCount = 2;
        row.payload = {1, 0x23, 0xab};
        row.digest.assign(64, L'a');
        row.bytes = 69632;
        const auto first = reinterpret_cast<const uint8_t*>(xml.data());
        row.xml.assign(first, first + xml.size() * sizeof(wchar_t));
        WheaRecord dump;
        dump.status = L"linked";
        dump.captured = row.payload.size();
        dump.digest = ContentHash::Bytes(row.payload);
        Check(CompareWheaArchive(row, dump).samePayload == true, "consistent WHEA projections");
        auto unresolved = [&](const WheaArchive& changed, const wchar_t* reason) {
            const auto result = CompareWheaArchive(changed, dump);
            Check(!result.samePayload && !result.eventAvailable, "projection conflict was compared to dump");
            Check(result.report.find(L"\"status\":\"" + std::wstring(reason) + L"\"") != std::wstring::npos,
                "WHEA disagreement status");
        };
        auto changed = row;
        ++changed.recordId;
        unresolved(changed, L"event_metadata_disagreement");
        changed = row;
        ++changed.fileTime;
        unresolved(changed, L"event_metadata_disagreement");
        changed = row;
        ++changed.version;
        unresolved(changed, L"event_metadata_disagreement");
        changed = row;
        ++changed.eventId;
        unresolved(changed, L"event_metadata_disagreement");
        changed = row;
        ++changed.propertyCount;
        unresolved(changed, L"event_property_order_mismatch");
        changed = row;
        changed.payload.back() ^= 1;
        unresolved(changed, L"event_payload_disagreement");
        changed = row;
        changed.payload.pop_back();
        unresolved(changed, L"event_payload_disagreement");
        changed = row;
        changed.failure = L"event_source_changed_or_unreadable";
        unresolved(changed, changed.failure);
    }

    const std::wstring document =
        L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        L"<Provider Name='Microsoft-Windows-Kernel-Power' Guid='{331C3B3A-2005-44C2-AC5E-77220C37D6B4}'/>"
        L"<EventID>41</EventID><Version>10</Version><TimeCreated SystemTime='2024-02-29T12:00:00.0000000Z'/>"
        L"<EventRecordID>42</EventRecordID><Channel>System</Channel></System><EventData>"
        L"<Data Name='BugcheckCode'>159</Data><Data Name='BugcheckParameter4'>0x0</Data>"
        L"<Data Name='BugcheckParameter2'>0XFFFFFFFFFFFFFFFF</Data><Data Name='BugcheckParameter1'>0x1</Data>"
        L"<Data Name='BugcheckParameter3'>0x8<![CDATA[0]]></Data></EventData></Event>";

    std::wstring Replace(std::wstring from, std::wstring to)
    {
        auto result = document;
        const auto at = result.find(from);
        Check(at != result.npos, "fixture substitution");
        return result.replace(at, from.size(), to);
    }

    RebootEventComparison Parse(const std::wstring& xml, const wchar_t* expected)
    {
        RebootEventComparison result;
        result.recordId = 42;
        DecodeRebootEvent(reinterpret_cast<const BYTE*>(xml.data()), static_cast<UINT>(xml.size() * sizeof(wchar_t)), result);
        Check(std::wstring(result.status) == expected, "parser status");
        Check(!result.sameStop, "parser made a dump comparison");
        return result;
    }

    void CheckChanges()
    {
        const std::wstring before = L"<Data Name='OldTime'>2024-02-29T12:00:00.1000000Z</Data>";
        const std::wstring after = L"<Data Name='NewTime'>2024-02-29T12:00:00.0999999Z</Data>";
        auto read = [&](unsigned version, const std::wstring& fields, unsigned expected, uint64_t record = 9) {
            const std::wstring xml = L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
                L"<Provider Name='Microsoft-Windows-Kernel-General' Guid='{A68CA8B7-004F-D7B6-A698-07E2DE0F1F5D}'/>"
                L"<EventID>1</EventID><Version>" + std::to_wstring(version) +
                L"</Version><TimeCreated SystemTime='2024-02-29T12:00:01Z'/><EventRecordID>9</EventRecordID>"
                L"<Channel>System</Channel></System><EventData>" + fields + L"</EventData></Event>";
            RebootClockChange row;
            row.recordId = record;
            row.version = expected;
            const auto status = DecodeRebootClockChange(reinterpret_cast<const BYTE*>(xml.data()),
                static_cast<UINT>(xml.size() * sizeof(wchar_t)), row);
            row.status = status ? status : L"observed";
            return row;
        };
        for (unsigned v = 0; v <= 4; ++v)
        {
            auto row = read(v, after + before, v);
            Check(std::wstring(row.status) == L"observed" && row.oldTime && row.newTime, "named change fields across manifests");
            Check(!row.Delta(), "raw XML does not qualify a step alone");
            row.typedOldTime = row.oldTime; row.typedNewTime = row.newTime;
            Check(row.Delta() == -1, "signed 100 ns backward step");
            std::swap(row.typedOldTime, row.typedNewTime);
            Check(!row.Delta(), "typed conflict blocks step");
            std::swap(row.oldTime, row.newTime);
            Check(row.Delta() == 1, "forward step");
            row.typedOldTime = row.oldTime = row.newTime;
            Check(row.Delta() == 0, "recorded equal endpoints");
        }
        Check(std::wstring(read(0, before + before + after, 0).status) == L"ambiguous_event_fields", "duplicate old time");
        Check(std::wstring(read(1, after, 1).status) == L"clock_fields_invalid", "missing old time");
        Check(std::wstring(read(2, before + L"<Data Name='NewTime'>1601-01-01T00:00:00Z</Data>", 2).status) == L"clock_fields_invalid",
            "unavailable zero endpoint");
        Check(std::wstring(read(3, before + L"<Data Name='NewTime'>2024-02-29T12:00:00.123456789Z</Data>", 3).status) ==
            L"clock_fields_invalid", "unrepresentable precision");
        Check(std::wstring(read(5, after + before, 5).status) == L"unsupported_event_template", "future template");
        Check(std::wstring(read(4, after + before, 3).status) == L"unsupported_event_template", "rendered version conflict");
        Check(std::wstring(read(4, after + before, 4, 8).status) == L"record_id_mismatch", "rendered ID conflict");
        RebootClockHistory history{8, 9};
        Check(history.Hypothesis().find(L"\"state\":\"unresolved\"") != std::wstring::npos, "missing interval is unresolved");
        history.complete = true;
        Check(history.Hypothesis().find(L"no_step_in_saved_window") != std::wstring::npos, "complete saved window without a step");
        auto row = read(4, after + before, 4);
        row.typedOldTime = row.oldTime; row.typedNewTime = row.newTime;
        history.changes.push_back(row);
        Check(history.Hypothesis().find(L"backward_step_observed") != std::wstring::npos, "observed backward alternative");
        std::swap(row.oldTime, row.newTime); std::swap(row.typedOldTime, row.typedNewTime);
        history.changes.push_back(row);
        Check(history.Hypothesis().find(L"forward_and_backward_steps_observed") != std::wstring::npos, "both directions retained");
    }

    void CheckPolicyLoad()
    {
        const std::wstring guid = L"{ABCDEF01-1234-5678-9ABC-0123456789AB}";
        const auto value = [](const wchar_t* key, const std::wstring& text) {
            return L"<Data Name='" + std::wstring(key) + L"'>" + text + L"</Data>";
        };
        auto sample = [&](unsigned version) {
            return L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
                L"<Provider Name='Microsoft-Windows-CodeIntegrity' Guid='{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}'/>"
                L"<EventID>3099</EventID><Version>" + std::to_wstring(version) +
                L"</Version><TimeCreated SystemTime='2024-02-29T12:00:00.0000001Z'/><EventRecordID>5</EventRecordID>"
                L"<Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel><Computer>fixture.example</Computer></System><EventData>" +
                value(L"PolicyNameLength", L"3") + value(L"PolicyNameBuffer", L"a&amp;b") +
                value(L"PolicyIdLength", L"0") + value(L"PolicyIdBuffer", L"") +
                (version ? value(L"PolicyGUID", guid) : value(L"TypeOfPolicy", L"0")) +
                value(L"Status", L"0x0") + value(L"Options", L"0x80000001") + value(L"PolicyHashSize", L"3") +
                value(L"PolicyHash", L"0080FF") + (version == 2 ? value(L"OptionsV2", L"0xFFFFFFFF") : L"") + L"</EventData></Event>";
        };
        etl_platform::CiPolicyXml data;
        auto decode = [&](const std::wstring& xml) {
            return etl_platform::DecodeCiPolicyXml(reinterpret_cast<const BYTE*>(xml.data()),
                static_cast<UINT>(xml.size() * sizeof(wchar_t)), 5, data);
        };
        for (unsigned version : {0u, 1u, 2u})
        {
            Check(!decode(sample(version)), "3099 version");
            Check(data.version == version && data.time == 133536816000000001ull && data.computer == L"fixture.example" &&
                data.name == L"a&b" && data.id.empty() && data.status == 0 && data.options == 0x80000001 &&
                data.hash == L"0080ff", "3099 checked time, text lengths, option bits and hash bytes");
            Check(version ? !data.type && data.guid == L"abcdef01-1234-5678-9abc-0123456789ab" : data.type == 0ul && data.guid.empty(),
                "3099 versioned policy identity");
            Check(version == 2 ? data.optionsV2 == 0xffffffff : !data.optionsV2, "3099 versioned second option word");
            GUID nativeGuid = {0xabcdef01,0x1234,0x5678,{0x9a,0xbc,0x01,0x23,0x45,0x67,0x89,0xab}};
            BYTE bytes[] = {0, 0x80, 0xff};
            EVT_VARIANT v[10]{};
            v[0].Type = v[2].Type = EvtVarTypeUInt16; v[0].UInt16Val = 3;
            v[1].Type = v[3].Type = EvtVarTypeString; v[1].StringVal = L"a&b"; v[3].StringVal = L"";
            v[4].Type = version ? EvtVarTypeGuid : EvtVarTypeUInt32;
            if (version) { v[4].GuidVal = &nativeGuid; }
            v[5].Type = v[6].Type = v[9].Type = EvtVarTypeHexInt32;
            v[6].UInt32Val = 0x80000001; v[9].UInt32Val = 0xffffffff;
            v[7].Type = EvtVarTypeUInt32; v[7].UInt32Val = 3;
            v[8].Type = EvtVarTypeBinary; v[8].BinaryVal = bytes; v[8].Count = 3;
            const DWORD count = version == 2 ? 10 : 9;
            auto compare = [&]() { return etl_platform::CheckCiPolicyProperties(data, v, count); };
            Check(!compare(), "typed 3099 agrees with XML");
            Check(etl_platform::CheckCiPolicyProperties(data, v, count - 1) != nullptr, "short typed template");
            v[6].Type = EvtVarTypeUInt32;
            Check(compare() != nullptr, "same bits with wrong manifest type");
            v[6].Type = EvtVarTypeHexInt32; v[6].UInt32Val &= 0x7fffffff;
            Check(compare() != nullptr, "lost high option bit");
            v[6].UInt32Val |= 0x80000000; --bytes[2];
            Check(compare() != nullptr, "different same-length hash");
            ++bytes[2]; --v[8].Count;
            Check(compare() != nullptr, "binary length differs");
            ++v[8].Count; v[5].UInt32Val = 1;
            Check(compare() != nullptr, "typed status disagrees with XML");
            v[5].UInt32Val = 0;
            if (version) { ++nativeGuid.Data1; } else { ++v[4].UInt32Val; }
            Check(compare() != nullptr, "typed policy identity differs");
            if (version == 2)
            {
                --nativeGuid.Data1; --v[9].UInt32Val;
                Check(compare() != nullptr, "second option word differs");
            }
        }
        const auto good = sample(2);
        const auto change = [&](const std::wstring& from, const std::wstring& to) {
            auto xml = good;
            return xml.replace(xml.find(from), from.size(), to);
        };
        const auto reject = [&](const std::wstring& from, const std::wstring& to, const wchar_t* state) {
            const auto failure = decode(change(from, to));
            Check(failure && std::wstring(failure) == state && !data.time && data.hash.empty(), "3099 counterexample");
        };
        reject(L"3099", L"3100", L"unsupported_event_template");
        reject(L">2</Version>", L">3</Version>", L"unsupported_event_template");
        reject(L"4ee76bd8", L"4ee76bd7", L"different_event_source");
        reject(L"/Operational", L"/Verbose", L"different_event_source");
        reject(L">5</EventRecordID>", L">6</EventRecordID>", L"record_id_mismatch");
        reject(L".0000001Z", L".00000011Z", L"event_metadata_incomplete");
        reject(L"3</Data>", L"4</Data>", L"policy_fields_invalid");
        reject(L"0080FF", L"0080", L"policy_fields_invalid");
        reject(L"0080FF", L"0080GH", L"policy_fields_invalid");
        reject(guid, L"untyped-id", L"policy_fields_invalid");
        reject(L"0x80000001", L"0x180000001", L"policy_fields_invalid");
        reject(value(L"OptionsV2", L"0xFFFFFFFF"), L"", L"unsupported_event_template");
        reject(L"</EventData>", value(L"Status", L"0x0") + L"</EventData>", L"ambiguous_event_fields");
        reject(L"</EventData>", value(L"TypeOfPolicy", L"0") + L"</EventData>", L"unsupported_event_template");
        reject(L"</EventData>", value(L"Unknown", L"1") + L"</EventData>", L"unsupported_event_template");
        reject(L"0080FF", L"<part/>0080FF", L"nested_event_value");
        Check(!decode(change(L"0x0</Data>", L"0xC0000001</Data>")) && data.status == 0xc0000001, "nonzero status retained");
    }

    void CheckWininit()
    {
        using namespace etl_platform;
        const std::wstring start = L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            L"<Provider Name='Microsoft-Windows-Wininit' Guid='{206f6dea-d3c5-4d10-bc72-989f03c8b84b}'/><EventID>";
        const std::wstring meta = L"</EventID><Version>0</Version><TimeCreated SystemTime='2020-01-01T00:00:00.0000001Z'/>"
            L"<EventRecordID>5</EventRecordID><Channel>System</Channel><Computer>fixture.example</Computer></System>";
        const auto documentFor = [&](unsigned id, const std::wstring& body) { return start + std::to_wstring(id) + meta + body + L"</Event>"; };
        const auto field = [](std::wstring key, std::wstring value) { return L"<Data Name='" + key + L"'>" + value + L"</Data>"; };
        const auto payload = [](std::wstring values) { return L"<EventData>" + values + L"</EventData>"; };
        const auto read = [&](const std::wstring& raw, WininitValues& value) {
            return DecodeWininitXml(reinterpret_cast<const BYTE*>(raw.data()), static_cast<UINT>(raw.size() * sizeof(wchar_t)), 5, value);
        };
        const auto level = field(L"Level", L"4294967295");
        const auto config = field(L"Config", L"0x2") + field(L"IsTestConfig", L"0");
        const auto automatic = field(L"IsAutoEnabled", L"1");
        WininitValues value;
        for (unsigned id = 13; id <= 17; ++id)
        {
            std::vector<std::wstring> layouts;
            if (id == 14) { layouts = {payload(config), payload(config + automatic)}; }
            else if (id == 13 || id == 15) { layouts = {L"", L"<EventData/>", payload(level)}; }
            else { layouts = {payload(level)}; }
            for (const auto& layout : layouts)
            {
                const auto raw = documentFor(id, layout);
                Check(!read(raw, value) && value.eventId == id && value.computer == L"fixture.example" && value.xmlHash.size() == 64, "Wininit source identity");
                std::vector<EVT_VARIANT> v;
                const auto add = [&](DWORD n) { EVT_VARIANT item{}; item.Type = EvtVarTypeUInt32; item.UInt32Val = n; v.push_back(item); };
                if (id == 14)
                {
                    add(2); add(0);
                    if (layout.find(L"IsAutoEnabled") != layout.npos) { add(1); }
                    Check(value.config == 2ul && value.testMode == 0ul && value.autoEnabled.has_value() == (v.size() == 3), "Wininit configuration layout");
                }
                else if (layout.find(L"Level") != layout.npos) { add(UINT32_MAX); Check(value.level == UINT32_MAX, "historical Level preserved"); }
                const auto n = static_cast<DWORD>(v.size());
                Check(!CheckWininitProperties(value,v.data(),n) && value.KnownConfig(), "Wininit typed values");
                Check(CheckWininitProperties(value,v.data(),n+1) != nullptr, "Wininit extra typed field");
                if (n)
                {
                    ++v[0].UInt32Val;
                    Check(CheckWininitProperties(value,v.data(),n) != nullptr, "Wininit typed value conflict");
                    --v[0].UInt32Val;
                    v[0].Type = EvtVarTypeInt32;
                    Check(CheckWininitProperties(value,v.data(),n) != nullptr, "Wininit signed typed value");
                }
            }
        }
        for (auto body : {payload(config + field(L"Extra", L"0")), payload(config + field(L"Config", L"2")),
            payload(field(L"IsTestConfig",L"0") + field(L"Config",L"2")), payload(field(L"Config",L"4294967296") + field(L"IsTestConfig",L"0")),
            payload(field(L"Config",L"2") + field(L"IsTestConfig",L"<x/>")), payload(L"<Data>0</Data>"), payload(L"bad" + config)})
        { Check(read(documentFor(14,body),value) != nullptr, "unsupported Wininit configuration layout"); }
        for (auto body : {L"<UserData/>",L"<Other/>",L"<EventData>bad</EventData>",L"<EventData/><EventData/>",L"<EventData xmlns='urn:test'/>"})
        { Check(read(documentFor(15,body),value) != nullptr, "unexpected Wininit empty payload"); }
        Check(read(documentFor(16,L"<EventData/>"),value) != nullptr && read(documentFor(18,L""),value) != nullptr, "missing Level or other event");
        auto raw = documentFor(14,payload(field(L"Config",L"3") + field(L"IsTestConfig",L"7") + field(L"IsAutoEnabled",L"9")));
        Check(!read(raw,value) && !value.KnownConfig() && value.config == 3ul && value.testMode == 7ul && value.autoEnabled == 9ul, "unknown configuration words retained");
        for (const auto& pair : {std::make_pair(L"Microsoft-Windows-Wininit",L"Other"),{L"206f6dea",L"106f6dea"},
            {L"<Channel>System",L"<Channel>Application"},{L">5</EventRecordID>",L">4</EventRecordID>"},{L">0</Version>",L">1</Version>"}})
        { auto bad = raw; bad.replace(bad.find(pair.first), wcslen(pair.first), pair.second); Check(read(bad,value) != nullptr, "Wininit identity mismatch"); }
        WininitRecord record{};
        Check(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)), "test STA initialization");
        record.status = read(raw,value);
        CoUninitialize();
        Check(record.status && std::wstring_view(record.status) == L"xml_reader_unavailable" && !record.ReadCompleted(),
            "unavailable XML reader withholds the Wininit receipt");
        for (auto issue : {L"event_query_failed",L"event_render_failed",L"event_xml_digest_unavailable",L"record_not_examined"})
        { record.status = issue; Check(!record.ReadCompleted(), "incomplete Wininit record"); }
        record.status = L"record_not_found"; record.error = ERROR_TIMEOUT;
        Check(!record.ReadCompleted(), "timeout cannot establish missing record");
        record.error = ERROR_NO_MORE_ITEMS;
        Check(record.ReadCompleted(), "exhausted archive establishes missing record");
    }

    void CheckDriverLoads()
    {
        using namespace etl_platform;
        const std::wstring header = L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            L"<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/><EventID>6</EventID><Version>";
        const std::wstring middle = L"</Version><TimeCreated SystemTime='2024-02-29T12:00:00.1234567Z'/><EventRecordID>5</EventRecordID>"
            L"<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>fixture.example</Computer></System><EventData>";
        const auto property = [](const std::wstring& name, const std::wstring& text) {
            return L"<Data Name='" + name + L"'>" + text + L"</Data>";
        };
        const std::wstring stamp = property(L"UtcTime", L"2024-02-29 12:00:00.123");
        const std::wstring image = property(L"ImageLoaded", L"C:\\fixture\\sample.sys"), sha(64, L'A');
        const std::wstring signature = property(L"Signature", L"Fixture publisher"), status = property(L"SignatureStatus", L"Valid");
        const std::wstring rule = property(L"RuleName", L"fixture"), sequence = property(L"SequenceNumber", L"18446744073709551615");
        const std::wstring end = L"</EventData></Event>";
        auto make = [&](unsigned v, const std::wstring& prefix, const std::wstring& suffix, const std::wstring& hashes) {
            return header + std::to_wstring(v) + middle + prefix + stamp + image +
                property(L"Hashes", hashes) + property(L"Signed", L"true") + suffix + end;
        };
        const auto decode = [](const std::wstring& xml, DriverLoadXml& row) {
            return DecodeDriverLoadXml(reinterpret_cast<const BYTE*>(xml.data()), static_cast<UINT>(xml.size()*sizeof(wchar_t)), 5, row);
        };
        struct Layout { unsigned v; std::wstring prefix, suffix; };
        DriverLoadXml row;
        for (const Layout& l : {Layout{2,sequence,signature}, {3,L"",signature}, {3,L"",status+signature},
            {3,L"",signature+status}, {3,rule,signature+status}, {4,rule,signature+status}})
        {
            Check(!decode(make(l.v,l.prefix,l.suffix,L"SHA256="+sha),row), "documented Sysmon driver template");
            Check(row.loadMillisecond && row.time-*row.loadMillisecond == 4567 && row.xmlHash.size()==64 &&
                row.imageLeaf==L"sample.sys" && row.hashes.size()==1 && row.hashes[0].second==std::wstring(64,L'a') &&
                row.signedText==L"true" && row.signature==L"Fixture publisher", "original fields and millisecond precision");
            Check(row.signatureStatus.has_value()==(l.suffix.find(status)!=l.suffix.npos) &&
                (!row.signatureStatus || *row.signatureStatus==L"Valid"), "signature field order and absence");
            std::vector<EVT_VARIANT> native(row.properties.size());
            for (size_t i=0; i<native.size(); ++i)
            {
                if (row.properties[i].first==L"SequenceNumber") { native[i].Type=EvtVarTypeUInt64; native[i].UInt64Val=UINT64_MAX; }
                else { native[i].Type=EvtVarTypeString; native[i].StringVal=row.properties[i].second.c_str(); }
            }
            const auto count=row.PropertyCount();
            Check(!CheckDriverLoadProperties(row,native.data(),count) && CheckDriverLoadProperties(row,native.data(),count-1), "native driver values");
            for (auto& prop : native)
            {
                const auto saved=prop;
                prop.Type |= EVT_VARIANT_TYPE_ARRAY;
                Check(CheckDriverLoadProperties(row,native.data(),count)!=nullptr,"mistyped Sysmon property");
                prop=saved;
                if (prop.Type==EvtVarTypeString) { prop.StringVal=L"different"; }
                else { --prop.UInt64Val; }
                Check(CheckDriverLoadProperties(row,native.data(),count)!=nullptr,"native Sysmon property differs");
                prop=saved;
            }
        }
        for (const auto& [value, expected] : std::vector<std::pair<std::wstring,std::wstring>>{
            {L"-",L"not_recorded"},{sha,L"unlabelled_hash"},{L"sha256="+sha,L"decoded"},
            {L"SHA256="+sha+L",sha256="+sha,L"duplicate_hash_algorithm"},{L"SHA256="+sha+L",",L"invalid_hash_list"},
            {L"SHA256="+sha+L",MD5=bad",L"invalid_hash_list"},{L"SHA256="+sha.substr(1),L"invalid_hash_list"},
            {L"SHA256=xyz",L"invalid_hash_list"},{L"X1=ab,SHA256="+sha,L"decoded"}})
        {
            Check(!decode(make(4,rule,signature+status,value),row) && row.hashStatus==expected,"Sysmon hash list classification");
            if (expected==L"invalid_hash_list" || expected==L"duplicate_hash_algorithm") { Check(row.hashes.empty(),"ambiguous hash list withholds comparison"); }
        }
        auto xml=make(4,rule,signature+status,L"SHA256="+sha);
        Check(!decode(xml,row),"driver source identity control");
        const auto oldHash=row.xmlHash;
        auto changed=xml;
        changed.replace(changed.find(L">fixture<"),9,L">private rule<");
        Check(!decode(changed,row) && row.xmlHash!=oldHash && row.imageLeaf==L"sample.sys","unreported rule remains bound");
        for (const auto* bad : {L"2024-02-30 12:00:00.123",L"2024-02-29T12:00:00.123",L"2024-02-29 12:00:00.12Z"})
        {
            changed=xml; changed.replace(changed.find(L"2024-02-29 12:00:00.123"),23,bad);
            Check(!decode(changed,row) && !row.loadMillisecond && row.xmlHash.size()==64,"unknown load time retains archived evidence");
        }
        for (const auto& invalid : {make(4,L"",signature+status,sha), make(4,rule,status+signature,sha), make(2,rule,signature,sha),
            make(3,sequence,signature,sha),make(5,rule,signature+status,sha),make(3,rule,signature+signature,sha)})
        { Check(decode(invalid,row) && row.xmlHash.empty(),"reject unsupported driver payload"); }
        for (const auto& [before,after] : std::vector<std::pair<std::wstring,std::wstring>>{{L"5770385f-",L"5770385e-"},
            {L"Microsoft-Windows-Sysmon/Operational",L"Security"}, {L">6</EventID>",L">7</EventID>"},
            {L">5</EventRecordID>",L">4</EventRecordID>"},{L"fixture.example",L""},{L"</EventData>",L"x</EventData>"}})
        {
            changed=xml; changed.replace(changed.find(before),before.size(),after);
            Check(decode(changed,row) && row.xmlHash.empty(),"reject different Sysmon identity or data outside a field");
        }
    }

    void CheckBcd()
    {
        using namespace etl_platform;
        const std::wstring prefix = L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            L"<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/>"
            L"<EventID>4826</EventID><Version>0</Version><TimeCreated SystemTime='2024-02-29T12:00:00.0000001Z'/>"
            L"<EventRecordID>5</EventRecordID><Channel>Security</Channel><Computer>fixture.example</Computer></System><EventData>";
        const auto decode = [](const std::wstring& xml, BcdXml& row) {
            return DecodeBcdXml(reinterpret_cast<const BYTE*>(xml.data()), static_cast<UINT>(xml.size()*sizeof(wchar_t)), 5, row);
        };
        const auto text = [](const std::wstring& debug) {
            std::wstring data;
            for (const auto& field : BcdFields)
            {
                const auto value = std::wstring_view(field.name) == L"KernelDebug" ? debug : L"%%1843";
                data += L"<Data Name='" + std::wstring(field.name) + L"'>" + value + L"</Data>";
            }
            return data + L"</EventData></Event>";
        };
        BcdXml row;
        const std::wstring xml = prefix + text(L"%%1842");
        Check(!decode(xml, row) && row.eventId == 4826 && row.version == 0 && row.time && row.computer == L"fixture.example" &&
            row.xmlHash.size() == 64 && row.messageIds[8] == 1842ul, "boot configuration XML and source identity");
        const auto compactHash = row.xmlHash;
        auto privateChange = xml;
        const auto options = privateChange.find(L"Name='LoadOptions'>") + wcslen(L"Name='LoadOptions'>");
        privateChange.replace(options, 6, L"case-specific option");
        Check(!decode(privateChange, row) && row.xmlHash != compactHash && row.tokens[4].empty() && row.messageIds[8] == 1842ul,
            "unreported boot options affect original XML digest only");
        auto indented = xml;
        for (size_t pos = 0; (pos = indented.find(L"</Data><", pos)) != indented.npos; pos += 10)
        { indented.insert(pos + 7, L"\n  "); }
        Check(!decode(indented, row) && row.xmlHash != compactHash && row.tokens[8] == L"%%1842" && row.messageIds[8] == 1842ul,
            "formatting between XML properties preserves each original value");
        EVT_VARIANT native[16]{};
        for (auto& prop : native) { prop.Type = EvtVarTypeString; prop.StringVal = L"%%1843"; }
        native[0].Type = EvtVarTypeSid; native[3].Type = EvtVarTypeHexInt64; native[8].StringVal = L"%%1842";
        Check(!CheckBcdProperties(row, native, 16), "typed boot configuration properties");
        Check(CheckBcdProperties(row, native, 15) && CheckBcdProperties(row, nullptr, 16), "incomplete boot configuration template");
        for (size_t i = 0; i < std::size(native); ++i)
        {
            const auto original = native[i];
            native[i].Type |= EVT_VARIANT_TYPE_ARRAY;
            Check(CheckBcdProperties(row, native, 16) != nullptr, "wrong event property type");
            native[i] = original;
            if (BcdFields[i].domain == BcdDomain::Unreported)
            { Check(row.tokens[i].empty() && !row.messageIds[i], "private text excluded from decoded settings"); }
            else
            {
                native[i].StringVal = L"%%1999";
                Check(CheckBcdProperties(row, native, 16) != nullptr, "different native boot setting");
                native[i].StringVal = nullptr;
                Check(CheckBcdProperties(row, native, 16) != nullptr, "missing native boot setting");
                native[i] = original;
            }
        }
        for (const auto* bad : {L"",L"1842",L"%% 1842",L"%%1842 ",L"%%01842",L"%%4294967296",L"%%-1",L"%%0x732",L"private text"})
        { Check(!decode(prefix+text(bad), row) && !row.messageIds[8] && row.tokens[8] == bad, "noncanonical audit setting stays unknown"); }
        Check(!decode(prefix+text(L"%%4294967295"), row) && row.messageIds[8] == MAXDWORD, "unknown UInt32 message preserved");
        for (const auto& change : std::initializer_list<std::pair<const wchar_t*, const wchar_t*>>{
            {L"KernelDebug'",L"TestSigning'"}, {L"SubjectLogonId'",L"LoadOptions'"},
            {L"Name='HypervisorDebug'",L"Value='HypervisorDebug'"}, {L"</EventData>",L"<Data Name='Extra'>1</Data></EventData>"},
            {L">%%1842</Data>",L"><Nested>%%1842</Nested></Data>"}, {L"</EventData>",L"x</EventData>"},
            {L"Security</Channel>",L"System</Channel>"}, {L">4826<",L">4608<"},{L">0</Version>",L">1</Version>"},
            {L">5</EventRecordID>",L">6</EventRecordID>"},{L"fixture.example",L""},{L"54849625-",L"54849626-"},
            {L"Microsoft-Windows-Security-Auditing",L"Other-Provider"}})
        {
            auto altered = xml;
            altered.replace(altered.find(change.first), wcslen(change.first), change.second);
            const auto issue = decode(altered, row);
            if (!issue || !row.xmlHash.empty()) { std::wcerr << L"Unexpected audit result for " << change.first << L" -> " << change.second << L'\n'; }
            Check(issue && row.xmlHash.empty(), "unqualified audit identity or payload");
        }
    }

    void CheckVbsBoot()
    {
        using namespace etl_platform;
        const std::wstring header = L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            L"<Provider Name='Microsoft-Windows-Kernel-Boot' Guid='{15ca44ff-4d7a-4baa-bba5-0998955e531e}'/><EventID>";
        const std::wstring rest = L"</EventID><Version>0</Version><TimeCreated SystemTime='2024-02-29T12:00:00.0000001Z'/>"
            L"<EventRecordID>5</EventRecordID><Channel>System</Channel><Computer>fixture.example</Computer></System><EventData>";
        const auto field = [](const wchar_t* key, const wchar_t* val) { return L"<Data Name='" + std::wstring(key) + L"'>" + val + L"</Data>"; };
        const std::wstring status = field(L"Status", L"0xc0000001"), reason = field(L"EnableDisableReason", L"100"), policy = field(L"VsmPolicy", L"8835");
        const auto decode = [&](unsigned id, const std::wstring& body, VbsBootValues& v) {
            const auto raw = header + std::to_wstring(id) + rest + body + L"</EventData></Event>";
            return DecodeVbsBootXml(reinterpret_cast<const BYTE*>(raw.data()), static_cast<UINT>(raw.size()*sizeof(wchar_t)), 5, v);
        };
        VbsBootValues v;
        for (auto id : {153u,156u})
        {
            Check(!decode(id,status+reason+policy,v) && v.eventId == id && v.version == 0 && v.time && v.xmlHash.size() == 64,
                "VBS boot record identity");
            Check(v.status == 0xc0000001 && v.reason == 100 && v.policy == 8835, "VBS boot manifest words");
            EVT_VARIANT numbers[3]{};
            numbers[0].UInt32Val=v.status; numbers[1].UInt32Val=v.reason; numbers[2].UInt32Val=v.policy;
            for (auto& n : numbers) { n.Type = EvtVarTypeUInt32; }
            Check(!CheckVbsBootProperties(v,numbers,3), "native boot properties");
            for (auto& n : numbers)
            {
                ++n.UInt32Val;
                Check(CheckVbsBootProperties(v,numbers,3) != nullptr, "different native boot value");
                --n.UInt32Val; n.Type=EvtVarTypeInt32;
                Check(CheckVbsBootProperties(v,numbers,3) != nullptr, "different native boot type");
                n.Type=EvtVarTypeUInt32;
            }
            Check(CheckVbsBootProperties(v,numbers,2) && CheckVbsBootProperties(v,nullptr,3), "missing native fields");
        }
        for (const auto& body : {status+policy+reason,status+reason,status+reason+reason,status+reason+policy+policy,
            status+reason+field(L"VsmPolicy",L"4294967296"),status+field(L"EnableDisableReason",L"-1")+policy,status+reason+policy+L"text"})
        { Check(decode(153,body,v) && v.xmlHash.empty(), "unrecognized boot payload"); }
        Check(decode(152,status+reason+policy,v) != nullptr, "other Kernel-Boot event");
        EVT_VARIANT m[EvtSystemPropertyIdEND]{};
        const auto setText = [&](unsigned i, const wchar_t* s) { m[i].Type=EvtVarTypeString; m[i].StringVal=s; };
        setText(EvtSystemChannel,L"System"); setText(EvtSystemComputer,L"Fixture.Example");
        m[EvtSystemEventRecordId].Type=EvtVarTypeUInt64; m[EvtSystemEventRecordId].UInt64Val=42;
        m[EvtSystemEventID].Type=EvtVarTypeUInt16;
        const auto issue = [&] { return ClassifyVbsBootIntervalRow(m,EvtSystemPropertyIdEND,42,L"fixture.example"); };
        setText(EvtSystemProviderName,L"EventLog"); m[EvtSystemEventID].UInt16Val=6005;
        Check(!issue(), "classic System event with no provider GUID");
        setText(EvtSystemProviderName,L"Microsoft-Windows-Kernel-General"); GUID general=GeneralGuid, power=PowerGuid, kernel=KernelBootManifest.guid;
        Check(issue() != nullptr, "missing expected provider GUID");
        m[EvtSystemProviderGuid].Type=EvtVarTypeGuid; m[EvtSystemProviderGuid].GuidVal=&general;
        m[EvtSystemEventID].UInt16Val=25; Check(!issue(),"boot clock initialization");
        for (auto id : {1,12,13})
        { m[EvtSystemEventID].UInt16Val=static_cast<USHORT>(id); Check(issue() != nullptr, "clock, boot or shutdown in interval"); }
        setText(EvtSystemProviderName,L"Microsoft-Windows-Kernel-Power"); m[EvtSystemProviderGuid].GuidVal=&power; m[EvtSystemEventID].UInt16Val=41;
        Check(issue() != nullptr, "unexpected restart in interval");
        setText(EvtSystemProviderName,KernelBootManifest.name); m[EvtSystemProviderGuid].GuidVal=&kernel;
        for (auto id : {153,156})
        { m[EvtSystemEventID].UInt16Val=static_cast<USHORT>(id); Check(issue() != nullptr, "another VBS report in interval"); }
        m[EvtSystemEventID].UInt16Val=20; Check(!issue(),"other kernel boot record");
        m[EvtSystemProviderGuid].GuidVal=&general; Check(issue() != nullptr,"conflicting provider name and GUID");
        m[EvtSystemProviderGuid].GuidVal=&kernel; setText(EvtSystemComputer,L"fixture"); Check(issue() != nullptr,"different original computer");
        setText(EvtSystemComputer,L"fixture.example"); setText(EvtSystemChannel,L"Application"); Check(issue() != nullptr,"other channel");
        setText(EvtSystemChannel,L"System"); ++m[EvtSystemEventRecordId].UInt64Val; Check(issue() != nullptr,"wrong interval record number");
    }

    void CheckWhql()
    {
        const std::wstring xml = L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            L"<Provider Name='Microsoft-Windows-CodeIntegrity' Guid='{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}'/>"
            L"<EventID>3084</EventID><Version>0</Version><TimeCreated SystemTime='2024-02-29T12:00:00.0000001Z'/>"
            L"<EventRecordID>5</EventRecordID><Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel>"
            L"<Computer>fixture.example</Computer></System><EventData><Data Name='Settings'>0x80008001</Data>"
            L"<Data Name='Exemption'>255</Data></EventData></Event>";
        auto edit = [&](const std::wstring& from, const std::wstring& to) {
            auto s = xml;
            return s.replace(s.find(from), from.size(), to);
        };
        etl_platform::WhqlValues fields;
        auto decode = [&](const std::wstring& s) {
            return etl_platform::DecodeWhqlXml(reinterpret_cast<const BYTE*>(s.data()), static_cast<UINT>(s.size() * sizeof(wchar_t)), 5, fields);
        };
        EVT_VARIANT v[2]{};
        v[0].Type = EvtVarTypeHexInt32; v[0].UInt32Val = 0x80008001;
        v[1].Type = EvtVarTypeByte; v[1].ByteVal = 255;
        auto check = [&]() { return etl_platform::CheckWhqlProperties(fields, v, 2); };
        for (unsigned id : {3084u, 3085u})
        {
            Check(!decode(edit(L"3084", std::to_wstring(id))) && fields.eventId == id && fields.Enforced() == (id == 3084) &&
                fields.version == 0 && fields.time == 133536816000000001ull && fields.settings == 0x80008001 &&
                fields.exemption == 255 && !check(), "WHQL ID determines state independently of both raw fields");
        }
        Check(etl_platform::CheckWhqlProperties(fields, v, 1) != nullptr, "missing typed WHQL field");
        v[0].Type = EvtVarTypeUInt32; Check(check() != nullptr, "wrong native settings type");
        v[0].Type = EvtVarTypeHexInt32; v[0].UInt32Val &= 0x7fffffff; Check(check() != nullptr, "lost WHQL high bit");
        v[0].UInt32Val |= 0x80000000; --v[1].ByteVal; Check(check() != nullptr, "native exemption disagrees");
        ++v[1].ByteVal; v[1].Type = EvtVarTypeSByte; Check(check() != nullptr, "signed variant in unsigned byte position");
        auto reject = [&](const std::wstring& from, const std::wstring& to, const wchar_t* expected) {
            const auto failure = decode(edit(from, to));
            Check(failure && std::wstring(failure) == expected && !fields.time && fields.computer.empty(), "WHQL XML counterexample");
        };
        reject(L"3084", L"3099", L"unsupported_event_template");
        reject(L">0</Version>", L">1</Version>", L"unsupported_event_template");
        reject(L"/Operational", L"/Verbose", L"different_event_source");
        reject(L"4ee76bd8", L"4ee76bd7", L"different_event_source");
        reject(L">5</EventRecordID>", L">6</EventRecordID>", L"record_id_mismatch");
        reject(L".0000001Z", L".00000011Z", L"event_metadata_incomplete");
        reject(L"fixture.example", L"", L"event_metadata_incomplete");
        reject(L"255", L"256", L"whql_fields_invalid");
        reject(L"255", L"-1", L"whql_fields_invalid");
        reject(L"0x80008001", L"0x100000000", L"whql_fields_invalid");
        reject(L"Exemption", L"Other", L"unsupported_event_template");
        reject(L"<Data Name='Exemption'>255</Data>", L"", L"unsupported_event_template");
        reject(L"</EventData>", L"<Data Name='Settings'>0x1</Data></EventData>", L"ambiguous_event_fields");
        reject(L"Name='Settings'", L"xmlns='urn:other' Name='Settings'", L"unsupported_event_template");
        reject(L"255", L"<x/>255", L"nested_event_value");

        using Scope = etl_platform::WhqlScope;
        EVT_VARIANT meta[EvtSystemPropertyIdEND]{};
        GUID ci = etl_platform::CiProvider, other{};
        meta[EvtSystemProviderGuid].Type = EvtVarTypeGuid; meta[EvtSystemProviderGuid].GuidVal = &ci;
        meta[EvtSystemProviderName].Type = EvtVarTypeString; meta[EvtSystemProviderName].StringVal = etl_platform::CiName;
        meta[EvtSystemChannel].Type = EvtVarTypeString; meta[EvtSystemChannel].StringVal = etl_platform::CiChannel;
        meta[EvtSystemComputer].Type = EvtVarTypeString; meta[EvtSystemComputer].StringVal = L"FIXTURE.EXAMPLE";
        meta[EvtSystemTimeCreated].Type = EvtVarTypeFileTime;
        auto scope = [&]() { return etl_platform::ClassifyWhqlCandidate(meta, EvtSystemPropertyIdEND, L"fixture.example", 100, 200); };
        for (uint64_t time : {99u,100u,200u,201u})
        {
            meta[EvtSystemTimeCreated].FileTimeVal = time;
            Check(scope() == (time >= 100 && time <= 200 ? Scope::InWindow : Scope::Other), "retained WHQL time bounds");
        }
        meta[EvtSystemTimeCreated].FileTimeVal = 150; meta[EvtSystemComputer].StringVal = L"fixture";
        Check(scope() == Scope::Other, "similar computer on the same clock");
        meta[EvtSystemComputer].StringVal = nullptr; Check(scope() == Scope::Unresolved, "missing computer in the window");
        meta[EvtSystemComputer].StringVal = L"fixture.example"; meta[EvtSystemTimeCreated].FileTimeVal = UINT64_MAX;
        Check(scope() == Scope::Unresolved, "unrepresentable time");
        meta[EvtSystemTimeCreated].FileTimeVal = 150; meta[EvtSystemProviderGuid].GuidVal = &other;
        Check(scope() == Scope::Unresolved, "partially matching provider");
        meta[EvtSystemProviderName].StringVal = L"other"; Check(scope() == Scope::Other, "different provider");
        meta[EvtSystemProviderGuid].GuidVal = &ci; Check(scope() == Scope::Unresolved, "matching GUID with another name");
        meta[EvtSystemChannel].StringVal = L"System"; Check(scope() == Scope::Other, "different channel");
    }

    void CheckBootWindow()
    {
        const std::wstring xml = L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            L"<Provider Name='Microsoft-Windows-Kernel-General' Guid='{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d}'/>"
            L"<EventID>12</EventID><Version>0</Version><TimeCreated SystemTime='2024-02-29T12:00:01Z'/>"
            L"<EventRecordID>5</EventRecordID><Channel>System</Channel></System><EventData>";
        const std::wstring field = L"<Data Name='StartTime'>2024-02-29T12:00:00.0000001Z</Data>";
        RebootBootStart start;
        start.recordId = 5; start.version = 0;
        auto parse = [&](const std::wstring& fields) {
            const auto input = xml + fields + L"</EventData></Event>";
            return DecodeRebootBootStart(reinterpret_cast<const BYTE*>(input.data()),
                static_cast<UINT>(input.size() * sizeof(wchar_t)), start);
        };
        Check(!parse(field) && start.xmlTime == 133536816000000001ull, "named OS start, distinct from event write time");
        Check(!start.Qualified(), "XML alone cannot qualify a start");
        Check(std::wstring(parse(field + field)) == L"ambiguous_event_fields" && !start.xmlTime, "duplicate start");
        Check(std::wstring(parse(L"<Data Name='StopTime'>2024-02-29T12:00:00Z</Data>")) == L"start_time_invalid", "wrong field");
        Check(std::wstring(parse(L"<Data Name='StartTime'>2024-02-29T12:00:00.123456789Z</Data>")) == L"start_time_invalid",
            "unrepresentable start");
        start.version = 1;
        Check(std::wstring(parse(field)) == L"unsupported_event_template", "unknown typed start version");
        start.version = 0; start.recordId = 6;
        Check(std::wstring(parse(field)) == L"record_id_mismatch", "cross-record start");

        auto named = xml;
        named.insert(named.find(L"</System>"), L"<Computer>fixture.example</Computer>");
        const std::wstring version = L"<Data Name='MajorVersion'>10</Data><Data Name='MinorVersion'>0</Data>"
            L"<Data Name='BuildVersion'>26000</Data>";
        etl_platform::BootValues values;
        auto revision = [&](const std::wstring& head, const std::wstring& qfe, uint64_t id = 5) {
            const auto input = head + field + version + qfe + L"</EventData></Event>";
            return etl_platform::DecodeBootRevisionXml(reinterpret_cast<const BYTE*>(input.data()),
                static_cast<UINT>(input.size() * sizeof(wchar_t)), id, values);
        };
        const std::wstring zero = L"<Data Name='QfeVersion'>0</Data>";
        Check(!revision(named, zero) && values.build == 26000 && !values.revision && values.start == 133536816000000001ull,
            "zero is a recorded QFE");
        Check(revision(named, L"") && values.computer.empty() && !values.start, "missing QFE clears prior fields");
        Check(revision(named, zero + zero) != nullptr, "duplicate revision");
        Check(revision(named, L"<Data Name='QfeVersion'>4294967296</Data>") != nullptr, "revision overflow");
        Check(revision(xml, zero) != nullptr && revision(named, zero, 6) != nullptr, "computer and record required");

        RebootClockHistory history{1, 10};
        history.status = L"partial_saved_window";
        auto& b = history.boots.emplace();
        for (uint64_t id = 2; id <= history.last; ++id) { b.ObserveRecord(id, id != 3); }
        Check(b.contiguousFrom == 4 && b.lastRead == 10, "classified suffix after gap and foreign row");
        b.previousStart = RebootBootStart{5, 0, 100, 100, {}, L"observed"};
        b.receivingStart = RebootBootStart{8, 0, 200, 200, {}, L"observed"};
        RebootEventComparison event;
        event.recordId = 10; event.dumpQualified = true; event.xmlFileTime = event.typedFileTime = 205;
        RebootTimeline timeline;
        timeline.estimatedBoot = RebootTimeline::Bounds{99, 100};
        auto compare = [&] { return CompareRebootBootWindow(history, timeline, event); };
        auto has = [&](const wchar_t* text) { return compare().report.find(text) != std::wstring::npos; };
        auto position = [&](int64_t first, int64_t last, const wchar_t* expected, std::optional<bool> inside) {
            timeline.dumpSecond = RebootTimeline::Bounds{first, last};
            const auto result = compare();
            Check(result.report.find(expected) != std::wstring::npos && result.insidePrevious == inside, "closed dump interval, half-open boot");
        };
        position(90, 99, L"before_previous_start", false);
        position(99, 100, L"overlaps_previous_start", {});
        position(100, 199, L"within_previous_boot_window", true);
        position(199, 200, L"overlaps_receiving_start", {});
        position(200, 201, L"at_or_after_receiving_start", false);
        position(99, 200, L"overlaps_both_starts", {});
        Check(compare().previousStartInEstimate == true, "start on uptime estimate boundary");
        timeline.estimatedBoot = RebootTimeline::Bounds{101, 105};
        Check(compare().previousStartInEstimate == false, "previous start outside estimate");
        timeline.estimatedBoot.reset();
        Check(!compare().previousStartInEstimate.has_value(), "missing uptime estimate");
        auto unknown = [&](const wchar_t* why) {
            const auto result = compare();
            Check(!result.insidePrevious.has_value() && !result.previousStartInEstimate.has_value() &&
                result.report.find(why) != std::wstring::npos, "unresolved boot evidence retains reason");
        };
        timeline.dumpSecond = RebootTimeline::Bounds{115, 125};
        history.changes.push_back(RebootClockChange{4, 0, 10, 11, 10, 11, {}, L"observed"});
        Check(compare().insidePrevious == true, "earlier boot clock step excluded");
        auto& step = history.changes.back();
        step.recordId = 6;
        unknown(L"boot_clock_step_observed");
        step.recordId = 9; step.typedNewTime = 10;
        unknown(L"boot_clock_change_unresolved");
        step.newTime = 10;
        Check(compare().insidePrevious == true, "same clock value is not a step");
        b.lastShutdown = 7;
        Check(compare().insidePrevious == true, "shutdown initiation before receiving boot retained");
        b.lastShutdown = 9; unknown(L"ambiguous_receiving_boot"); b.lastShutdown = 0;
        b.earlierRestart = 9; unknown(L"ambiguous_receiving_boot"); b.earlierRestart = 0;
        b.previousStart->error = ERROR_INVALID_DATA; unknown(L"boot_start_unqualified"); b.previousStart->error.reset();
        b.previousStart->typedTime = 101; unknown(L"boot_start_unqualified");
        b.previousStart->typedTime = b.previousStart->xmlTime = 200; unknown(L"boot_marker_order_conflict");
        b.previousStart->typedTime = b.previousStart->xmlTime = 100;
        event.xmlFileTime = 206; unknown(L"restart_time_unqualified");
        event.xmlFileTime = event.typedFileTime = 199; unknown(L"boot_marker_order_conflict");
        event.xmlFileTime = event.typedFileTime = 205;
        b.ObserveRecord(6, false); b.ObserveRecord(8, true); b.ObserveRecord(10, true);
        Check(b.contiguousFrom == 10, "missing record resets suffix");
        unknown(L"boot_record_coverage_incomplete");
        b.contiguousFrom = 5; b.lastRead = 9; unknown(L"boot_record_coverage_incomplete");
        history.status = L"history_deadline_reached"; unknown(L"history_unavailable");
        history.status = L"saved_window_observed"; b.previousStart.reset(); unknown(L"two_start_records_unavailable");
        Check(has(L"\"previous_start\":null"), "missing start not manufactured");
        RebootBootWindow limit;
        limit.ObserveRecord(UINT64_MAX - 1, true); limit.ObserveRecord(UINT64_MAX, true);
        Check(limit.contiguousFrom == UINT64_MAX - 1 && limit.lastRead == UINT64_MAX, "full-width contiguous record IDs");
    }

    void CheckWheaWindow()
    {
        RebootClockHistory history{1, 10};
        history.status = L"saved_window_observed";
        history.complete = true;
        history.recordsRead = history.scopedRecords = 10;
        auto& b = history.boots.emplace();
        for (uint64_t i = 1; i <= history.last; ++i) { b.ObserveRecord(i, true); }
        b.previousStart = RebootBootStart{2, 0, 100, 100, {}, L"observed"};
        b.receivingStart = RebootBootStart{7, 0, 200, 200, {}, L"observed"};
        RebootEventComparison restart;
        restart.recordId = 10; restart.dumpQualified = true; restart.sameStop = true;
        restart.xmlFileTime = restart.typedFileTime = 210;
        restart.logDigest = L"same"; restart.logBytes = 10;
        RebootTimeline timeline;
        timeline.estimatedBoot = RebootTimeline::Bounds{99, 100};
        timeline.dumpSecond = RebootTimeline::Bounds{150, 159};
        WheaArchive row;
        row.failure = nullptr; row.digest = restart.logDigest; row.bytes = restart.logBytes;
        WheaEventComparison comparison;
        comparison.archived = comparison.eventAvailable = true;
        comparison.samePayload = true;
        auto test = [&](uint64_t id, uint64_t ticks, const wchar_t* value, bool complete = false) {
            row.recordId = id; row.fileTime = ticks;
            const auto boots = CompareRebootBootWindow(history, timeline, restart);
            const auto result = CompareWheaBootWindow(history, timeline, boots, restart, row, comparison);
            Check(result.complete == complete && result.report.find(value) != std::wstring::npos &&
                (result.report.find(L"\"whea_minus_dump_100ns\":null") == std::wstring::npos) == complete,
                "WHEA boot window qualification");
            return result;
        };
        test(1, 110, L"whea_record_outside_boot_pair");
        test(7, 200, L"whea_record_outside_boot_pair");
        test(3, 0, L"whea_timestamp_unavailable");
        test(3, UINT64_MAX, L"whea_timestamp_unavailable");
        test(3, 99, L"before_previous_start");
        test(3, 100, L"before_dump_second", true);
        test(3, 149, L"\"minimum\":\"-10\",\"maximum\":\"-1\"", true);
        test(3, 150, L"within_dump_second", true);
        test(3, 159, L"within_dump_second", true);
        test(3, 160, L"\"minimum\":\"1\",\"maximum\":\"10\"", true);
        test(6, 199, L"after_dump_second", true);
        test(6, 200, L"whea_sequence_time_conflict");
        test(8, 199, L"whea_sequence_time_conflict");
        test(8, 200, L"after_dump_second", true);
        test(9, 210, L"after_dump_second", true);
        test(9, 211, L"after_restart_record");
        row.bytes++; test(3, 130, L"archive_identity_conflict"); row.bytes--;
        row.digest = L"other"; test(3, 130, L"archive_identity_conflict"); row.digest = restart.logDigest;
        history.complete = false; test(3, 130, L"saved_window_incomplete"); history.complete = true;
        history.scopedRecords--; test(3, 130, L"saved_window_incomplete"); history.scopedRecords++;
        history.changes.push_back(RebootClockChange{4, 0, 10, 11, 10, 11, {}, L"observed"});
        test(3, 130, L"boot_window_unavailable");
        history.changes.back().typedNewTime.reset(); test(3, 130, L"boot_window_unavailable");
        history.changes.clear();
        b.lastShutdown = 6; test(3, 130, L"shutdown_marker_observed"); b.lastShutdown = 0;
        restart.sameStop.reset(); test(3, 130, L"restart_tuple_unavailable"); restart.sameStop = true;
        comparison.samePayload = false;
        Check(test(8, 200, L"whea_payload_conflict").hypothesis.find(L"during_receiving_startup") != std::wstring::npos,
            "archived publication independent of dump match");
        comparison.samePayload = true;
        timeline.dumpSecond = RebootTimeline::Bounds{199, 200};
        test(3, 130, L"dump_placement_unresolved");
        timeline.dumpSecond = RebootTimeline::Bounds{200, 209};
        test(3, 130, L"dump_outside_previous_window");
    }

    void CheckClock()
    {
        constexpr int64_t t = 133536816000000000LL, ticks = 10000000;
        auto event = Parse(document, L"dump_stop_unqualified");
        Check(event.xmlFileTime == static_cast<uint64_t>(t), "calendar conversion");
        for (const auto& sample : {std::make_pair(L".1Z", 1000000u), std::make_pair(L".0000001Z", 1u),
                std::make_pair(L".123456700Z", 1234567u), std::make_pair(L"Z", 0u)})
        {
            auto parsed = Parse(Replace(L".0000000Z", sample.first), L"dump_stop_unqualified");
            Check(parsed.xmlFileTime == static_cast<uint64_t>(t) + sample.second, "100 ns fraction");
        }
        Check(!Parse(Replace(L".0000000Z", L".000000001Z"), L"dump_stop_unqualified").xmlFileTime, "precision beyond FILETIME");
        event.dumpQualified = true;
        SavedCrashClock clock{t + ticks - 1, 2 * ticks + 1, 1709208000ul, 2ul};
        using Order = RebootTimeline::Order;
        for (const auto& sample : {std::make_pair(t - 1, Order::AfterEvent), std::make_pair(t, Order::SameSecond),
                std::make_pair(t + ticks - 1, Order::SameSecond), std::make_pair(t + ticks, Order::BeforeEvent)})
        {
            event.typedFileTime = event.xmlFileTime = sample.first;
            Check(CompareRebootTime(clock, event).order == sample.second, "closed tick interval");
        }
        auto has = [&](const wchar_t* text) { return CompareRebootTime(clock, event).report.find(text) != std::wstring::npos; };
        event.typedFileTime = t;
        Check(has(L"\"status\":\"event_time_conflict\""), "different XML and typed timestamp");
        event.xmlFileTime = event.typedFileTime = UINT64_MAX;
        Check(has(L"\"status\":\"event_time_unavailable\""), "event outside signed FILETIME");
        event.xmlFileTime = event.typedFileTime = t + ticks;
        clock.debuggerUptimeSeconds = 3;
        Check(has(L"\"dump_uptime_seconds_agree\":false") && has(L"\"estimated_dump_boot_filetime\":null") &&
            CompareRebootTime(clock, event).order == Order::BeforeEvent, "uptime conflict independent of wall time");
        clock.debuggerUnixSeconds = 1;
        Check(has(L"\"status\":\"dump_time_conflict\"") && has(L"\"event_minus_dump_100ns\":null"), "conflicting dump clocks");
        clock.debuggerUnixSeconds = 0;
        Check(has(L"\"status\":\"dump_time_unavailable\""), "zero debugger clock");
        event.dumpQualified = false;
        Check(has(L"\"status\":\"dump_stop_unqualified\""), "unqualified stop");
    }
}

int wmain(int argc, wchar_t** argv)
{
    try
    {
        if (argc == 5 && std::wstring_view(argv[1]) == L"--driver-load-xml")
        {
            std::ifstream in(std::filesystem::path(argv[2]), std::ios::binary | std::ios::ate);
            const std::streamoff size = in.tellg();
            if (size <= 0 || size > (256 << 10)) { return 2; }
            std::vector<BYTE> bytes(static_cast<size_t>(size));
            if (!in.seekg(0).read(reinterpret_cast<char*>(bytes.data()), size)) { return 2; }
            const auto hash = ContentHash::File(argv[4]);
            etl_platform::DriverLoadXml row;
            if (hash.empty() || etl_platform::DecodeDriverLoadXml(bytes.data(), static_cast<UINT>(size), std::stoull(argv[3]), row)) { return 2; }
            const auto match = row.MatchesFile(hash);
            std::wcout << row.version << L" " << row.PropertyCount() << L" " << row.xmlHash << L" " << hash << L" "
                << (match ? (*match ? L"matched" : L"different") : L"unavailable") << L'\n';
            return 0;
        }
        if (argc != 1) { return 2; }
        CheckWheaArchive();
        CheckWheaWindow();
        for (unsigned v = 2; v <= 10; ++v)
        {
            const auto r = Parse(Replace(L">10</Version>", L">" + std::to_wstring(v) + L"</Version>"), L"dump_stop_unqualified");
            Check(r.eventStop && r.eventStop->code == 0x9f &&
                r.eventStop->args == std::array<ULONG64, 4>{1, UINT64_MAX, 128, 0}, "named full-width tuple");
        }
        Check(Parse(Replace(L">159<", L">0<"), L"event_stop_code_unavailable").eventStop->code == 0, "zero code");
        Check(Parse(Replace(L">159<", L">4294967295<"), L"dump_stop_unqualified").eventStop->code == UINT32_MAX, "maximum code");
        for (const auto* value : {L"", L"-1", L"+9", L"0x9f", L"4294967296"})
            Check(!Parse(Replace(L">159<", L">" + std::wstring(value) + L"<"), L"event_stop_fields_invalid").eventStop, "invalid code");
        for (const auto* value : {L"0x", L"1", L"-0x1", L"0xzz", L"0x10000000000000000"})
            Check(!Parse(Replace(L">0x1<", L">" + std::wstring(value) + L"<"), L"event_stop_fields_invalid").eventStop, "invalid pointer");
        const auto partial = Parse(Replace(L"BugcheckParameter3", L"other"), L"event_stop_fields_invalid");
        Check(partial.eventCode == 159ul && !partial.eventStop, "named code survives a missing parameter");
        Parse(Replace(L"</EventData>", L"<Data Name='BugcheckParameter1'>0x1</Data></EventData>"), L"ambiguous_event_fields");
        Parse(Replace(L">159<", L">15<b/>9<"), L"nested_event_value");
        Parse(Replace(L">159<", L">" + std::wstring(300, L'9') + L"<"), L"event_field_limit");
        Parse(Replace(L"2004/08", L"2004/09"), L"unsupported_event_document");
        Parse(Replace(L"Kernel-Power", L"Kernel-Other"), L"different_event_source");
        Parse(Replace(L"331C3B3A", L"331C3B3B"), L"different_event_source");
        Parse(Replace(L">System<", L">Application<"), L"different_event_source");
        Parse(Replace(L"2024-02-29", L"2023-02-29"), L"event_metadata_incomplete");
        Parse(Replace(L">42<", L">43<"), L"record_id_mismatch");
        Parse(Replace(L">41<", L">42<"), L"unsupported_event_template");
        auto v1 = Parse(Replace(L">10</Version>", L">1</Version>"), L"event_code_only");
        Check(v1.eventCode == 159ul && !v1.eventStop, "version one exposes only its stop code");
        Check(!Parse(Replace(L">10</Version>", L">0</Version>"), L"event_stop_code_unavailable").eventCode, "version zero");
        Parse(Replace(L">10</Version>", L">11</Version>"), L"unsupported_event_template");
        Parse(L"<!DOCTYPE Event [<!ENTITY x '123'>]>" + document, L"malformed_event_xml");
        CheckClock();
        CheckChanges();
        CheckBootWindow();
        CheckPolicyLoad();
        CheckWhql();
        CheckWininit();
        CheckBcd();
        CheckDriverLoads();
        CheckVbsBoot();
        std::cout << checked << " reboot event parser checks passed\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << error.what() << " after " << checked << " checks\n";
        return 1;
    }
}
