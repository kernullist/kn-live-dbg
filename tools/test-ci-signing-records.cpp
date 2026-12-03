#include "../user/CiSigningEvent.h"
#include <winevt.h>
#include <objbase.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

using namespace etl_platform;

namespace
{
    unsigned checks = 0;
    void Require(bool condition, const char* reason)
    {
        if (!condition) { throw std::runtime_error(reason); }
        ++checks;
    }

    struct Input { std::wstring name, type, text; EVT_VARIANT value{}; };
    GUID activity{0x10203040,0x1122,0x3344,{0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff}};
    constexpr wchar_t Activity[] = L"{10203040-1122-3344-8899-aabbccddeeff}";
    BYTE digest[32]{};
    Input MakeInput(const std::wstring& name, const std::wstring& type)
    {
        Input in{name,type,{}};
        auto& v = in.value;
        if (type == L"UInt8") { v.Type = EvtVarTypeByte; v.ByteVal = 3; in.text = L"3"; }
        else if (type == L"UInt16") { v.Type = EvtVarTypeUInt16; v.UInt16Val = 7; in.text = L"7"; }
        else if (type == L"UInt32")
        {
            v.Type = EvtVarTypeUInt32;
            v.UInt32Val = name == L"Signature" ? 0 : name == L"TotalSignatureCount" ? 1 : 32;
            in.text = std::to_wstring(v.UInt32Val);
        }
        else if (type == L"UInt64") { v.Type = EvtVarTypeUInt64; v.UInt64Val = UINT64_MAX; in.text = L"18446744073709551615"; }
        else if (type == L"HexInt32") { v.Type = EvtVarTypeHexInt32; v.UInt32Val = 0x80000001; in.text = L"0x80000001"; }
        else if (type == L"Binary") { v.Type = EvtVarTypeBinary; v.BinaryVal = digest; v.Count = 32; in.text.assign(64,L'0'); }
        else if (type == L"GUID") { v.Type = EvtVarTypeGuid; v.GuidVal = &activity; in.text = Activity; }
        else if (type == L"Boolean") { v.Type = EvtVarTypeBoolean; v.BooleanVal = FALSE; in.text = L"false"; }
        else if (type == L"FILETIME") { v.Type = EvtVarTypeFileTime; v.FileTimeVal = 0; in.text = L"1601-01-01T00:00:00.0000000Z"; }
        else if (type == L"AnsiString") { v.Type = EvtVarTypeAnsiString; v.AnsiStringVal = "1.2.3.4"; in.text = L"1.2.3.4"; }
        else if (type == L"UnicodeString") { v.Type = EvtVarTypeString; v.StringVal = L"toy.sys"; in.text = L"toy.sys"; }
        else { throw std::runtime_error("unrecognized installed property type"); }
        return in;
    }

    CiSigningRecord Layout(unsigned id, unsigned version, const std::vector<Input>& data)
    {
        const std::wstring xmlStart = L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            L"<Provider Name='Microsoft-Windows-CodeIntegrity' Guid='{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}'/>"
            L"<EventID>" + std::to_wstring(id) + L"</EventID><Version>" + std::to_wstring(version) + L"</Version>"
            L"<EventRecordID>7</EventRecordID><TimeCreated SystemTime='2020-01-01T00:00:00.0000001Z'/>"
            L"<Correlation ActivityID='" + Activity + L"'/><Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel>"
            L"<Computer>fixture.example</Computer></System><EventData>";
        std::vector<EVT_VARIANT> values;
        std::wstring xml = xmlStart;
        for (const auto& in : data) { xml += L"<Data Name='" + in.name + L"'>" + in.text + L"</Data>"; values.push_back(in.value); }
        xml += L"</EventData></Event>";
        CiSigningXml row;
        const auto bytes = static_cast<UINT>(xml.size() * sizeof(wchar_t));
        Require(!DecodeCiSigningXml(reinterpret_cast<const BYTE*>(xml.data()),bytes,7,row),"manifest XML");
        const auto count = static_cast<DWORD>(values.size());
        const auto apply = [&] { return CheckCiSigningProperties(row,values.data(),count); };
        Require(!apply() && row.record == 7 && row.xmlHash.size() == 64 && row.activity.size() == 36,"installed template rejected");
        const CiSigningRecord saved = row;
        const auto& first = data.front();
        row.data[0].first += L"Other";
        Require(apply() != nullptr,"renamed property admitted");
        row.data[0].first = first.name;
        row.data[0].second = L"18446744073709551616";
        Require(apply() != nullptr,"numeric overflow admitted");
        row.data[0].second = first.text;
        values[0].Type = EvtVarTypeNull;
        Require(apply() != nullptr,"other type admitted");
        values[0] = first.value;
        Require(CheckCiSigningProperties(row,values.data(),count-1) != nullptr,"truncated properties admitted");
        if (id == 3089)
        {
            const size_t hash = version >= 2 ? 4 : 3;
            row.data[hash].second[1] = L'1';
            Require(apply() != nullptr,"different binary admitted");
            row.data[hash].second[1] = L'0';
            row.data[hash-1].second = L"33"; values[hash-1].UInt32Val = 33;
            Require(apply() != nullptr,"wrong binary length admitted");
        }
        const auto replace = [&](std::wstring a, std::wstring b) {
            auto bad = xml;
            bad.replace(bad.find(a),a.size(),b);
            return DecodeCiSigningXml(reinterpret_cast<const BYTE*>(bad.data()),static_cast<UINT>(bad.size()*sizeof(wchar_t)),7,row);
        };
        Require(replace(Activity,L"{00000000-0000-0000-0000-000000000000}") != nullptr,"zero activity admitted");
        Require(replace(L"<Correlation",L"<Other") != nullptr,"missing activity admitted");
        Require(replace(L"Name='Microsoft-Windows-CodeIntegrity'",L"Name='Different'") != nullptr,"different source admitted");
        return saved;
    }

    void Groups(CiSigningRecord anchor, CiSigningRecord sig)
    {
        anchor.record = 1; sig.record = 2;
        CiSigningGroup g; g.exhausted = true; g.records = {anchor,sig};
        std::wstring json;
        uint64_t a=0,b=0;
        const auto check = [&](const CiSigningGroup& c, const wchar_t* status, std::wstring driver=L"", std::wstring pin=L"") {
            const auto result = c.Summarize(1,driver,pin,json,a,b);
            Require(status ? result && std::wstring(result) == status : !result,"wrong activity decision");
        };
        check(g,nullptr,L"TOY.sys",anchor.flatSha256);
        Require(json.find(L"\"supplied_driver_flat_sha256_matches\":true") != json.npos,"missing positive file digest");
        check(g,L"recorded_driver_name_mismatch",L"other.sys");
        check(g,L"recorded_driver_file_hash_mismatch",L"toy.sys",std::wstring(64,L'1'));
        auto x = g; x.exhausted = false; check(x,L"activity_scan_incomplete");
        x = g; x.Unresolved(8,L"bad"); check(x,L"unresolved_activity_records");
        x = g; x.otherEvents=1; x.firstOtherRecord=10; x.firstOtherEvent=3005; check(x,L"unclassified_activity_event_ids");
        Require(json.find(L"\"first_other_event_id\":3005") != json.npos,"unknown event witness missing");
        x = g; x.records[0].record = 8; check(x,L"selected_record_not_revisited");
        x = g; x.records[1].record = 1; check(x,L"duplicate_activity_record_id");
        x = g; x.records.pop_back(); check(x,L"missing_signature_records");
        x = g; x.records.erase(x.records.begin()); x.records[0].record=1; check(x,L"missing_evaluation_record");
        x = g; x.records[1].total=0; check(x,nullptr); Require(json.find(L"\"reported_unsigned\":true") != json.npos,"unsigned slot");
        x.records[1].index=1; check(x,L"conflicting_signature_indices");
        x = g; x.records[1].total=2; check(x,L"incomplete_signature_set"); x.records[1].total=65; check(x,L"signature_count_limit");
        x = g; x.records.push_back(sig); x.records.back().record=3;
        check(x,L"conflicting_signature_indices"); x.records.back().total=2; check(x,L"conflicting_signature_counts");
        x.records[1].total=2; x.records.back().index=1; check(x,nullptr);
        std::reverse(x.records.begin(),x.records.end()); check(x,nullptr);
        x = g; x.records.push_back(anchor); x.records.back().record=3; check(x,nullptr);
        x.records.back().file=L"other\\toy.sys"; check(x,L"conflicting_recorded_files");
        x.records.back().file=L"TOY.SYS"; check(x,L"conflicting_recorded_files");
        x.records.back().file=anchor.file; x.records.back().flatSha256.assign(64,L'a'); check(x,L"conflicting_recorded_flat_hashes");
    }
}

int wmain(int argc,wchar_t** argv)
{
    if (argc != 2) { return 2; }
    try
    {
        std::wifstream input{std::filesystem::path(argv[1])};
        std::wstring line;
        unsigned id=0,ver=0,layouts=0;
        std::vector<Input> fields;
        CiSigningRecord decision, signature;
        while (std::getline(input,line))
        {
            if (line.empty()) { continue; }
            const auto tab = line.find(L'\t');
            if (line[0] == L'#') { id=std::stoul(line.substr(1,tab-1)); ver=std::stoul(line.substr(tab+1)); fields.clear(); }
            else if (line == L"end")
            {
                const auto row = Layout(id,ver,fields); ++layouts;
                if (id == 3077 && ver == 5) { decision=row; }
                if (id == 3089 && ver == 3) { signature=row; }
            }
            else { fields.push_back(MakeInput(line.substr(0,tab),line.substr(tab+1))); }
        }
        Require(layouts == 20 && decision.record && signature.record,"missing installed schemas");
        Groups(decision,signature);
        std::cout << layouts << " installed event templates and " << checks << " signing record checks passed.\n";
    }
    catch (const std::exception& e) { std::cerr << e.what() << "\n"; return 1; }
    return 0;
}
