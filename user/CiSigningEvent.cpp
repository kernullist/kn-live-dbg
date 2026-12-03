#include "CiSigningEvent.h"
#include "ContentHash.h"
#include "McpJson.h"
#include <winevt.h>
#include <algorithm>
#include <set>
#include <string_view>

namespace etl_platform
{
    namespace
    {
        using mcpjson::Quote;
        using View = std::wstring_view;
        constexpr auto U8 = EvtVarTypeByte, U16 = EvtVarTypeUInt16, U32 = EvtVarTypeUInt32, Hex = EvtVarTypeHexInt32;
        constexpr auto Str = EvtVarTypeString, Bin = EvtVarTypeBinary, Time = EvtVarTypeFileTime;
        struct Column { const wchar_t* name; DWORD type; unsigned first = 0, last = 255; };
        constexpr Column Signatures[] = {
            {L"TotalSignatureCount",U32},{L"Signature",U32},{L"CacheState",U8,2},{L"Hash Size",U32},{L"Hash",Bin},
            {L"PageHash",EvtVarTypeBoolean,1},{L"SignatureType",U8},{L"ValidatedSigningLevel",U8},{L"VerificationError",U8},
            {L"Flags",U32},{L"PolicyBits",U32},{L"NotValidBefore",Time},{L"NotValidAfter",Time},
            {L"PublisherNameLength",U16},{L"PublisherName",Str},{L"IssuerNameLength",U16},{L"IssuerName",Str},
            {L"PublisherTBSHashSize",U32,1},{L"PublisherTBSHash",Bin,1},{L"IssuerTBSHashSize",U32,1},{L"IssuerTBSHash",Bin,1},
            {L"OPUSInfoLength",U16,3},{L"OPUSInfo",Str,3},{L"EKUsSize",U32,3},{L"EKUs",Bin,3},{L"KnownRoot",U32,3}
        };
        constexpr Column InvalidImage[] = {
            {L"FileNameLength",U16},{L"FileNameBuffer",Str},{L"SecureRequired",Hex,1},{L"RequestedSigningLevel",U8,1},
            {L"ProcessNameLength",U16,1},{L"ProcessNameBuffer",Str,1}
        };
        constexpr Column SigningLevel[] = {
            {L"FileNameLength",U16},{L"FileNameBuffer",Str},{L"ProcessNameLength",U16},{L"ProcessNameBuffer",Str},
            {L"RequestedPolicy",U8},{L"ValidatedPolicy",U8},{L"Status",U32}
        };
        constexpr Column AppControl[] = {
            {L"FileNameLength",U16},{L"File Name",Str},{L"ProcessNameLength",U16},{L"Process Name",Str},
            {L"Requested Signing Level",U8},{L"Validated Signing Level",U8},{L"Status",U32,0,2},{L"Status",Hex,3},
            {L"SHA1 Hash Size",U32},{L"SHA1 Hash",Bin},{L"SHA256 Hash Size",U32},{L"SHA256 Hash",Bin},
            {L"SHA1 Flat Hash Size",U32,5},{L"SHA1 Flat Hash",Bin,5},{L"SHA256 Flat Hash Size",U32,5},{L"SHA256 Flat Hash",Bin,5},
            {L"USN",EvtVarTypeUInt64},{L"SI Signing Scenario",U32},{L"PolicyNameLength",U16,1},{L"PolicyName",Str,1},
            {L"PolicyIDLength",U16,1},{L"PolicyID",Str,1},{L"PolicyHashSize",U32,2},{L"PolicyHash",Bin,2},
            {L"OriginalFileNameLength",U16,3},{L"OriginalFileName",Str,3},{L"InternalNameLength",U16,3},{L"InternalName",Str,3},
            {L"FileDescriptionLength",U16,3},{L"FileDescription",Str,3},{L"ProductNameLength",U16,3},{L"ProductName",Str,3},
            {L"FileVersion",EvtVarTypeAnsiString,3},{L"PolicyGUID",EvtVarTypeGuid,4},{L"UserWriteable",EvtVarTypeBoolean,5},
            {L"PackageFamilyNameLength",U16,5},{L"PackageFamilyName",Str,5}
        };

        std::wstring LowerHex(std::wstring text)
        {
            for (auto& c : text) { if (c >= L'A' && c <= L'F') { c += L'a' - L'A'; } }
            return text;
        }

        std::wstring Render(const EVT_VARIANT& v, const std::wstring& text, View key)
        {
            switch (v.Type)
            {
            case EvtVarTypeByte: return std::to_wstring(v.ByteVal);
            case EvtVarTypeUInt16: return std::to_wstring(v.UInt16Val);
            case EvtVarTypeUInt32: case EvtVarTypeHexInt32: return std::to_wstring(v.UInt32Val);
            case EvtVarTypeUInt64: return Quote(std::to_wstring(v.UInt64Val));
            case EvtVarTypeBoolean: return v.BooleanVal ? L"true" : L"false";
            case EvtVarTypeFileTime: return Quote(std::to_wstring(v.FileTimeVal));
            case EvtVarTypeBinary: case EvtVarTypeGuid: return Quote(LowerHex(text));
            default:
                if (key == L"PublisherName" || key == L"IssuerName" || key == L"FileVersion") { return Quote(text); }
                ContentHash hash;
                if (!hash.Add(reinterpret_cast<const BYTE*>(text.data()), text.size() * sizeof(wchar_t))) { return {}; }
                const auto digest = hash.Finish();
                return digest.empty() ? L"" : L"{\"utf16le_sha256\":" + Quote(digest) + L"}";
            }
        }

        template<size_t N>
        const wchar_t* CheckLayout(CiSigningXml& row, const EVT_VARIANT* v, DWORD count, const Column (&columns)[N])
        {
            DWORD i = 0;
            std::wstring json;
            for (const auto& col : columns)
            {
                if (row.version < col.first || row.version > col.last) { continue; }
                if (i >= count || row.data[i].first != col.name) { return L"unsupported_event_template"; }
                const auto& text = row.data[i].second;
                const auto& value = v[i];
                if (value.Type != col.type && !(col.type == EvtVarTypeAnsiString && value.Type == Str)) { return L"unsupported_event_template"; }
                if (!CiSigningValueMatches(value, text)) { return L"event_fields_disagree"; }
                if (col.type == Str && (!i || v[i - 1].Type != U16 || v[i - 1].UInt16Val != text.size())) { return L"signing_field_length_conflict"; }
                if (col.type == Bin && (!i || v[i - 1].Type != U32 || v[i - 1].UInt32Val != value.Count)) { return L"signing_field_length_conflict"; }
                const View key(col.name);
                if (key == L"File Name" || key == L"FileNameBuffer") { row.file = text; }
                else if (key == L"SHA256 Flat Hash" && value.Count)
                {
                    if (value.Count != 32) { return L"signing_field_length_conflict"; }
                    row.flatSha256 = LowerHex(text);
                }
                else if (key == L"TotalSignatureCount") { row.total = value.UInt32Val; }
                else if (key == L"Signature") { row.index = value.UInt32Val; }
                const auto field = Render(value, text, key);
                if (field.empty()) { return L"signing_field_digest_unavailable"; }
                if (i++) { json += L","; }
                json += Quote(col.name) + L":" + field;
            }
            if (i != count || (row.Decision(row.eventId) && row.file.empty())) { return L"unsupported_event_template"; }
            row.fields = L"{" + json + L"}";
            return nullptr;
        }

        bool Same(View a, View b)
        {
            return !a.empty() && !b.empty() && CompareStringOrdinal(a.data(), static_cast<int>(a.size()),
                b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
        }
        View Leaf(View path) { return path.substr(path.find_last_of(L"\\/") + 1); }
        const wchar_t* FileKind(View file)
        {
            const auto leaf = Leaf(file);
            const auto pos = leaf.rfind(L'.');
            const auto ext = pos == View::npos ? View{} : leaf.substr(pos);
            if (Same(ext, L".sys")) { return L"sys_extension"; }
            if (Same(ext, L".exe")) { return L"exe_extension"; }
            if (Same(ext, L".dll")) { return L"dll_extension"; }
            return L"other";
        }
        const wchar_t* Truth(std::optional<bool> b) { return !b ? L"null" : *b ? L"true" : L"false"; }
        std::wstring Id(uint64_t n) { return Quote(std::to_wstring(n)); }
    }

    const wchar_t* CheckCiSigningProperties(CiSigningXml& row, const EVT_VARIANT* v, DWORD count)
    {
        if (!v || !row.Supports(row.eventId, row.version) || row.data.size() != count) { return L"unsupported_event_template"; }
        if (row.eventId == 3089) { return CheckLayout(row, v, count, Signatures); }
        if (row.eventId == 3004) { return CheckLayout(row, v, count, InvalidImage); }
        if (row.eventId == 3033 || row.eventId == 3034) { return CheckLayout(row, v, count, SigningLevel); }
        return CheckLayout(row, v, count, AppControl);
    }

    std::wstring CiSigningRecord::Json() const
    {
        return L"{\"event_record_id\":" + Id(record) + L",\"event_id\":" + std::to_wstring(eventId) +
            L",\"version\":" + std::to_wstring(version) + L",\"time_created_filetime\":" + Id(time) +
            L",\"activity_id\":" + mcpjson::Quote(activity) + L",\"rendered_xml_utf16le_sha256\":" + mcpjson::Quote(xmlHash) +
            L",\"recorded_file_kind\":" + (file.empty() ? L"null" : mcpjson::Quote(FileKind(file))) + L",\"manifest_fields\":" + fields + L"}";
    }

    void CiSigningGroup::Unresolved(uint64_t id, const wchar_t* why)
    {
        if (!unresolved++) { firstUnresolved = id; firstReason = why; }
    }

    const wchar_t* CiSigningGroup::Summarize(uint64_t selected, const std::wstring& requestedDriver, const std::wstring& pinnedDriverHash,
        std::wstring& json, uint64_t& earliest, uint64_t& latest) const
    {
        std::set<uint64_t> ids;
        std::set<DWORD> slots;
        std::optional<DWORD> total;
        std::wstring rows, file, flat;
        DWORD decisions = 0, details = 0;
        bool sawSelected = false, duplicate = false, badIndex = false, differentTotals = false, differentFiles = false, differentHashes = false;
        earliest = latest = 0;
        for (const auto& r : records)
        {
            if (!rows.empty()) { rows += L","; }
            rows += r.Json();
            sawSelected |= r.record == selected;
            if (!ids.insert(r.record).second) { duplicate = true; }
            if (!earliest || r.time < earliest) { earliest = r.time; }
            latest = (std::max)(latest, r.time);
            if (r.eventId == 3089)
            {
                ++details;
                if (!r.total || !r.index) { badIndex = true; continue; }
                if (total && *total != *r.total) { differentTotals = true; }
                else { total = r.total; }
                if ((*r.total ? *r.index >= *r.total : *r.index != 0) || !slots.insert(*r.index).second) { badIndex = true; }
            }
            else
            {
                ++decisions;
                if (!file.empty() && file != r.file) { differentFiles = true; }
                else { file = r.file; }
                if (!r.flatSha256.empty())
                {
                    if (!flat.empty() && flat != r.flatSha256) { differentHashes = true; }
                    else { flat = r.flatSha256; }
                }
            }
        }
        const wchar_t* issue = failure ? failure : !exhausted ? L"activity_scan_incomplete" : unresolved ? L"unresolved_activity_records" :
            !sawSelected ? L"selected_record_not_revisited" : duplicate ? L"duplicate_activity_record_id" : differentFiles ? L"conflicting_recorded_files" :
            differentHashes ? L"conflicting_recorded_flat_hashes" : differentTotals ? L"conflicting_signature_counts" : badIndex ? L"conflicting_signature_indices" :
            !decisions ? L"missing_evaluation_record" : !details || !total ? L"missing_signature_records" :
            *total > MaxSignatures ? L"signature_count_limit" : details != (*total ? *total : 1) ? L"incomplete_signature_set" :
            otherEvents ? L"unclassified_activity_event_ids" : nullptr;
        std::optional<bool> leafMatches, flatMatches;
        if (!issue && !requestedDriver.empty()) { leafMatches = Same(Leaf(file), requestedDriver); }
        if (!issue && !pinnedDriverHash.empty() && !flat.empty()) { flatMatches = flat == pinnedDriverHash; }
        json = L"{\"status\":" + mcpjson::Quote(issue ? issue : L"complete_recorded_activity") + L",\"records_examined\":" + std::to_wstring(examined) +
            L",\"query_exhausted\":" + Truth(exhausted) + L",\"other_sources\":" + std::to_wstring(outside) + L",\"other_event_ids\":" + std::to_wstring(otherEvents) +
            L",\"first_other_record_id\":" + (firstOtherRecord ? Id(firstOtherRecord) : L"null") +
            L",\"first_other_event_id\":" + (firstOtherRecord ? std::to_wstring(firstOtherEvent) : L"null") +
            L",\"unresolved_records\":" + std::to_wstring(unresolved) + L",\"first_unresolved_record_id\":" + (firstUnresolved ? Id(firstUnresolved) : L"null") +
            L",\"first_unresolved_reason\":" + (firstReason ? mcpjson::Quote(firstReason) : L"null") + L",\"win32_status\":" + (error ? std::to_wstring(*error) : L"null") +
            L",\"selected_record_revisited\":" + Truth(sawSelected) + L",\"decision_records\":" + std::to_wstring(decisions) + L",\"signature_records\":" +
            std::to_wstring(details) + L",\"declared_signatures\":" + (total && !differentTotals ? std::to_wstring(*total) : L"null") +
            L",\"reported_unsigned\":" + Truth(!issue ? std::optional<bool>(*total == 0) : std::nullopt) +
            L",\"requested_driver_leaf_matches\":" + Truth(leafMatches) + L",\"supplied_driver_flat_sha256_matches\":" + Truth(flatMatches) +
            L",\"records\":[" + rows + L"]}";
        if (issue) { return issue; }
        if (leafMatches == false) { return L"recorded_driver_name_mismatch"; }
        return flatMatches == false ? L"recorded_driver_file_hash_mismatch" : nullptr;
    }

    void CiEvaluation::Describe(const std::wstring& requestedDriver, const std::wstring& pinnedDriverHash)
    {
        if (!pinnedAndStable || !values) { return; }
        selectedJson = values->Json();
        if (group) { groupIssue = group->Summarize(record, requestedDriver, pinnedDriverHash, groupJson, earliest, latest); }
    }
}
