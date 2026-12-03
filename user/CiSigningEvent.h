#pragma once

#include "EtlBootEvent.h"
#include <utility>
#include <vector>

namespace etl_platform
{
    struct CiSigningRecord : RecordedEventIdentity
    {
        uint64_t record = 0;
        std::wstring activity, xmlHash, file, flatSha256, fields;
        std::optional<DWORD> total, index;
        static bool Decision(unsigned id) { return id == 3004 || id == 3033 || id == 3034 || id == 3076 || id == 3077; }
        static bool Supports(unsigned id, unsigned v)
        {
            return (id == 3089 && v <= 3) || (id == 3004 && v <= 1) || ((id == 3033 || id == 3034) && !v) ||
                ((id == 3076 || id == 3077) && v <= 5);
        }
        std::wstring Json() const;
    };

    struct CiSigningXml : CiSigningRecord
    {
        std::vector<std::pair<std::wstring, std::wstring>> data;
        DWORD PropertyCount() const { return static_cast<DWORD>(data.size()); }
    };

    struct CiSigningGroup
    {
        static constexpr DWORD MaxRecords = 128, MaxSignatures = 64;
        DWORD examined = 0, outside = 0, otherEvents = 0, unresolved = 0;
        uint64_t firstOtherRecord = 0;
        unsigned firstOtherEvent = 0;
        uint64_t firstUnresolved = 0;
        bool exhausted = false;
        const wchar_t* firstReason = nullptr;
        const wchar_t* failure = nullptr;
        std::optional<DWORD> error;
        std::vector<CiSigningRecord> records;
        void Unresolved(uint64_t id, const wchar_t* why);
        const wchar_t* Summarize(uint64_t selected, const std::wstring& requestedDriver, const std::wstring& pinnedDriverHash,
            std::wstring& json, uint64_t& earliest, uint64_t& latest) const;
    };

    struct CiEvaluation : ArchivedEvent<CiSigningRecord>
    {
        std::optional<CiSigningGroup> group;
        std::wstring selectedJson = L"null", groupJson = L"null";
        const wchar_t* groupIssue = L"activity_not_examined";
        uint64_t earliest = 0, latest = 0;
        void Describe(const std::wstring& requestedDriver, const std::wstring& pinnedDriverHash);
    };
    const wchar_t* DecodeCiSigningXml(const BYTE* xml, UINT size, uint64_t record, CiSigningXml& fields);
    const wchar_t* CheckCiSigningProperties(CiSigningXml& fields, const _EVT_VARIANT* v, DWORD count);
    bool CiSigningValueMatches(const _EVT_VARIANT& v, const std::wstring& xml);
    CiEvaluation ReadCiEvaluation(const EventSelection& selected);
}
