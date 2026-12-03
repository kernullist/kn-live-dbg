#pragma once

#include <Windows.h>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct _EVT_VARIANT;

namespace etl_platform
{
    struct EventSelection
    {
        std::wstring file, pin;
        uint64_t record = 0;
    };

    struct BootValues
    {
        ULONG major = 0, minor = 0, build = 0, revision = 0;
        uint64_t start = 0;
        std::wstring computer; // Used for exact comparison only.
    };

    struct RecordedEventIdentity
    {
        unsigned eventId = 0, version = 0;
        uint64_t time = 0;
        std::wstring computer;
    };

    struct CiPolicyValues : RecordedEventIdentity
    {
        DWORD status = 0, options = 0;
        std::optional<DWORD> type, optionsV2;
        std::wstring guid, hash;
        static bool Supports(unsigned id, unsigned v) { return id == 3099 && v <= 2; }
        DWORD PropertyCount() const { return version == 2 ? 10 : 9; }
    };

    struct CiPolicyXml : CiPolicyValues
    {
        std::wstring name, id; // Compared with typed fields only.
    };

    struct WhqlValues : RecordedEventIdentity
    {
        DWORD settings = 0;
        BYTE exemption = 0;
        static bool Supports(unsigned id, unsigned v) { return (id == 3084 || id == 3085) && v == 0; }
        DWORD PropertyCount() const { return 2; }
        bool Enforced() const { return eventId == 3084; }
    };
    inline constexpr GUID CiProvider = {0x4ee76bd8,0x3cf4,0x44a0,{0xa0,0xac,0x39,0x37,0x64,0x3e,0x37,0xa3}};
    inline constexpr wchar_t CiName[] = L"Microsoft-Windows-CodeIntegrity";
    inline constexpr wchar_t CiChannel[] = L"Microsoft-Windows-CodeIntegrity/Operational";
    struct ManifestProvider
    {
        GUID guid;
        const wchar_t *name, *channel, *guidText;
    };
    inline constexpr ManifestProvider CodeIntegrityManifest{CiProvider, CiName, CiChannel, L"{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}"};
    inline constexpr ManifestProvider WininitManifest{{0x206f6dea,0xd3c5,0x4d10,{0xbc,0x72,0x98,0x9f,0x03,0xc8,0xb8,0x4b}},
        L"Microsoft-Windows-Wininit", L"System", L"{206f6dea-d3c5-4d10-bc72-989f03c8b84b}"};
    enum class WhqlScope { Other, Unresolved, InWindow };
    WhqlScope ClassifyWhqlCandidate(const _EVT_VARIANT* meta, DWORD count, const std::wstring& computer, uint64_t boot, uint64_t end);

    struct ArchivedEventSource
    {
        std::wstring expected, digest;
        uint64_t record = 0, bytes = 0;
        const wchar_t* status = L"event_source_unavailable";
        bool pinnedAndStable = false;
        std::optional<DWORD> error;
    };
    template<class Values>
    struct ArchivedEvent : ArchivedEventSource
    {
        std::optional<Values> values;
    };
    using BootEvent = ArchivedEvent<BootValues>;
    using CiPolicyEvent = ArchivedEvent<CiPolicyValues>;
    struct WhqlHistory
    {
        static constexpr DWORD MaxCandidates = 4096;
        DWORD examined = 0, enforcing = 0, notEnforcing = 0, unresolved = 0;
        uint64_t firstOpposite = 0, firstUnresolved = 0;
        std::optional<WhqlValues> oppositeValues;
        std::optional<DWORD> error;
        bool sawAnchor = false, exhausted = false;
        const wchar_t* failure = nullptr;
        const wchar_t* firstUnresolvedReason = nullptr;
        bool TakeCandidate();
        void Observe(uint64_t record, const WhqlValues& value, uint64_t anchor, const WhqlValues& selected);
        void Unresolved(uint64_t record, const wchar_t* reason);
        const wchar_t* Status() const;
        bool Agrees() const { return exhausted && sawAnchor && !unresolved && !firstOpposite && !failure; }
    };
    struct WhqlEvent : ArchivedEvent<WhqlValues>
    {
        std::optional<WhqlHistory> history;
    };

    struct WininitSelection
    {
        static constexpr size_t MaxRecords = 64;
        std::wstring file, pin;
        std::vector<uint64_t> records;
    };
    struct WininitValues : RecordedEventIdentity
    {
        std::wstring xmlHash;
        std::optional<DWORD> config, testMode, autoEnabled, level;
        static bool Supports(unsigned id, unsigned v) { return id >= 13 && id <= 17 && v == 0; }
        DWORD PropertyCount() const
        { return static_cast<DWORD>(config.has_value() + testMode.has_value() + autoEnabled.has_value() + level.has_value()); }
        bool KnownConfig() const
        { return (!config || *config <= 2) && (!testMode || *testMode <= 1) && (!autoEnabled || *autoEnabled <= 1); }
    };
    struct WininitRecord
    {
        uint64_t record = 0;
        const wchar_t* status = L"record_not_examined";
        std::optional<DWORD> error;
        std::optional<WininitValues> values;
        bool ReadCompleted() const
        {
            const std::wstring_view outcome(status);
            if (outcome == L"record_not_found") { return error == static_cast<DWORD>(ERROR_NO_MORE_ITEMS); }
            return !error && outcome != L"record_not_examined" && outcome != L"event_query_failed" &&
                outcome != L"event_render_failed" && outcome != L"xml_reader_unavailable" && outcome != L"event_xml_digest_unavailable";
        }
    };
    struct WininitArchive : ArchivedEventSource
    {
        std::vector<WininitRecord> rows;
        bool readsComplete = false;
    };
    const wchar_t* DecodeWininitXml(const BYTE* xml, UINT size, uint64_t record, WininitValues& fields);
    const wchar_t* CheckWininitProperties(const WininitValues& fields, const _EVT_VARIANT* values, DWORD count);
    WininitArchive ReadWininitArchive(const WininitSelection& selection);

    const wchar_t* DecodeBootRevisionXml(const BYTE* xml, UINT size, uint64_t record, BootValues& fields);
    const wchar_t* DecodeCiPolicyXml(const BYTE* xml, UINT size, uint64_t record, CiPolicyXml& fields);
    const wchar_t* CheckCiPolicyProperties(const CiPolicyXml& xml, const _EVT_VARIANT* values, DWORD count);
    const wchar_t* DecodeWhqlXml(const BYTE* xml, UINT size, uint64_t record, WhqlValues& fields);
    const wchar_t* CheckWhqlProperties(const WhqlValues& xml, const _EVT_VARIANT* values, DWORD count);
    BootEvent ReadBootEvent(const EventSelection& selection);
    CiPolicyEvent ReadCiPolicyEvent(const EventSelection& selection);
    WhqlEvent ReadWhqlEvent(const EventSelection& selection, uint64_t boot, uint64_t end);
}
