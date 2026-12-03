#pragma once

#include <Windows.h>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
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
    inline constexpr ManifestProvider KernelBootManifest{{0x15ca44ff,0x4d7a,0x4baa,{0xbb,0xa5,0x09,0x98,0x95,0x5e,0x53,0x1e}},
        L"Microsoft-Windows-Kernel-Boot", L"System", L"{15ca44ff-4d7a-4baa-bba5-0998955e531e}"};
    inline constexpr ManifestProvider SecurityAuditManifest{{0x54849625,0x5478,0x4994,{0xa5,0xba,0x3e,0x3b,0x03,0x28,0xc3,0x0d}},
        L"Microsoft-Windows-Security-Auditing", L"Security", L"{54849625-5478-4994-a5ba-3e3b0328c30d}"};
    inline constexpr ManifestProvider SysmonManifest{{0x5770385f,0xc22a,0x43e0,{0xbf,0x4c,0x06,0xf5,0x69,0x8f,0xfb,0xd9}},
        L"Microsoft-Windows-Sysmon", L"Microsoft-Windows-Sysmon/Operational", L"{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"};
    inline constexpr GUID GeneralGuid = {0xa68ca8b7,0x004f,0xd7b6,{0xa6,0x98,0x07,0xe2,0xde,0x0f,0x1f,0x5d}};
    inline constexpr GUID PowerGuid = {0x331c3b3a,0x2005,0x44c2,{0xac,0x5e,0x77,0x22,0x0c,0x37,0xd6,0xb4}};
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
    struct VbsBootValues : RecordedEventIdentity
    {
        DWORD status = 0, reason = 0, policy = 0;
        std::wstring xmlHash;
        static bool Supports(unsigned id, unsigned v) { return (id == 153 || id == 156) && v == 0; }
        static DWORD PropertyCount() { return 3; }
    };
    struct VbsBootRecord
    {
        static constexpr uint64_t MaxRecordDistance = 64;
        uint64_t record = 0, firstIssue = 0;
        DWORD checked = 0;
        const wchar_t* status = L"record_not_examined";
        const wchar_t* interval = L"endpoints_unavailable";
        std::optional<DWORD> error, intervalError, issueEventId;
        std::optional<VbsBootValues> values;
        bool readsComplete = false;
    };
    struct BootEvent : ArchivedEvent<BootValues>
    {
        std::optional<VbsBootRecord> vbs;
    };
    using CiPolicyEvent = ArchivedEvent<CiPolicyValues>;
    enum class BcdDomain { Unreported, Switch, Access, Launch };
    struct BcdField { const wchar_t* name; BcdDomain domain; };
    inline constexpr BcdField BcdFields[] = {
        {L"SubjectUserSid", BcdDomain::Unreported}, {L"SubjectUserName", BcdDomain::Unreported},
        {L"SubjectDomainName", BcdDomain::Unreported}, {L"SubjectLogonId", BcdDomain::Unreported},
        {L"LoadOptions", BcdDomain::Unreported}, {L"AdvancedOptions", BcdDomain::Switch},
        {L"ConfigAccessPolicy", BcdDomain::Access}, {L"RemoteEventLogging", BcdDomain::Switch},
        {L"KernelDebug", BcdDomain::Switch}, {L"VsmLaunchType", BcdDomain::Launch},
        {L"TestSigning", BcdDomain::Switch}, {L"FlightSigning", BcdDomain::Switch},
        {L"DisableIntegrityChecks", BcdDomain::Switch}, {L"HypervisorLoadOptions", BcdDomain::Unreported},
        {L"HypervisorLaunchType", BcdDomain::Launch}, {L"HypervisorDebug", BcdDomain::Switch}
    };
    struct BcdValues : RecordedEventIdentity
    {
        std::wstring xmlHash;
        std::array<std::optional<DWORD>, std::size(BcdFields)> messageIds{};
        static bool Supports(unsigned id, unsigned v) { return id == 4826 && v == 0; }
        static DWORD PropertyCount() { return static_cast<DWORD>(std::size(BcdFields)); }
    };
    struct BcdXml : BcdValues
    {
        // Keep the selected XML values only until the native event properties have been compared.
        std::array<std::wstring, std::size(BcdFields)> tokens;
    };
    using BcdEvent = ArchivedEvent<BcdValues>;
    struct DriverLoadValues : RecordedEventIdentity
    {
        std::wstring xmlHash, imageLeaf, signedText, signature;
        std::optional<std::wstring> signatureStatus;
        std::optional<uint64_t> sequence, loadMillisecond;
        std::vector<std::pair<std::wstring, std::wstring>> hashes;
        const wchar_t* hashStatus = L"not_recorded";
        static bool Supports(unsigned id, unsigned v) { return id == 6 && v >= 2 && v <= 4; }
        std::optional<bool> MatchesFile(std::wstring_view verifiedSha256) const
        {
            if (verifiedSha256.empty() || std::wstring_view(hashStatus) != L"decoded") { return {}; }
            for (const auto& [algorithm, value] : hashes)
            {
                if (algorithm == L"SHA256") { return value == verifiedSha256; }
            }
            return {};
        }
    };
    struct DriverLoadXml : DriverLoadValues
    {
        std::vector<std::pair<std::wstring, std::wstring>> properties;
        DWORD PropertyCount() const { return static_cast<DWORD>(properties.size()); }
    };
    struct DriverLoadEvent : ArchivedEvent<DriverLoadValues>
    {
        std::wstring requestedName, referenceExpected, referenceDigest;
        const wchar_t* referenceStatus = L"not_requested";
        bool referenceStable = false;
    };
    const wchar_t* DecodeDriverLoadXml(const BYTE* xml, UINT size, uint64_t record, DriverLoadXml& fields);
    const wchar_t* CheckDriverLoadProperties(const DriverLoadXml& xml, const _EVT_VARIANT* values, DWORD count);
    DriverLoadEvent ReadDriverLoadEvent(const EventSelection& selection);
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
    inline bool RecordedReadCompleted(std::wstring_view outcome, const std::optional<DWORD>& error)
    {
        if (outcome == L"record_not_found") { return error == static_cast<DWORD>(ERROR_NO_MORE_ITEMS); }
        return !error && outcome != L"record_not_examined" && outcome != L"event_query_failed" &&
            outcome != L"event_render_failed" && outcome != L"xml_reader_unavailable" && outcome != L"event_xml_digest_unavailable";
    }
    struct WininitRecord
    {
        uint64_t record = 0;
        const wchar_t* status = L"record_not_examined";
        std::optional<DWORD> error;
        std::optional<WininitValues> values;
        bool ReadCompleted() const { return RecordedReadCompleted(status, error); }
    };
    struct WininitArchive : ArchivedEventSource
    {
        std::vector<WininitRecord> rows;
        bool readsComplete = false;
    };
    const wchar_t* DecodeWininitXml(const BYTE* xml, UINT size, uint64_t record, WininitValues& fields);
    const wchar_t* CheckWininitProperties(const WininitValues& fields, const _EVT_VARIANT* values, DWORD count);
    WininitArchive ReadWininitArchive(const WininitSelection& selection);
    const wchar_t* DecodeVbsBootXml(const BYTE* xml, UINT size, uint64_t record, VbsBootValues& fields);
    const wchar_t* CheckVbsBootProperties(const VbsBootValues& fields, const _EVT_VARIANT* values, DWORD count);
    const wchar_t* DecodeBcdXml(const BYTE* xml, UINT size, uint64_t record, BcdXml& fields);
    const wchar_t* CheckBcdProperties(const BcdXml& fields, const _EVT_VARIANT* values, DWORD count);
    BcdEvent ReadBcdEvent(const EventSelection& selection);
    const wchar_t* ClassifyVbsBootIntervalRow(const _EVT_VARIANT* meta, DWORD count, uint64_t record, const std::wstring& computer);

    const wchar_t* DecodeBootRevisionXml(const BYTE* xml, UINT size, uint64_t record, BootValues& fields);
    const wchar_t* DecodeCiPolicyXml(const BYTE* xml, UINT size, uint64_t record, CiPolicyXml& fields);
    const wchar_t* CheckCiPolicyProperties(const CiPolicyXml& xml, const _EVT_VARIANT* values, DWORD count);
    const wchar_t* DecodeWhqlXml(const BYTE* xml, UINT size, uint64_t record, WhqlValues& fields);
    const wchar_t* CheckWhqlProperties(const WhqlValues& xml, const _EVT_VARIANT* values, DWORD count);
    BootEvent ReadBootEvent(const EventSelection& selection, uint64_t vbsRecord = 0);
    CiPolicyEvent ReadCiPolicyEvent(const EventSelection& selection);
    WhqlEvent ReadWhqlEvent(const EventSelection& selection, uint64_t boot, uint64_t end);
}
