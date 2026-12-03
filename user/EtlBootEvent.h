#pragma once

#include <Windows.h>
#include <cstdint>
#include <optional>
#include <string>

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

    struct CiPolicyValues
    {
        unsigned version = 0;
        uint64_t time = 0;
        DWORD status = 0, options = 0;
        std::optional<DWORD> type, optionsV2;
        std::wstring computer, guid, hash;
    };

    struct CiPolicyXml : CiPolicyValues
    {
        std::wstring name, id; // Compared with typed fields only.
    };

    template<class Values>
    struct ArchivedEvent
    {
        std::wstring expected, digest;
        uint64_t record = 0, bytes = 0;
        const wchar_t* status = L"event_source_unavailable";
        bool pinnedAndStable = false;
        std::optional<DWORD> error;
        std::optional<Values> values;
    };
    using BootEvent = ArchivedEvent<BootValues>;
    using CiPolicyEvent = ArchivedEvent<CiPolicyValues>;

    const wchar_t* DecodeBootRevisionXml(const BYTE* xml, UINT size, uint64_t record, BootValues& fields);
    const wchar_t* DecodeCiPolicyXml(const BYTE* xml, UINT size, uint64_t record, CiPolicyXml& fields);
    const wchar_t* CheckCiPolicyProperties(const CiPolicyXml& xml, const _EVT_VARIANT* values, DWORD count);
    BootEvent ReadBootEvent(const EventSelection& selection);
    CiPolicyEvent ReadCiPolicyEvent(const EventSelection& selection);
}
