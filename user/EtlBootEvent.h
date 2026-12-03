#pragma once

#include <Windows.h>
#include <cstdint>
#include <optional>
#include <string>

namespace etl_platform
{
    struct BootSelection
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

    struct BootEvent
    {
        std::wstring expected, digest;
        uint64_t record = 0, bytes = 0;
        const wchar_t* status = L"event_source_unavailable";
        bool pinnedAndStable = false;
        std::optional<DWORD> error;
        std::optional<BootValues> values;
    };

    const wchar_t* DecodeBootRevisionXml(const BYTE* xml, UINT size, uint64_t record, BootValues& fields);
    BootEvent ReadBootEvent(const BootSelection& selection);
}
