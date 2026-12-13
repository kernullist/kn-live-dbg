#pragma once

#include <cstdint>
#include <optional>

// Parameter positions are specific to AMD64. The caller qualifies the dump and stop tuple first.
namespace crash_site
{
    constexpr unsigned MaxLoaded = 4096;

    inline bool Supported(uint32_t code)
    {
        return code == 0xa || code == 0xd1 || code == 0x50;
    }

    inline const wchar_t* Access(uint32_t code, uint64_t value, uint32_t headerBuild,
        std::optional<uint32_t> debuggerBuild)
    {
        if (!Supported(code)) { return nullptr; }
        if (!value) { return L"read"; }
        if (code == 0x50)
        {
            // The x64 encodings changed around Windows 10 version 1507.
            if (!debuggerBuild || *debuggerBuild != headerBuild || !headerBuild || headerBuild == 10240)
            { return nullptr; }
            if (headerBuild < 10240) { return value == 1 ? L"write" : nullptr; }
            if (value == 2) { return L"write"; }
            return value == 0x10 ? L"execute" : nullptr;
        }
        if (value == 1) { return L"write"; }
        if (value == 8 || (value == 2 && code == 0xd1)) { return L"execute"; }
        return nullptr;
    }

    struct Matches
    {
        unsigned count = 0, index = 0;
        uint64_t base = 0;
        uint32_t size = 0;

        // Reject incomplete entries, including ranges whose final byte would wrap.
        bool Observe(unsigned i, uint64_t start, uint32_t length, uint64_t address)
        {
            if (!start || start == UINT64_MAX || !length || length - 1 > UINT64_MAX - start) { return false; }
            if (address >= start && address - start < length)
            {
                ++count;
                index = i;
                base = start;
                size = length;
            }
            return true;
        }

        bool Confirms(unsigned i, uint64_t start, uint32_t length) const
        {
            return count == 1 && index == i && base == start && size == length;
        }
    };
}
