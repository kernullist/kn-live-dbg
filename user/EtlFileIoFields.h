#pragma once
#include <Windows.h>
#include <evntcons.h>
#include <tdh.h>
#include <climits>
#include <cstdint>
#pragma comment(lib, "tdh.lib")

namespace etl_profile
{
    inline constexpr GUID FileIoProvider = {0x90cbdc39, 0x4a3e, 0x11d1, {0x84, 0xf4, 0x00, 0x00, 0xf8, 0x04, 0x64, 0xe3}};
    inline constexpr GUID KernelFile = {0xedd08927,0x9cc4,0x4e65,{0xb9,0x70,0xc2,0x56,0x0f,0xb5,0xc2,0x89}};

    inline uint8_t ManifestWidth(const EVENT_HEADER& h)
    {
        if (h.Flags & EVENT_HEADER_FLAG_CLASSIC_HEADER) { return 0; }
        switch (h.Flags & (EVENT_HEADER_FLAG_32_BIT_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER))
        {
        case EVENT_HEADER_FLAG_32_BIT_HEADER: return 4;
        case EVENT_HEADER_FLAG_64_BIT_HEADER: return 8;
        default: return 0;
        }
    }

    inline bool FileIoField(PEVENT_RECORD event, PCWSTR name, ULONG bytes, void* out)
    {
        PROPERTY_DATA_DESCRIPTOR field{};
        field.PropertyName = reinterpret_cast<ULONGLONG>(name);
        field.ArrayIndex = ULONG_MAX;
        ULONG size = 0;
        return TdhGetPropertySize(event, 0, nullptr, 1, &field, &size) == ERROR_SUCCESS && size == bytes &&
            TdhGetProperty(event, 0, nullptr, 1, &field, bytes, static_cast<PBYTE>(out)) == ERROR_SUCCESS;
    }
}
