#pragma once
#include <Windows.h>
#include <evntcons.h>
#include <tdh.h>
#include <climits>
#pragma comment(lib, "tdh.lib")

namespace etl_profile
{
    inline constexpr GUID FileIoProvider = {0x90cbdc39, 0x4a3e, 0x11d1, {0x84, 0xf4, 0x00, 0x00, 0xf8, 0x04, 0x64, 0xe3}};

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
