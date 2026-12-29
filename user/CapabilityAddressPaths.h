#pragma once

#include "AddressSpaceDescriptor.h"
#include "CapabilityProbeContracts.h"
#include "McpJson.h"
#include <cstdint>
#include <string>
#include <string_view>

namespace capability_addresses
{
    // Each entry describes a selected reader path, not every use of its
    // backend. A decoder field is distinct from the address descriptor's
    // pointer size and never sets a target structure's pointer width.
    struct Path
    {
        std::wstring_view Domain;
        std::wstring_view Operation;
        std::wstring_view Backend;
        const wchar_t* Reader;
        const wchar_t* Decoder;
        const wchar_t* AddressRange;
        const wchar_t* Basis;
        bool LegacyOnly;
        uint32_t FieldBytes;
        const capability_probes::Contract* DirectProbe;
    };

    inline constexpr Path Paths[] =
    {
        {L"memory", L"read_virtual", L"native", L"native_observation_source", L"raw_bytes",
            L"kernel", L"device_version", false, 0, nullptr},
        {L"memory", L"read_process", L"native", L"native_observation_source", L"raw_bytes",
            L"user", L"device_version", false, 0, nullptr},
        {L"memory", L"translate", L"native", L"native_translation", L"amd64_paging_entry",
            L"user_or_kernel", L"device_version", false, sizeof(uint64_t), nullptr},
        {L"memory", L"read_virtual", L"dump", L"dump_observation_source", L"raw_bytes",
            L"user_or_kernel", L"captured_root_and_depth", false, 0, &capability_probes::SavedDump},
        {L"memory", L"read_virtual", L"dump", L"dump_observation_source", L"amd64_list_link",
            L"kernel", L"captured_root_and_depth", false, sizeof(uint64_t), &capability_probes::SavedDump},
        {L"image", L"capture_verification", L"dump", L"dump_observation_source", L"amd64_pe_dir64",
            L"user_or_kernel", L"captured_root_and_depth", false, sizeof(uint64_t), nullptr},
        {L"image", L"capture_verification", L"dump", L"dump_observation_source", L"amd64_pe_highlow",
            L"user_or_kernel", L"captured_root_and_depth", false, sizeof(uint32_t), nullptr},
        {L"image", L"capture_verification", L"process_handle", L"process_observation_source", L"amd64_pe_dir64",
            L"user", L"legacy_la48_os_user_ceiling", true, sizeof(uint64_t), nullptr},
        {L"image", L"capture_verification", L"process_handle", L"process_observation_source", L"amd64_pe_highlow",
            L"user", L"legacy_la48_os_user_ceiling", true, sizeof(uint32_t), nullptr},
        {L"memory", L"read_virtual", L"process_handle", L"process_observation_source", L"raw_bytes",
            L"user", L"caller_descriptor", false, 0, nullptr},
        {L"memory", L"read_virtual", L"process_handle", L"process_observation_source", L"raw_bytes",
            L"user", L"legacy_la48_self_probe", true, 0, &capability_probes::OwnedRead}
    };

    inline std::wstring Json(std::wstring_view domain, std::wstring_view operation, std::wstring_view backend)
    {
        const AddressSpaceDescriptor legacy;
        const auto four = AddressSpaceDescriptor::FromPagingLevels(4);
        const auto five = AddressSpaceDescriptor::FromPagingLevels(5);
        std::wstring result = L"[";
        for (const auto& path : Paths)
        {
            if (path.Domain != domain || path.Operation != operation || path.Backend != backend)
            {
                continue;
            }
            if (result.size() > 1)
            {
                result += L",";
            }
            const auto& space = path.LegacyOnly ? legacy : four;
            result += L"{\"reader\":" + mcpjson::Quote(path.Reader) +
                L",\"decoder\":" + mcpjson::Quote(path.Decoder) +
                L",\"range\":" + mcpjson::Quote(path.AddressRange) +
                L",\"basis\":" + mcpjson::Quote(path.Basis) +
                L",\"virtual_bits\":[" + std::to_wstring(space.VirtualAddressBits);
            if (!path.LegacyOnly)
            {
                result += L"," + std::to_wstring(five.VirtualAddressBits);
            }
            result += L"],\"descriptor_pointer_bytes\":" + std::to_wstring(space.PointerBytes) +
                L",\"decoded_field_bytes\":" + (path.FieldBytes ? std::to_wstring(path.FieldBytes) : L"null") +
                L",\"direct_probe\":" + (path.DirectProbe ? mcpjson::Quote(path.DirectProbe->Id) : L"null") + L"}";
        }
        return result + L"]";
    }
}
