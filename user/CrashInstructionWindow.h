#pragma once

#include "ApprovedFileRead.h"
#include "ContentHash.h"
#include "CrashFaultSite.h"
#include "McpJson.h"
#include <DbgEng.h>
#include <wrl/client.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <utility>
#include <vector>

// A bounded comparison of two readings of one AMD64 small dump. The caller
// selects a confirmed address. No image is opened and no bytes are decoded.
struct CrashInstructionWindow
{
    using Header = std::array<DWORD, 32>;
    using Extent = std::pair<uint64_t, uint32_t>;
    static constexpr DWORD Width = 16, MaxBlocks = 1024, MaxSlices = 32;

    const wchar_t* status = L"location_unavailable";
    const wchar_t* evidence = nullptr;
    DWORD length = 0, covered = 0, copies = 0;
    std::wstring directory, slices, savedDigest, reader;
    bool matched = false, conflict = false;

    static bool Intersects(uint64_t a, uint64_t n, uint64_t b, uint64_t m)
    {
        return n && m && (a <= b ? b - a < n : a - b < m);
    }

    static std::wstring Result(HRESULT hr)
    {
        wchar_t value[16]{};
        swprintf_s(value, L"0x%lx", static_cast<ULONG>(hr));
        return mcpjson::Quote(value);
    }

    void Compare(IDebugClient4& client, uint64_t ip, const std::vector<uint8_t>& stored)
    {
        Microsoft::WRL::ComPtr<IDebugDataSpaces> spaces;
        const auto query = client.QueryInterface(IID_PPV_ARGS(spaces.GetAddressOf()));
        reader = L",\"window_interface_hr\":" + Result(query);
        if (query != S_OK) { status = L"reader_unavailable"; return; }
        std::vector<uint8_t> bytes(length);
        ULONG got = 0;
        const auto hr = spaces->ReadVirtual(ip, bytes.data(), length, &got);
        reader += L",\"window_read_hr\":" + Result(hr) + L",\"window_bytes_read\":" + std::to_wstring(got);
        if (hr != S_OK || got != length) { status = L"debugger_read_incomplete"; return; }
        const auto digest = ContentHash::Bytes(bytes);
        if (digest.empty()) { status = L"window_hash_unavailable"; return; }
        reader += L",\"debugger_window_sha256\":" + mcpjson::Quote(digest);
        matched = stored == bytes;
        conflict = !matched;
        status = matched ? L"matched" : L"debugger_byte_conflict";
    }

    void Read(IDebugClient4& client, HANDLE file, const Header& h, const std::vector<Extent>& modules,
        uint64_t ip, const crash_site::Matches& location, const wchar_t* pointer)
    {
        if (ip < 0xffff800000000000ull || location.count != 1 ||
            ip < location.base || ip - location.base >= location.size) { return; }
        evidence = pointer;
        length = (std::min)(Width, static_cast<DWORD>(location.size - (ip - location.base)));
        for (const auto& [base, size] : modules)
        {
            if (base == location.base && size == location.size) { continue; }
            if (Intersects(ip, length, base, size)) { status = L"ambiguous_window_range"; return; }
        }

        // The triage reader already bounded the module table and checked the trailer.
        const DWORD end = h[2], table = h[30], count = h[31];
        directory = L",\"window_table_offset\":" + std::to_wstring(table) +
            L",\"window_block_count\":" + std::to_wstring(count);
        if (!count && !table) { status = L"no_block_directory"; return; }
        if (count > MaxBlocks) { status = L"block_limit"; return; }
        constexpr DWORD stride = 16;
        if (!count || table < 0x2080 || table > end || count > (end - table) / stride ||
            h[14] < h[12] + h[13] * 0x90 || h[14] > table || !h[15] || h[15] > table - h[14] ||
            h[10] > table || h[11] > table - h[10] || h[28] > table || h[29] > table - h[28] ||
            h[24] || h[25] || h[26] || h[27])
        { status = L"invalid_block_directory"; return; }
        uint64_t top = 0;
        std::memcpy(&top, h.data() + 18, sizeof(top));
        if (Intersects(ip, length, top, h[11])) { status = L"stack_alias"; return; }

        std::vector<uint8_t> entries(count * stride);
        DWORD got = 0;
        if (!approved_file::ReadAt(file, table, entries.data(), count * stride, &got) || got != count * stride)
        { status = L"directory_read_incomplete"; return; }

        struct Slice { DWORD index, offset, at, size; };
        std::vector<Slice> parts;
        std::vector<std::pair<DWORD, DWORD>> spans;
        for (DWORD i = 0; i < count; ++i)
        {
            const auto row = entries.data() + i * stride;
            uint64_t address = 0;
            DWORD start = 0, size = 0;
            std::memcpy(&address, row, sizeof(address));
            std::memcpy(&start, row + 8, sizeof(start));
            std::memcpy(&size, row + 12, sizeof(size));
            if (!size || size - 1 > UINT64_MAX - address ||
                start < table + count * stride || start > end || size > end - start)
            { status = L"invalid_block_extent"; return; }
            spans.emplace_back(start, start + size);
            if (!Intersects(ip, length, address, size)) { continue; }
            if (parts.size() == MaxSlices) { status = L"slice_limit"; return; }
            const auto first = (std::max)(address, ip);
            const auto skip = static_cast<DWORD>(first - address);
            const auto at = static_cast<DWORD>(first - ip);
            parts.push_back({i, start + skip, at, (std::min)(size - skip, length - at)});
        }
        std::sort(spans.begin(), spans.end());
        for (size_t i = 1; i < spans.size(); ++i)
        {
            if (spans[i].first < spans[i-1].second) { status = L"aliased_block_storage"; return; }
        }
        if (parts.empty()) { status = L"window_not_saved"; return; }

        std::array<bool, Width> present{};
        std::vector<uint8_t> stored(length);
        for (const auto& s : parts)
        {
            std::vector<uint8_t> bytes(s.size);
            if (!approved_file::ReadAt(file, s.offset, bytes.data(), s.size, &got) || got != s.size)
            { status = L"slice_read_incomplete"; return; }
            const auto digest = ContentHash::Bytes(bytes);
            if (digest.empty()) { status = L"window_hash_unavailable"; return; }
            if (!slices.empty()) { slices += L","; }
            slices += L"{\"window_block_index\":" + std::to_wstring(s.index) +
                L",\"window_file_offset\":" + std::to_wstring(s.offset) +
                L",\"window_slice_start\":" + std::to_wstring(s.at) +
                L",\"window_slice_size\":" + std::to_wstring(s.size) +
                L",\"window_slice_sha256\":" + mcpjson::Quote(digest) + L"}";
            if (s.size == length) { ++copies; }
            for (DWORD j = 0; j < s.size; ++j)
            {
                const auto at = s.at + j;
                if (present[at]) { if (stored[at] != bytes[j]) { conflict = true; } }
                else { stored[at] = bytes[j]; present[at] = true; ++covered; }
            }
        }
        if (conflict) { status = L"conflicting_saved_bytes"; return; }
        if (covered != length) { status = L"incomplete_saved_bytes"; return; }
        savedDigest = ContentHash::Bytes(stored);
        if (savedDigest.empty()) { status = L"window_hash_unavailable"; return; }
        Compare(client, ip, stored);
    }

    std::wstring Json(const wchar_t* role) const
    {
        using mcpjson::Quote;
        return L"{\"status\":" + Quote(status) + L",\"instruction_window_role\":" + Quote(role) +
            L",\"window_ip_evidence\":" + (evidence ? Quote(evidence) : L"null") +
            L",\"window_requested_bytes\":" + std::to_wstring(length) +
            L",\"window_covered_bytes\":" + std::to_wstring(covered) + directory +
            L",\"window_full_copies\":" + std::to_wstring(copies) +
            L",\"instruction_slices\":[" + slices + L"],\"saved_window_sha256\":" +
            (savedDigest.empty() ? L"null" : Quote(savedDigest)) + reader +
            L",\"code_bytes_verified\":false,\"instruction_execution_verified\":false}";
    }

    std::wstring Hypothesis() const
    {
        using mcpjson::Quote;
        const std::wstring facts = evidence ? L"[\"/dump_sha256\",\"/instruction_window\"," + Quote(evidence) + L"]" : L"[]";
        return L"{\"candidate\":\"reported_ip_bytes_in_saved_blocks\",\"state\":" +
            Quote(matched ? L"two_readings_agree" : conflict ? L"byte_conflict" : L"unresolved") +
            L",\"support\":" + (matched ? facts : L"[]") + L",\"contrary\":" + (conflict ? facts : L"[]") +
            L",\"missing\":[" + (matched ? std::wstring() : Quote(L"/instruction_window/status") + L",") +
            L"\"/instruction_window/code_bytes_verified\",\"/instruction_window/instruction_execution_verified\"],"
            L"\"next\":\"compare_with_a_separately_authenticated_image\"}";
    }
};
