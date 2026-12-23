#pragma once

#include "ApprovedFileRead.h"
#include "ContentHash.h"
#include "McpJson.h"
#include <cstring>
#include <optional>
#include <utility>
#include <vector>

// Compare words in the declared AMD64 triage stack only. No word is dereferenced
// or treated as evidence of execution, even if a debugger return agrees.
struct WheaDriverStack
{
    static constexpr DWORD ByteLimit = 64 * 1024;
    static constexpr size_t RowLimit = 128;
    struct Layout
    {
        DWORD offset = 0, length = 0;
        uint64_t top = 0;
    };
    struct Range { uint64_t base; DWORD size; };
    struct Caller
    {
        size_t index;
        uint64_t priorSp, sp, priorReturn, ip;
        bool mapped;
    };
    struct Trace
    {
        bool available = false, topAgrees = false;
        std::vector<Caller> callers;
    };

    const wchar_t* status = L"text_comparison_unavailable";
    std::wstring details;
    size_t compared = 0, hits = 0, linked = 0;
    bool complete = false;

    static bool TouchesRecord(uint64_t address, uint64_t record, size_t bytes)
    {
        return address < record ? record - address < 8 : address - record < bytes;
    }

    // Test the conventional slot immediately below the caller SP. A stack switch,
    // synthetic frame or other convention can break this relation.
    static const wchar_t* CheckSlot(const Caller& c, bool topAgrees, const Layout& stack,
        const std::vector<uint8_t>& block, uint64_t record, size_t recordBytes, std::optional<DWORD>& offset,
        std::optional<bool>& agrees)
    {
        if (!topAgrees) { return L"stack_top_unconfirmed"; }
        if (!c.mapped) { return L"caller_range_unconfirmed"; }
        if (!c.priorReturn) { return L"previous_return_unavailable"; }
        if (c.priorReturn != c.ip) { return L"previous_return_conflict"; }
        if ((c.priorSp & 7) || (c.sp & 7) || c.sp <= c.priorSp) { return L"invalid_stack_step"; }
        if (c.priorSp < stack.top || c.sp - stack.top > stack.length) { return L"outside_stack_block"; }
        const uint64_t address = c.sp - 8;
        if (TouchesRecord(address, record, recordBytes)) { return L"overlaps_error_record"; }
        offset = static_cast<DWORD>(address - stack.top);
        uint64_t value = 0;
        std::memcpy(&value, block.data() + *offset, sizeof(value));
        agrees = value == c.ip;
        return *agrees ? L"word_matches_return" : L"saved_word_conflict";
    }

    // ranges[k] corresponds to driver_text_matches[k]. Matching ranges are
    // either identical or disjoint, checked against the loaded list by the caller.
    void Compare(HANDLE file, const Layout& stack, DWORD endOffset, DWORD table, DWORD namesEnd,
        std::optional<uint64_t> headerSp, uint64_t record, size_t recordBytes,
        const std::vector<Range>& ranges, const Trace& trace)
    {
        if (ranges.empty()) { status = L"no_driver_text"; return; }
        if (!headerSp) { status = L"stack_context_unavailable"; return; }
        const auto start = stack.top;
        const auto bytes = stack.length;
        const auto offset = stack.offset;
        if (start != *headerSp) { status = L"stack_origin_conflict"; return; }
        if (bytes > ByteLimit) { status = L"stack_byte_limit"; return; }
        if (bytes < 8 || start < 0xffff800000000000ull || (start & 7) || bytes - 1 > UINT64_MAX - start ||
            offset < 0x2080 || offset > endOffset || bytes > endOffset - offset ||
            (offset < namesEnd && offset + bytes > table))
        { status = L"invalid_stack_extent"; return; }
        if (!recordBytes || recordBytes - 1 > UINT64_MAX - record)
        { status = L"invalid_record_extent"; return; }

        std::vector<uint8_t> block(bytes);
        DWORD got = 0;
        if (!approved_file::ReadAt(file, offset, block.data(), bytes, &got) || got != bytes)
        { status = L"stack_bytes_unavailable"; return; }
        const auto digest = ContentHash::Bytes(block);
        if (digest.empty()) { status = L"stack_hash_unavailable"; return; }

        std::wstring checks;
        std::vector<std::pair<DWORD, size_t>> returns;
        size_t checked = 0;
        for (const auto& c : trace.callers)
        {
            std::optional<DWORD> at;
            std::optional<bool> agrees;
            const auto reason = CheckSlot(c, trace.topAgrees, stack, block, record, recordBytes, at, agrees);
            if (agrees.has_value()) { ++checked; }
            if (agrees == true) { returns.emplace_back(*at, c.index); }
            if (!checks.empty()) { checks += L","; }
            checks += L"{\"return_frame_index\":" + std::to_wstring(c.index) +
                L",\"return_slot_status\":" + mcpjson::Quote(reason) +
                L",\"stack_word_offset\":" + (at ? std::to_wstring(*at) : L"null") + L"}";
        }

        std::wstring rows;
        size_t excluded = 0;
        for (DWORD at = 0; at <= bytes - 8; at += 8)
        {
            const uint64_t address = start + at;
            // CPER may itself be captured on this stack. Exclude any touched word.
            if (TouchesRecord(address, record, recordBytes))
            { ++excluded; continue; }
            ++compared;
            uint64_t value = 0;
            std::memcpy(&value, block.data() + at, sizeof(value));
            std::wstring indices;
            bool matched = false;
            for (size_t k = 0; k < ranges.size(); ++k)
            {
                const auto& range = ranges[k];
                if (value < range.base || value - range.base >= range.size) { continue; }
                matched = true;
                if (hits >= RowLimit) { break; }
                if (!indices.empty()) { indices += L","; }
                indices += std::to_wstring(k);
            }
            if (!matched) { continue; }

            std::wstring links;
            for (const auto& [slot, frame] : returns)
            {
                if (slot != at) { continue; }
                if (!links.empty()) { links += L","; }
                links += std::to_wstring(frame);
            }
            if (!links.empty()) { ++linked; }
            if (++hits > RowLimit) { continue; }
            if (!rows.empty()) { rows += L","; }
            rows += L"{\"stack_word_offset\":" + std::to_wstring(at) +
                L",\"driver_text_indices\":[" + indices + L"],\"return_frame_indices\":[" + links + L"]}";
        }
        complete = compared != 0;
        status = complete ? L"compared" : L"no_comparable_stack_words";
        details = L",\"stack_file_offset\":" + std::to_wstring(offset) +
            L",\"stack_byte_count\":" + std::to_wstring(bytes) +
            L",\"stack_block_sha256\":" + mcpjson::Quote(digest) +
            L",\"stack_tail_bytes\":" + std::to_wstring(bytes % 8) +
            L",\"excluded_record_words\":" + std::to_wstring(excluded) +
            L",\"compared_stack_words\":" + std::to_wstring(compared) +
            L",\"matching_stack_words\":" + std::to_wstring(hits) +
            L",\"return_slot_checks\":" + (trace.available ? L"[" + checks + L"]" : L"null") +
            L",\"compared_return_slots\":" + std::to_wstring(checked) +
            L",\"matching_return_slots\":" + std::to_wstring(returns.size()) +
            L",\"driver_return_word_hits\":" + std::to_wstring(linked) +
            L",\"omitted_stack_hits\":" + std::to_wstring(hits > RowLimit ? hits - RowLimit : 0) +
            L",\"driver_stack_hits\":[" + rows + L"]";
    }

    std::wstring Json() const
    {
        return L"{\"status\":" + mcpjson::Quote(status) + L",\"stack_byte_limit\":" + std::to_wstring(ByteLimit) +
            L",\"stack_hit_limit\":" + std::to_wstring(RowLimit) + details +
            L",\"unwind_verified\":false,\"driver_execution_verified\":false}";
    }

    std::wstring Hypothesis() const
    {
        const std::wstring sources = L"[\"/whea_driver/driver_stack_words\",\"/whea_driver/driver_text_matches\","
            L"\"/whea_driver/module_inventory\",\"/header/control_context\",\"/dump_sha256\"]";
        return L"{\"candidate\":\"whea_driver_range_in_saved_stack_words\",\"state\":" +
            mcpjson::Quote(!complete ? L"unresolved" : hits ? L"range_in_stored_words" : L"no_match_in_compared_words") +
            L",\"support\":" + (hits ? sources : L"[]") +
            L",\"contrary\":" + (complete && !hits ? sources : L"[]") +
            L",\"missing\":[" + (complete ? std::wstring() : mcpjson::Quote(L"/whea_driver/driver_stack_words/status") + L",") +
            L"\"/assessment/unwind_quality\",\"/whea_driver/driver_stack_words/driver_execution_verified\"],"
            L"\"next\":\"compare_saved_word_offsets_with_a_symbolized_unwind\"}";
    }
};
