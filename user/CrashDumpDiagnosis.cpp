#include "CrashDumpDiagnosis.h"
#include "CrashExceptionContext.h"
#include "CrashFaultSite.h"
#include "CrashInstructionWindow.h"
#include "WheaRecord.h"
#include "WheaDriverStack.h"
#include "WheaEvent.h"
#include "WerReports.h"
#include "RebootEvent.h"
#include "SourceCapabilities.h"
#include "ArtifactOutput.h"
#include "ReferenceArtifact.h"
#include "SavedEtlInput.h"

#include <DbgEng.h>
#include <DbgHelp.h>
#include <mindumpdef.h>
#include <wrl/client.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <map>
#include <cwchar>
#include <optional>
#include <utility>

namespace
{
    using Microsoft::WRL::ComPtr;
    using mcpjson::Quote;
    constexpr uint64_t MaxDumpBytes = 16ull << 30;
    constexpr ULONG MaxFrames = 32;
    constexpr ULONG KnownDumpBits = 0x3ffu;
    std::wstring Prefix(unsigned version)
    {
        return L"{\"schema\":\"kn.crash_diagnosis.v" + std::to_wstring(version) + L"\",\"status\":";
    }

    std::wstring Hex(uint64_t value)
    {
        wchar_t buffer[24]{};
        swprintf_s(buffer, L"0x%llx", static_cast<unsigned long long>(value));
        return Quote(buffer);
    }

    const wchar_t* Bool(bool value) { return value ? L"true" : L"false"; }

    struct Engine
    {
        std::wstring calls, type = L"null", execution = L"null", selected = L"null", frames = L"null";
        std::optional<SavedCrashStop> stop;
        std::optional<bool> sameContext;
        std::optional<bool> inputOpened, sessionEnded;
        bool kernelDump = false;
        bool initialStop = false;
        bool atLimit = false;
        bool topInModule = false;
        std::array<crash_site::Matches, MaxFrames> frameLookups{};
        std::optional<bool> topMatches;
        std::optional<uint64_t> selectedIp, selectedSp;
        std::vector<uint64_t> frameIps, frameSps, frameReturns;
        CrashInstructionWindow window;

        bool Call(const wchar_t* name, HRESULT hr)
        {
            if (!calls.empty()) { calls += L","; }
            calls += Quote(name) + L":" + Hex(static_cast<ULONG>(hr));
            return hr == S_OK;
        }
    };

    std::wstring EngineVersion()
    {
        const auto dll = GetModuleHandleW(L"dbgeng.dll");
        const auto resource = dll ? FindResourceW(dll, MAKEINTRESOURCEW(VS_VERSION_INFO), RT_VERSION) : nullptr;
        const auto loaded = resource ? LoadResource(dll, resource) : nullptr;
        const auto bytes = loaded ? LockResource(loaded) : nullptr;
        VS_FIXEDFILEINFO* info = nullptr;
        UINT size = 0;
        if (!bytes || !VerQueryValueW(bytes, L"\\", reinterpret_cast<void**>(&info), &size) ||
            size < sizeof(*info) || info->dwSignature != VS_FFI_SIGNATURE) { return L"null"; }
        return Quote(std::to_wstring(HIWORD(info->dwFileVersionMS)) + L"." + std::to_wstring(LOWORD(info->dwFileVersionMS)) +
            L"." + std::to_wstring(HIWORD(info->dwFileVersionLS)) + L"." + std::to_wstring(LOWORD(info->dwFileVersionLS)));
    }

    std::wstring Module(IDebugSymbols3& symbols, ULONG64 ip, bool& contained,
        const crash_site::Matches* expected = nullptr, crash_site::Matches* observed = nullptr)
    {
        ULONG index = 0;
        ULONG64 base = 0;
        const HRESULT lookup = symbols.GetModuleByOffset(ip, 0, &index, &base);
        std::wstring result = L"{\"lookup_hr\":" + Hex(static_cast<ULONG>(lookup));
        if (lookup != S_OK) { return result + L",\"range\":null}"; }
        DEBUG_MODULE_PARAMETERS m{};
        const HRESULT query = symbols.GetModuleParameters(1, &base, 0, &m);
        result += L",\"parameters_hr\":" + Hex(static_cast<ULONG>(query));
        contained = query == S_OK && m.Base == base && !(m.Flags & DEBUG_MODULE_UNLOADED) &&
            ip >= base && ip - base < m.Size && (!expected || expected->Confirms(index, base, m.Size));
        if (!contained) { return result + L",\"range\":null}"; }
        if (observed) { observed->Observe(index, base, m.Size, ip); }
        wchar_t name[260]{};
        ULONG used = 0;
        const HRESULT named = symbols.GetModuleNameStringWide(DEBUG_MODNAME_MODULE, index, base, name,
            static_cast<ULONG>(std::size(name)), &used);
        const bool fullName = named == S_OK && used && used <= std::size(name) && name[used - 1] == L'\0';
        return result + L",\"name_hr\":" + Hex(static_cast<ULONG>(named)) + L",\"range\":{\"index\":" +
            std::to_wstring(index) + L",\"base\":" + Hex(base) + L",\"size\":" + std::to_wstring(m.Size) +
            L",\"name\":" + (fullName ? Quote(std::wstring(name, used - 1)) : L"null") + L"}}";
    }

    void ReadStack(IDebugControl& control, IDebugSymbols3& symbols, const CONTEXT& header, Engine& e)
    {
        std::array<DEBUG_STACK_FRAME, MaxFrames> frames{};
        ULONG used = 0;
        if (!e.Call(L"stack", control.GetStackTrace(0, 0, 0, frames.data(), MaxFrames, &used)) || used > MaxFrames) { return; }
        e.atLimit = used == MaxFrames;
        e.frames = L"[";
        for (ULONG i = 0; i < used; ++i)
        {
            const auto& f = frames[i];
            e.frameIps.push_back(f.InstructionOffset);
            e.frameSps.push_back(f.StackOffset);
            e.frameReturns.push_back(f.ReturnOffset);
            bool contained = false;
            auto module = Module(symbols, f.InstructionOffset, contained, nullptr, &e.frameLookups[i]);
            if (i == 0)
            {
                e.topInModule = contained;
                if ((header.ContextFlags & 0x00ff0001u) == CONTEXT_CONTROL && header.Rip && header.Rsp &&
                    f.InstructionOffset && f.StackOffset)
                { e.topMatches = f.InstructionOffset == header.Rip && f.StackOffset == header.Rsp; }
            }
            if (i) { e.frames += L","; }
            e.frames += L"{\"ip\":" + Hex(f.InstructionOffset) + L",\"sp\":" + Hex(f.StackOffset) +
                L",\"return\":" + Hex(f.ReturnOffset) + L",\"virtual\":" + Bool(f.Virtual != FALSE) +
                L",\"module\":" + module + L"}";
        }
        e.frames += L"]";
    }

    // Only the bounded AMD64 small-dump layout exercised by the fixture is supported here.
    // DbgEng may coalesce repeated bases or omit entries before GetNumberModules.
    struct TriageDirectory
    {
        using Extent = CrashInstructionWindow::Extent;
        CrashInstructionWindow::Header fields{};
        static constexpr DWORD Stride = 0x90;
        const wchar_t* status = L"unrecognized_directory";
        DWORD offset = 0, count = 0;
        std::vector<Extent> entries;
        DWORD nameStart = 0, nameLength = 0, endOffset = 0;
        std::vector<DWORD> nameOffsets;
        WheaDriverStack::Layout stack;

        void Read(HANDLE file, uint64_t bytes)
        {
            DWORD got = 0;
            if (!approved_file::ReadAt(file, 0x2000, fields.data(), sizeof(fields), &got) || got != sizeof(fields))
            { return; }
            const DWORD size = fields[1], end = fields[2];
            endOffset = end;
            nameStart = fields[14];
            nameLength = fields[15];
            stack.offset = fields[10];
            stack.length = fields[11];
            std::memcpy(&stack.top, fields.data() + 18, sizeof(stack.top));
            offset = fields[12];
            count = fields[13];
            if (size > bytes || end > size || size-end < 4 || offset < 0x2050 || offset > end ||
                count == 0 || count > crash_site::MaxLoaded || count > (end-offset)/Stride) { return; }
            std::array<char, 4> signature{};
            if (!approved_file::ReadAt(file, end, signature.data(), 4, &got) || got != 4 ||
                std::memcmp(signature.data(), "TRGD", 4) != 0) { return; }
            const DWORD length = count * Stride;
            std::vector<unsigned char> raw(length);
            if (!approved_file::ReadAt(file, offset, raw.data(), length, &got) || got != length) { return; }
            for (DWORD i = 0; i < count; ++i)
            {
                const auto entry = raw.data() + i*Stride;
                uint64_t base = 0;
                uint32_t span = 0;
                std::memcpy(&base, entry + 0x38, sizeof(base));
                std::memcpy(&span, entry + 0x48, sizeof(span));
                DWORD name = 0;
                std::memcpy(&name, entry, sizeof(name));
                nameOffsets.push_back(name);
                entries.emplace_back(base, span);
            }
            status = L"debugger_ranges_unavailable";
        }

        bool Compare(const std::vector<DEBUG_MODULE_PARAMETERS>& modules)
        {
            if (entries.empty()) { return false; }
            if (entries.size() != modules.size()) { status = L"loaded_count_mismatch"; return false; }
            auto raw = entries;
            std::vector<Extent> indexed;
            for (const auto& m : modules) { indexed.emplace_back(m.Base, m.Size); }
            std::sort(raw.begin(), raw.end());
            std::sort(indexed.begin(), indexed.end());
            if (raw != indexed) { status = L"loaded_ranges_mismatch"; return false; }
            status = L"matched";
            return true;
        }

        std::wstring OffsetOf(const crash_site::Matches& m) const
        {
            const auto it = std::find(entries.begin(), entries.end(), Extent{m.base, m.size});
            return it == entries.end() ? L"null" : std::to_wstring(offset + (it - entries.begin()) * Stride);
        }

        std::wstring Json() const
        {
            return L"{\"status\":" + Quote(status) + L",\"table_offset\":" + std::to_wstring(offset) +
                L",\"declared_entries\":" + std::to_wstring(count) + L",\"entry_stride\":" + std::to_wstring(Stride) + L"}";
        }
    };

    struct FaultSite
    {
        std::optional<TriageDirectory> directory;
        bool exception = false;
        std::optional<bool> topConfirmed;
        crash_site::Matches instructionRange{};
        uint64_t instructionIp = 0;
        const wchar_t* status = L"stop_data_unavailable";
        bool complete = false;
        std::wstring details = L"null";
        std::wstring context = L"unresolved", support = L"[]", contrary = L"[]";

        std::wstring Json() const
        {
            return L"{\"status\":" + Quote(status) + L",\"complete\":" + Bool(complete) +
                L",\"details\":" + details + L",\"code_bytes_verified\":false,\"allocation_history\":null,"
                L"\"first_writer\":null}";
        }

        std::wstring Hypothesis() const
        {
            return L"{\"candidate\":" + Quote(exception ? L"exception_context_at_reported_instruction" :
                L"saved_context_at_reported_instruction") + L",\"state\":" + Quote(context) +
                L",\"support\":" + support + L",\"contrary\":" + contrary +
                L",\"next\":" + Quote(exception && complete ? L"verify_unwind_metadata_and_instruction_bytes" :
                    L"compare_the_original_fault_context_and_verify_instruction_bytes") + L"}";
        }
    };

    struct FaultAddress
    {
        uint64_t address;
        unsigned parameter;
        crash_site::Matches matches{};
        bool located = false;

        std::wstring Json(IDebugSymbols3& symbols, bool listed, const std::optional<TriageDirectory>& directory)
        {
            const bool known = address != 0 || parameter == 1;
            std::wstring query = L"null";
            const wchar_t* state = L"missing_instruction";
            if (known)
            {
                if (!listed) { state = L"ranges_unavailable"; }
                else if (!matches.count) { state = L"outside_reported_ranges"; }
                else if (matches.count > 1) { state = L"ambiguous_ranges"; }
                else
                {
                    query = Module(symbols, address, located, &matches);
                    state = located ? L"located" : L"range_unconfirmed";
                }
            }
            return L"{\"stop_parameter\":" + (parameter ? std::to_wstring(parameter) : L"null") +
                L",\"address\":" + (known ? Hex(address) : L"null") +
                L",\"range_state\":" + Quote(state) +
                L",\"matching_loaded_ranges\":" + (known && listed ? std::to_wstring(matches.count) : L"null") +
                L",\"triage_entry_offset\":" + (located && directory ? directory->OffsetOf(matches) : L"null") +
                L",\"module_offset\":" + (located ? Hex(address - matches.base) : L"null") +
                L",\"module_query\":" + query + L"}";
        }
    };

    struct ReportedModules
    {
        ULONG loaded = 0, unloaded = 0;
        bool counted = false, listed = false;
        std::vector<DEBUG_MODULE_PARAMETERS> all;

        ReportedModules(IDebugSymbols3& symbols, Engine& e, FaultSite& out)
        {
            counted = e.Call(L"module_counts", symbols.GetNumberModules(&loaded, &unloaded));
            if (!counted || !loaded || loaded > crash_site::MaxLoaded) { return; }
            all.resize(loaded);
            if (!e.Call(L"loaded_ranges", symbols.GetModuleParameters(loaded, nullptr, 0, all.data())) ||
                (out.directory && !out.directory->Compare(all))) { return; }
            crash_site::Matches top;
            for (ULONG i = 0; i < loaded; ++i)
            {
                const auto& m = all[i];
                if ((m.Flags & DEBUG_MODULE_UNLOADED) ||
                    !top.Observe(i, m.Base, m.Size, e.frameIps.empty() ? 0 : e.frameIps.front())) { return; }
            }
            listed = true;
            if (e.topInModule)
            {
                const auto& lookup = e.frameLookups.front();
                out.topConfirmed = lookup.count == 1 && top.Confirms(lookup.index, lookup.base, lookup.size);
            }
        }

        std::wstring Locate(IDebugSymbols3& symbols, const FaultSite& out, FaultAddress& address) const
        {
            for (ULONG i = 0; listed && i < loaded; ++i)
            {
                address.matches.Observe(i, all[i].Base, all[i].Size, address.address);
            }
            return address.Json(symbols, listed, out.directory);
        }

        std::wstring Fields(const FaultSite& out) const
        {
            return L",\"loaded_count\":" + (counted ? std::to_wstring(loaded) : L"null") +
                L",\"triage_directory\":" + (out.directory ? out.directory->Json() : L"null") +
                L",\"top_range_confirmed\":" + (out.topConfirmed ? Bool(*out.topConfirmed) : L"null") +
                L",\"unloaded_count\":" + (counted ? std::to_wstring(unloaded) : L"null") +
                L",\"loaded_limit\":" + std::to_wstring(crash_site::MaxLoaded) + L",\"loaded_list_complete\":" + Bool(listed);
        }
    };

    // Exclusive saved-byte comparison. A name inside an opaque body is not a
    // decoded driver field, an execution observation or a cause of the stop.
    struct DriverObservation
    {
        static constexpr size_t Limit = 64;
        struct Image
        {
            ULONG index;
            DWORD entry, name;
            uint64_t base;
            DWORD size;
            std::wstring leaf;
        };
        std::map<std::wstring, std::vector<Image>> byStem;
        ULONG attributes = 0, dumpType = 0;
        uint64_t fileBytes = 0;
        WheaRecord record;
        const wchar_t* status = L"stop_tuple_unavailable";
        std::wstring directory = L"null", matches;
        std::optional<bool> topConfirmed;
        std::vector<ULONG> matchIndices;
        WheaDriverStack stackWords;
        std::optional<uint64_t> headerSp;
        std::wstring frameComparison = L"null";
        const wchar_t* frameState = L"unresolved";
        size_t overlaps = 0;
        bool allFramesConfirmed = false;
        size_t compared = 0, candidates = 0, hits = 0;
        bool complete = false, hasNvmeName = false;

        DriverObservation() { record.status = L"not_attempted"; }

        static std::wstring Lower(std::wstring value)
        {
            for (auto& c : value) { if (c >= L'A' && c <= L'Z') { c = static_cast<wchar_t>(c + 32); } }
            return value;
        }

        static bool Eligible(const std::wstring& stem)
        {
            return stem.size() >= 4 && stem.size() <= 64 &&
                stem.find_first_not_of(L"abcdefghijklmnopqrstuvwxyz0123456789_-") == std::wstring::npos;
        }

        bool Index(HANDLE file, IDebugSymbols3& symbols, const FaultSite& inventory, const ReportedModules& loaded)
        {
            const auto& raw = *inventory.directory;
            topConfirmed = inventory.topConfirmed;
            directory = L"{" + loaded.Fields(inventory).substr(1) + L"}";
            if (!loaded.listed) { status = L"incomplete_module_list"; return false; }

            status = L"invalid_name_table";
            if (raw.nameStart < raw.offset + raw.count * TriageDirectory::Stride ||
                raw.nameStart > raw.endOffset || raw.nameLength > raw.endOffset - raw.nameStart ||
                !raw.nameLength || raw.nameLength > (4u << 20)) { return false; }
            std::vector<uint8_t> table(raw.nameLength);
            DWORD got = 0;
            if (!approved_file::ReadAt(file, raw.nameStart, table.data(), raw.nameLength, &got) ||
                got != raw.nameLength) { return false; }

            using Extent = TriageDirectory::Extent;
            std::map<Extent, ULONG> indices;
            for (ULONG i = 0; i < loaded.loaded; ++i)
            {
                const auto& m = loaded.all[i];
                if (!indices.emplace(Extent{m.Base, m.Size}, i).second)
                { status = L"ambiguous_module_range"; return false; }
            }
            // Identical inventories can contain the same ambiguous address.
            // Compare distances so an extent ending at UINT64_MAX cannot wrap.
            Extent prior{};
            for (const auto& indexed : indices)
            {
                const auto& range = indexed.first;
                if (range.first - prior.first < prior.second)
                { status = L"ambiguous_module_range"; return false; }
                prior = range;
            }
            for (DWORD i = 0; i < raw.count; ++i)
            {
                const auto pos = raw.nameOffsets[i];
                if (pos < raw.nameStart || pos - raw.nameStart > raw.nameLength) { return false; }
                const auto at = pos - raw.nameStart;
                const auto available = raw.nameLength - at;
                DWORD chars = 0;
                if ((at & 1) || available < sizeof(chars)) { return false; }
                std::memcpy(&chars, table.data() + at, sizeof(chars));
                if (!chars || chars > 1024 || chars > (available - sizeof(chars)) / sizeof(wchar_t)) { return false; }
                std::wstring path(chars, L'\0');
                std::memcpy(path.data(), table.data() + at + sizeof(chars), chars * sizeof(wchar_t));
                if (path.find(L'\0') != std::wstring::npos) { return false; }
                const auto leaf = path.substr(path.find_last_of(L"\\/") + 1);
                const auto key = Lower(leaf);
                if (key.size() <= 4 || key.compare(key.size() - 4, 4, L".sys") != 0) { continue; }
                const auto stem = key.substr(0, key.size() - 4);
                if (!Eligible(stem)) { continue; }
                const auto& range = raw.entries[i];
                const auto index = indices.at(range);
                wchar_t name[1025]{};
                ULONG used = 0;
                const auto hr = symbols.GetModuleNameStringWide(DEBUG_MODNAME_IMAGE, index, range.first,
                    name, static_cast<ULONG>(std::size(name)), &used);
                if (hr != S_OK || !used || used > std::size(name) || name[used - 1] || std::wcslen(name) != used - 1)
                { status = L"image_name_unavailable"; return false; }
                const std::wstring reported(name);
                if (Lower(reported.substr(reported.find_last_of(L"\\/") + 1)) != key)
                { status = L"image_name_mismatch"; return false; }
                byStem[stem].push_back({index, raw.offset + i * TriageDirectory::Stride, pos, range.first, range.second, leaf});
                ++candidates;
            }
            if (!candidates) { status = L"no_eligible_driver_names"; return false; }
            return true;
        }

        bool Match(const WheaDriverPayload::Section& section, size_t at, size_t width, const std::wstring& text)
        {
            const auto key = Lower(text);
            if (!Eligible(key)) { return true; }
            const auto it = byStem.find(key);
            if (it == byStem.end()) { return true; }
            if (it->second.size() != 1) { status = L"ambiguous_driver_name"; return false; }
            if (hits == Limit) { status = L"match_limit_exceeded"; return false; }
            const auto& image = it->second.front();
            if (key == L"stornvme") { hasNvmeName = true; }
            matchIndices.push_back(image.index);
            if (hits++) { matches += L","; }
            matches += L"{\"opaque_section_index\":" + std::to_wstring(section.index) +
                L",\"section_byte_offset\":" + std::to_wstring(at) +
                L",\"record_byte_offset\":" + std::to_wstring(section.offset + at) +
                L",\"text_bytes\":" + std::to_wstring(text.size() * width) +
                L",\"encoding\":" + Quote(width == 1 ? L"ascii_prefix" : L"utf16le_zero_terminated") +
                L",\"driver_stem_text\":" + Quote(text) + L",\"image_leaf\":" + Quote(image.leaf) +
                L",\"triage_entry_offset\":" + std::to_wstring(image.entry) +
                L",\"triage_name_offset\":" + std::to_wstring(image.name) +
                L",\"loaded_index\":" + std::to_wstring(image.index) +
                L",\"base\":" + Hex(image.base) + L",\"size\":" + std::to_wstring(image.size) + L"}";
            return true;
        }

        bool Compare(const WheaDriverPayload& payload)
        {
            for (const auto& s : payload.opaque)
            {
                const auto* bytes = payload.bytes.data() + s.offset;
                // Whole printable ASCII prefix only. Never cut a token down to a matching substring.
                size_t n = 0;
                while (n < s.length && bytes[n] >= 32 && bytes[n] <= 126) { ++n; }
                if (n >= 4 && n <= 64 && (n == s.length || bytes[n] < 32) &&
                    !Match(s, 0, 1, std::wstring(bytes, bytes + n))) { return false; }
                // Maximal runs of printable ASCII code units, aligned to the section.
                // Only a complete zero code unit can terminate a candidate.
                size_t start = 0;
                for (size_t i = 0; i + 1 < s.length; i += 2)
                {
                    const unsigned c = bytes[i] | (unsigned(bytes[i + 1]) << 8);
                    if (c >= 32 && c <= 126) { continue; }
                    if (!c && i - start >= 8 && i - start <= 128)
                    {
                        std::wstring text;
                        for (size_t j = start; j < i; j += 2) { text.push_back(bytes[j]); }
                        if (!Match(s, start, 2, text)) { return false; }
                    }
                    start = i + 2;
                }
                ++compared;
            }
            return true;
        }

        // Count a returned frame once, even when several section strings name the same image.
        // DbgEng's module label is not a key. Require agreement with the disjoint saved ranges.
        void CompareFrames(const Engine& e, const ReportedModules& loaded,
            WheaDriverStack::Trace& trace)
        {
            std::wstring rows;
            size_t confirmed = 0;
            for (size_t i = 0; i < e.frameIps.size(); ++i)
            {
                crash_site::Matches saved;
                for (ULONG j = 0; j < loaded.loaded; ++j)
                {
                    const auto& m = loaded.all[j];
                    saved.Observe(j, m.Base, m.Size, e.frameIps[i]);
                }
                const auto& lookup = e.frameLookups[i];
                const bool agreed = lookup.count == 1 && saved.Confirms(lookup.index, lookup.base, lookup.size);
                const auto range = agreed ? L"confirmed" : !saved.count ? L"outside_inventory" :
                    !lookup.count ? L"lookup_unavailable" : L"lookup_conflict";
                if (i)
                {
                    trace.callers.push_back({i, e.frameSps[i - 1], e.frameSps[i], e.frameReturns[i - 1],
                        e.frameIps[i], agreed});
                }
                std::wstring indices;
                if (agreed)
                {
                    ++confirmed;
                    for (size_t k = 0; k < matchIndices.size(); ++k)
                    {
                        if (matchIndices[k] != saved.index) { continue; }
                        if (!indices.empty()) { indices += L","; }
                        indices += std::to_wstring(k);
                    }
                    if (!indices.empty()) { ++overlaps; }
                }
                if (i) { rows += L","; }
                rows += L"{\"frame_index\":" + std::to_wstring(i) + L",\"frame_range_status\":" + Quote(range) +
                    L",\"driver_text_indices\":" + (agreed ? L"[" + indices + L"]" : L"null") + L"}";
            }
            const bool available = e.frames != L"null";
            trace.available = available;
            trace.topAgrees = e.topMatches == true && e.sameContext != false;
            const auto statusText = !available ? L"stack_unavailable" : e.frameIps.empty() ? L"no_frames" :
                e.atLimit || confirmed != e.frameIps.size() ? L"partial" : L"compared";
            allFramesConfirmed = !e.frameIps.empty() && !e.atLimit && confirmed == e.frameIps.size();
            if (overlaps) { frameState = L"same_range_observed"; }
            else if (hits && allFramesConfirmed) { frameState = L"no_overlap_in_returned_frames"; }
            frameComparison = L"{\"status\":" + Quote(statusText) +
                L",\"confirmed_frame_count\":" + std::to_wstring(confirmed) +
                L",\"overlap_frame_count\":" + std::to_wstring(overlaps) +
                L",\"driver_frame_rows\":" + (available ? L"[" + rows + L"]" : L"null") + L"}";
        }

        void Read(IDebugClient4& client, IDebugSymbols3& symbols, Engine& e, HANDLE file,
            const SavedCrashStop& stop, ULONG qualifier)
        {
            if (!(*e.stop == stop)) { status = L"conflicting_stop_data"; return; }
            if (!e.initialStop) { status = L"initial_stop_unavailable"; return; }
            if (stop.code != 0x124 || stop.args[0] != 0x10) { status = L"different_stop_source"; return; }
            if (dumpType != DUMP_TYPE_TRIAGE || qualifier != DEBUG_KERNEL_SMALL_DUMP)
            { status = L"unsupported_dump_type"; return; }
            // The SDK reserves the high bits. Only inspect bytes if the defined
            // bits indicate kernel triage alone, or an ordinary zero attribute word.
            if (attributes && (attributes & KnownDumpBits) != 0x8u) { status = L"unsupported_dump_attributes"; return; }
            WheaDriverPayload payload;
            InspectStopWheaRecord(client, stop.args[0], stop.args[1], stop.args[2], stop.args[3], record, &payload);
            if (record.status != L"linked") { status = L"record_unavailable"; return; }
            if (!payload.driverFlag) { status = L"driver_flag_missing"; return; }
            if (!payload.qualified) { status = L"other_record_qualifiers"; return; }
            if (payload.opaque.empty()) { status = L"no_opaque_sections"; return; }
            FaultSite inventory;
            inventory.directory.emplace().Read(file, fileBytes);
            const ReportedModules loaded(symbols, e, inventory);
            if (!Index(file, symbols, inventory, loaded) || !Compare(payload)) { return; }
            WheaDriverStack::Trace trace;
            CompareFrames(e, loaded, trace);
            std::vector<WheaDriverStack::Range> ranges;
            for (const auto index : matchIndices)
            {
                const auto& m = loaded.all[index];
                ranges.push_back({m.Base, m.Size});
            }
            const auto& raw = *inventory.directory;
            stackWords.Compare(file, raw.stack, raw.endOffset, raw.offset, raw.nameStart + raw.nameLength,
                headerSp, stop.args[1], payload.bytes.size(), ranges, trace);
            if (trace.topAgrees && topConfirmed == true && !e.frameIps.empty())
            {
                e.window.Read(client, file, raw.fields, raw.entries, e.frameIps.front(), e.frameLookups.front(),
                    L"/header/control_context/ip");
            }
            complete = true;
            status = L"compared";
        }

        std::wstring Json() const
        {
            return L"{\"status\":" + Quote(status) + L",\"unknown_attribute_bits\":" + Hex(attributes & ~KnownDumpBits) +
                L",\"driver_comparison_scope\":\"stored_bytes_only\",\"whea_driver_record\":" + record.Json() + L",\"module_inventory\":" + directory +
                L",\"eligible_driver_count\":" + (complete ? std::to_wstring(candidates) : L"null") +
                L",\"opaque_sections_compared\":" + std::to_wstring(compared) +
                L",\"match_limit\":" + std::to_wstring(Limit) +
                L",\"driver_text_matches\":" + (complete ? L"[" + matches + L"]" : L"null") +
                L",\"driver_frame_comparison\":" + frameComparison +
                L",\"driver_stack_words\":" + stackWords.Json() +
                L",\"section_format_decoded\":false,\"reporting_driver_verified\":false}";
        }

        std::wstring FrameHypothesis() const
        {
            const std::wstring evidence = L"[\"/whea_driver/driver_text_matches\",\"/whea_driver/module_inventory\","
                L"\"/dbgeng/frames\",\"/whea_driver/driver_frame_comparison\"]";
            return L"{\"candidate\":\"whea_driver_range_in_returned_frames\",\"state\":" + Quote(frameState) +
                L",\"support\":" + (overlaps ? evidence : L"[]") +
                L",\"contrary\":" + (allFramesConfirmed && hits && !overlaps ? evidence : L"[]") +
                L",\"missing\":[" + (!complete ? Quote(L"/whea_driver/status") + L"," :
                    !hits ? Quote(L"/whea_driver/driver_text_matches") + L"," : std::wstring()) +
                (complete && !allFramesConfirmed ? Quote(L"/whea_driver/driver_frame_comparison/status") + L"," : L"") +
                L"\"/assessment/unwind_quality\",\"/whea_driver/reporting_driver_verified\"],"
                L"\"next\":\"check_stack_coverage_with_matching_images_and_symbols\"}";
        }

        std::wstring Hypothesis() const
        {
            const auto state = !complete ? L"unresolved" : hits ? L"same_text_observed" : L"no_match_in_scope";
            return L"{\"candidate\":\"driver_name_in_opaque_section\",\"state\":" + Quote(state) +
                L",\"support\":" + (complete && hits ?
                    L"[\"/whea_driver/driver_text_matches\",\"/whea_driver/whea_driver_record/sections\","
                    L"\"/whea_driver/module_inventory\",\"/header/bugcheck\",\"/dbgeng/bugcheck\"]" : L"[]") +
                L",\"contrary\":" + (complete && !hits ? L"[\"/whea_driver/driver_text_matches\"]" : L"[]") +
                L",\"missing\":[" + (complete ? std::wstring() : Quote(L"/whea_driver/status") + L",") +
                (attributes & ~KnownDumpBits ? Quote(L"/whea_driver/unknown_attribute_bits") + L"," : L"") +
                L"\"/whea_driver/section_format_decoded\",\"/whea_driver/reporting_driver_verified\"],"
                L"\"next\":\"compare_the_reporting_path_with_independent_device_and_host_logs\"}";
        }
    };

    bool QualifiedStop(const Engine& e, const SavedCrashStop& stop, bool ordinaryDump, FaultSite& out)
    {
        if (!e.stop) { return false; }
        if (!(*e.stop == stop)) { out.status = L"conflicting_stop_data"; return false; }
        if (!ordinaryDump) { out.status = L"unqualified_dump_attributes"; return false; }
        if (!e.initialStop) { out.status = L"initial_stop_unavailable"; return false; }
        return true;
    }

    void ReadExceptionSite(IDebugClient4& client, IDebugSymbols3& symbols, Engine& e, const SavedCrashStop& stop,
        bool ordinaryDump, const CONTEXT& saved, bool hasContext, FaultSite& out)
    {
        if (!QualifiedStop(e, stop, ordinaryDump, out)) { return; }
        if (!SavedExceptionTrace::Supported(stop.code)) { out.status = L"different_stop_code"; return; }

        const ReportedModules modules(symbols, e, out);
        FaultAddress instruction{stop.args[1], 2};
        const auto location = modules.Locate(symbols, out, instruction);
        SavedExceptionTrace trace;
        trace.Read(client, stop);
        const auto truth = [](std::optional<bool> value) {
            return value ? Bool(*value) : L"null";
        };
        std::optional<bool> sameSaved, sameSelected;
        if (trace.ip && trace.sp)
        {
            if (hasContext) { sameSaved = saved.Rip == *trace.ip && saved.Rsp == *trace.sp; }
            sameSelected = CompareSavedCrashContext(*trace.ip, *trace.sp, e.selectedIp, e.selectedSp);
        }

        size_t prefix = 0;
        std::wstring frames;
        for (size_t i = 0; i < trace.frames.size(); ++i)
        {
            const auto& f = trace.frames[i];
            std::optional<bool> returns, advances;
            if (i)
            {
                const auto& prior = trace.frames[i - 1];
                if (prior.next && f.ip) { returns = prior.next == f.ip; }
                if (prior.sp && f.sp) { advances = prior.sp < f.sp; }
                frames += L",";
            }
            std::wstring hits;
            for (size_t j = 0; j < e.frameIps.size(); ++j)
            {
                if (f.ip && f.sp && e.frameIps[j] == f.ip && e.frameSps[j] == f.sp)
                {
                    if (!hits.empty()) { hits += L","; }
                    hits += std::to_wstring(j);
                }
            }
            FaultAddress frame{f.ip, 0};
            const auto range = modules.Locate(symbols, out, frame);
            const bool agrees = i ? returns == true && advances == true : trace.firstAgrees == true;
            if (prefix == i && agrees && f.reconstructed == true && frame.located) { ++prefix; }
            frames += L"{\"ip\":" + Hex(f.ip) + L",\"sp\":" + Hex(f.sp) + L",\"return\":" + Hex(f.next) +
                L",\"virtual\":" + Bool(f.virtualFrame) + L",\"reconstructed_control_matches\":" + truth(f.reconstructed) +
                L",\"previous_return_matches\":" + truth(returns) + L",\"stack_pointer_advanced\":" + truth(advances) +
                L",\"saved_frame_indices\":" + (e.frames == L"null" ? L"null" : L"[" + hits + L"]") +
                L",\"frame_location\":" + range + L",\"unwind_verified\":false}";
        }
        out.complete = trace.firstAgrees == true && instruction.located;
        if (out.complete)
        {
            out.instructionIp = instruction.address;
            out.instructionRange = instruction.matches;
        }
        out.status = trace.firstAgrees != true ? trace.status :
            !modules.listed ? L"incomplete_module_list" : !instruction.located ? L"instruction_unresolved" : L"located";
        out.details = L"{\"instruction\":" + location + modules.Fields(out) + L"," + trace.Fields() +
            L",\"exception_matches_saved\":" + truth(sameSaved) + L",\"exception_matches_selected\":" + truth(sameSelected) +
            L",\"consistent_frame_prefix\":" + (trace.walked ? std::to_wstring(prefix) : L"null") +
            L",\"exception_frames\":" + (trace.walked ? L"[" + frames + L"]" : L"null") + L"}";
        if (trace.firstAgrees == true)
        {
            out.context = L"reported_instruction_matches_exception_top";
            out.support = L"[\"/header/bugcheck\",\"/dbgeng/bugcheck\",\"/exception_context/details/exception_control\","
                L"\"/exception_context/details/exception_frames/0\"";
            if (trace.recordAgrees == true) { out.support += L",\"/exception_context/details/exception_record\""; }
            out.support += L"]";
        }
        else if (trace.contextAgrees == false || trace.recordAgrees == false || trace.firstAgrees == false)
        {
            out.context = L"conflicting_exception_evidence";
            out.contrary = L"[\"/header/bugcheck\",\"/dbgeng/bugcheck\"";
            if (trace.contextAgrees == false) { out.contrary += L",\"/exception_context/details/exception_control\""; }
            if (trace.recordAgrees == false) { out.contrary += L",\"/exception_context/details/exception_record\""; }
            if (trace.firstAgrees == false) { out.contrary += L",\"/exception_context/details/exception_frames/0\""; }
            out.contrary += L"]";
        }
    }

    void ReadFaultSite(IDebugControl& control, IDebugSymbols3& symbols, Engine& e, const SavedCrashStop& stop,
        bool ordinaryDump, ULONG headerBuild, std::optional<uint64_t> savedIp, FaultSite& out)
    {
        if (!QualifiedStop(e, stop, ordinaryDump, out)) { return; }
        if (!crash_site::Supported(stop.code)) { out.status = L"different_stop_code"; return; }

        const bool page = stop.code == 0x50;
        FaultAddress instruction{stop.args[page ? 2 : 3], page ? 3u : 4u}, reference{stop.args[0], 1};
        const uint64_t operation = stop.args[page ? 1 : 2];
        std::optional<uint32_t> build;
        if (page)
        {
            ComPtr<IDebugControl4> version;
            if (e.Call(L"version_interface", control.QueryInterface(IID_PPV_ARGS(version.GetAddressOf()))))
            {
                ULONG platform = 0, major = 0, minor = 0, kdMinor = 0;
                if (e.Call(L"target_version", version->GetSystemVersionValues(&platform, &major, &minor, nullptr, &kdMinor))
                    && platform == VER_PLATFORM_WIN32_NT && kdMinor) { build = kdMinor; }
            }
        }
        const auto access = crash_site::Access(stop.code, operation, headerBuild, build);

        const ReportedModules modules(symbols, e, out);
        const auto siteJson = modules.Locate(symbols, out, instruction);
        if (instruction.located)
        {
            out.instructionIp = instruction.address;
            out.instructionRange = instruction.matches;
        }
        const auto refJson = modules.Locate(symbols, out, reference);
        const auto ip = instruction.address;
        const auto agrees = [ip](std::optional<uint64_t> other) {
            return ip && other && *other ? Bool(ip == *other) : L"null";
        };
        std::wstring hits;
        if (ip && e.frames != L"null")
        {
            for (size_t i = 0; i < e.frameIps.size(); ++i)
            {
                if (e.frameIps[i] == ip)
                {
                    if (!hits.empty()) { hits += L","; }
                    hits += std::to_wstring(i);
                }
            }
            hits = L"[" + hits + L"]";
        }
        if (ip && savedIp)
        {
            constexpr auto evidence = L"[\"/header/control_context\",\"/header/bugcheck\",\"/dbgeng/bugcheck\","
                L"\"/fault_site/details/instruction\"]";
            if (*savedIp != ip)
            {
                out.context = L"different_saved_instruction";
                out.contrary = evidence;
            }
            else
            {
                out.support = evidence;
                if (e.sameContext == false || e.topMatches == false)
                {
                    out.context = L"context_conflict";
                    out.contrary = e.sameContext == false ? L"[\"/header/control_context\",\"/dbgeng/selected_context\"]" :
                        L"[\"/header/control_context\",\"/dbgeng/frames/0\"]";
                }
                else { out.context = e.topMatches == true ? L"saved_and_top_agree" : L"saved_ip_agrees"; }
            }
        }
        out.complete = access && instruction.located && (reference.located || !reference.matches.count);
        out.status = !ip ? L"instruction_unavailable" : modules.counted && modules.loaded > crash_site::MaxLoaded ? L"module_limit" :
            !modules.listed ? L"incomplete_module_list" : !instruction.located ? L"instruction_unresolved" :
            !access ? L"unknown_operation" : !out.complete ? L"reference_unresolved" : L"located";
        out.details = L"{\"instruction\":" + siteJson + L",\"reference\":" + refJson +
            L",\"operation_parameter\":" + (page ? L"2" : L"3") + L",\"operation_value\":" + Hex(operation) +
            L",\"access_kind\":" + (access ? Quote(access) : L"null") +
            L",\"stop_irql\":" + (page ? L"null" : Hex(stop.args[1])) +
            L",\"page_fault_type\":" + (page ? Hex(stop.args[3]) : L"null") +
            L",\"header_build\":" + std::to_wstring(headerBuild) +
            L",\"debugger_build\":" + (build ? std::to_wstring(*build) : L"null") +
            modules.Fields(out) +
            L",\"same_loaded_range\":" + (instruction.located && reference.located ?
                Bool(instruction.matches.index == reference.matches.index) : L"null") +
            L",\"matches_saved_ip\":" + agrees(savedIp) + L",\"matches_selected_ip\":" + agrees(e.selectedIp) +
            L",\"matching_frame_indices\":" + (hits.empty() ? L"null" : hits) + L"}";
    }

    enum class DumpOrigin { Named, ResidentStdin };

    struct EventHandles
    {
        HANDLE eventFile = nullptr;
        HANDLE systemFile = nullptr;

        static bool Supplied(HANDLE h)
        {
            DWORD flags = 0;
            return !h || (h != GetStdHandle(STD_INPUT_HANDLE) && h != GetStdHandle(STD_OUTPUT_HANDLE) &&
                h != GetStdHandle(STD_ERROR_HANDLE) && GetHandleInformation(h, &flags) && flags == HANDLE_FLAG_INHERIT);
        }

        bool Distinct() const
        {
            const auto dump = GetStdHandle(STD_INPUT_HANDLE);
            return ((!eventFile && !systemFile) || IsResidentLocalReadFile(dump)) &&
                (!eventFile || (IsResidentLocalReadFile(eventFile) && DistinctLocalFileHandles(dump, eventFile))) &&
                (!systemFile || (IsResidentLocalReadFile(systemFile) && DistinctLocalFileHandles(dump, systemFile))) &&
                (!eventFile || !systemFile || DistinctLocalFileHandles(eventFile, systemFile));
        }
    };

    bool ReportAllowed(DumpOrigin origin, const EventHandles& handles = {})
    {
        if (origin == DumpOrigin::Named) { return true; }
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        return IsLocalReportOutput(output, GetStdHandle(STD_INPUT_HANDLE)) &&
            (!handles.eventFile || IsLocalReportOutput(output, handles.eventFile)) &&
            (!handles.systemFile || IsLocalReportOutput(output, handles.systemFile));
    }

    void Inspect(DumpOrigin origin, HANDLE file, const CONTEXT& headerContext, bool hasContext, Engine& e,
        const SavedCrashStop& headerStop, bool ordinaryDump, WheaRecord* record, SavedCrashClock* clock,
        ULONG headerBuild, FaultSite* fault, DriverObservation* driver)
    {
        const HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        e.Call(L"com_initialize", initialized);
        if (FAILED(initialized)) { return; }
        struct Apartment { ~Apartment() { CoUninitialize(); } } apartment;
        ComPtr<IDebugClient4> client;
        ComPtr<IDebugControl> control;
        ComPtr<IDebugSymbols3> symbols;
        if (!e.Call(L"create", DebugCreate(__uuidof(IDebugClient4), reinterpret_cast<void**>(client.GetAddressOf()))) ||
            !e.Call(L"control", client.As(&control)) || !e.Call(L"symbols", client.As(&symbols))) { return; }

        constexpr ULONG policy = DEBUG_ENGOPT_DISALLOW_NETWORK_PATHS | DEBUG_ENGOPT_DISALLOW_SHELL_COMMANDS |
            DEBUG_ENGOPT_DISABLE_EXECUTION_COMMANDS | DEBUG_ENGOPT_DISABLE_MODULE_SYMBOL_LOAD |
            DEBUG_ENGOPT_DISALLOW_IMAGE_FILE_MAPPING | DEBUG_ENGOPT_DISABLE_MANAGED_SUPPORT | DEBUG_ENGOPT_DISABLESQM;
        constexpr ULONG symbolPolicy = SYMOPT_IGNORE_NT_SYMPATH | SYMOPT_NO_PROMPTS |
            SYMOPT_DISABLE_SYMSRV_AUTODETECT | SYMOPT_DISABLE_SRVSTAR_ON_STARTUP;
        // With ambient symbol paths ignored, an empty initial search path can make
        // WaitForEvent reject a valid small dump. Bind both paths to a local OS directory.
        wchar_t system[MAX_PATH]{};
        const UINT length = GetSystemDirectoryW(system, static_cast<UINT>(std::size(system)));
        std::filesystem::path local;
        if (!length || length >= std::size(system) || !symbol_artifacts::LocalRoot(system, &local)) { return; }
        if (!e.Call(L"engine_policy", control->SetEngineOptions(policy)) ||
            !e.Call(L"symbol_policy", symbols->AddSymbolOptions(symbolPolicy)) ||
            !e.Call(L"symbol_path", symbols->SetSymbolPathWide(local.c_str())) ||
            !e.Call(L"image_path", symbols->SetImagePathWide(local.c_str()))) { return; }
        // DbgEng closes its input during teardown. Give it a dedicated open of the
        // same object; the original file and its digest remain available for the final check.
        HANDLE input = origin == DumpOrigin::ResidentStdin ? ReopenResidentReadFile(file) :
            approved_file::Open(file, approved_file::Access::Reopen);
        if (input == INVALID_HANDLE_VALUE) { e.Call(L"reopen_input", HRESULT_FROM_WIN32(GetLastError())); return; }
        e.Call(L"reopen_input", S_OK);
        // Once handed off, even a rejected input may have been closed by the engine.
        // EndSession and this one-shot process own any remaining debugger input lifetime.
        const bool opened = e.Call(L"open_handle", client->OpenDumpFileWide(nullptr, reinterpret_cast<ULONG64>(input)));
        e.inputOpened = opened;
        if (!opened) { e.sessionEnded = e.Call(L"end_session", client->EndSession(DEBUG_END_PASSIVE)); return; }

        const bool event = e.Call(L"wait_event", control->WaitForEvent(0, 5000));
        ULONG kind = 0, qualifier = 0;
        if (e.Call(L"debuggee_type", control->GetDebuggeeType(&kind, &qualifier)))
        {
            e.type = L"{\"class\":" + std::to_wstring(kind) + L",\"qualifier\":" + std::to_wstring(qualifier) + L"}";
            if (kind == DEBUG_CLASS_KERNEL && (qualifier == DEBUG_KERNEL_SMALL_DUMP || qualifier == DEBUG_KERNEL_DUMP ||
                qualifier == DEBUG_KERNEL_FULL_DUMP || qualifier == DEBUG_KERNEL_ACTIVE_DUMP))
            {
                e.kernelDump = true;
                // An incomplete dump may still expose its stored tuple even when the initial stop is unavailable.
                SavedCrashStop s;
                if (e.Call(L"bugcheck", control->ReadBugCheckData(&s.code, &s.args[0], &s.args[1], &s.args[2], &s.args[3])))
                { e.stop = s; }
                ULONG status = 0;
                const bool state = e.Call(L"execution_status", control->GetExecutionStatus(&status));
                if (state) { e.execution = std::to_wstring(status); }
                e.initialStop = event && state && status == DEBUG_STATUS_BREAK;
                if (record && e.stop)
                {
                    if (!(*e.stop == headerStop)) { record->status = L"conflicting_stop_data"; }
                    else if (headerStop.code != 0x124) { record->status = L"different_stop_code"; }
                    else if (!ordinaryDump) { record->status = L"unqualified_dump_attributes"; }
                    else if (!e.initialStop) { record->status = L"initial_stop_unavailable"; }
                    else
                    {
                        InspectStopWheaRecord(*client.Get(), headerStop.args[0], headerStop.args[1],
                            headerStop.args[2], headerStop.args[3], *record);
                    }
                }
                if (e.initialStop)
                {
                    if (clock)
                    {
                        ComPtr<IDebugControl2> control2;
                        if (e.Call(L"clock_interface", client.As(&control2)))
                        {
                            ULONG seconds = 0;
                            if (e.Call(L"dump_time", control2->GetCurrentTimeDate(&seconds))) { clock->debuggerUnixSeconds = seconds; }
                            if (e.Call(L"dump_uptime", control2->GetCurrentSystemUpTime(&seconds))) { clock->debuggerUptimeSeconds = seconds; }
                        }
                    }
                    ComPtr<IDebugRegisters> registers;
                    ULONG64 ip = 0, sp = 0;
                    if (e.Call(L"registers", client.As(&registers)))
                    {
                        const bool gotIp = e.Call(L"instruction_offset", registers->GetInstructionOffset(&ip));
                        if (gotIp) { e.selectedIp = ip; }
                        const bool gotSp = e.Call(L"stack_offset", registers->GetStackOffset(&sp));
                        if (gotSp) { e.selectedSp = sp; }
                        e.selected = L"{\"ip\":" + (gotIp ? Hex(ip) : L"null") + L",\"sp\":" + (gotSp ? Hex(sp) : L"null") + L"}";
                        if (hasContext)
                        {
                            e.sameContext = CompareSavedCrashContext(headerContext.Rip, headerContext.Rsp,
                                gotIp ? std::optional{ip} : std::nullopt, gotSp ? std::optional{sp} : std::nullopt);
                        }
                    }
                    ReadStack(*control.Get(), *symbols.Get(), headerContext, e);
                }
                // The inventory must check the same per-IP lookups that the report publishes.
                if (driver && e.stop) { driver->Read(*client.Get(), *symbols.Get(), e, file, headerStop, qualifier); }
                if (fault && fault->exception)
                {
                    ReadExceptionSite(*client.Get(), *symbols.Get(), e, headerStop, ordinaryDump, headerContext, hasContext, *fault);
                }
                else if (fault)
                {
                    ReadFaultSite(*control.Get(), *symbols.Get(), e, headerStop, ordinaryDump, headerBuild,
                        hasContext ? std::optional<uint64_t>(headerContext.Rip) : std::nullopt, *fault);
                }
                if (fault && fault->directory && fault->instructionIp && qualifier == DEBUG_KERNEL_SMALL_DUMP)
                {
                    const auto& raw = *fault->directory;
                    e.window.Read(*client.Get(), file, raw.fields, raw.entries, fault->instructionIp, fault->instructionRange,
                        fault->exception ? L"/exception_context/details/instruction/address" :
                            L"/fault_site/details/instruction/address");
                }
            }
        }
        e.sessionEnded = e.Call(L"end_session", client->EndSession(DEBUG_END_PASSIVE));
    }

    int Failure(DumpOrigin origin, const EventHandles& handles, unsigned version, const wchar_t* status)
    {
        if (!ReportAllowed(origin, handles)) { return 2; }
        return WriteCapabilityJson(Prefix(version) + Quote(status) + L",\"attributed_cause\":null}") ? 1 : 2;
    }

    bool IsDigest(const std::wstring& text)
    {
        return text.size() == 64 && text.find_first_not_of(L"0123456789abcdefABCDEF") == std::wstring::npos;
    }

    std::wstring LowerDigest(std::wstring digest)
    {
        std::transform(digest.begin(), digest.end(), digest.begin(), [](wchar_t c) {
            return c >= L'A' && c <= L'F' ? static_cast<wchar_t>(c + L'a' - L'A') : c; });
        return digest;
    }

    // Keep the admitted file (and any pinned parent directories) through publication.
    struct CrashInput
    {
        symbol_artifacts::Directories parents;
        SchemaArtifact source;
        DUMP_HEADER64 header{};
        CONTEXT context{};
        SavedCrashStop stop{};
        bool opened = false, hasContext = false, knownAttributes = false, ordinary = false;

        bool Unchanged(DumpOrigin origin)
        {
            return (origin == DumpOrigin::Named || IsResidentLocalReadFile(source.Handle())) && source.Unchanged();
        }

        const wchar_t* Open(DumpOrigin origin, const std::wstring& name, const std::wstring& expected)
        {
            if (origin == DumpOrigin::ResidentStdin)
            {
                if (name != L"-" || !source.OpenResidentLocalHandle(GetStdHandle(STD_INPUT_HANDLE), MaxDumpBytes))
                { return L"source_unavailable"; }
            }
            else
            {
                std::filesystem::path path;
                if (!symbol_artifacts::LocalRoot(name, &path) || !parents.Pin(path.parent_path(), false) ||
                    !source.Open(path.wstring(), MaxDumpBytes)) { return L"source_unavailable"; }
            }
            opened = true;
            if (source.Sha256 != expected) { return L"digest_mismatch"; }
            DWORD got = 0;
            const auto& h = header;
            if (!approved_file::ReadAt(source.Handle(), 0, &header, sizeof(header), &got) || got != sizeof(header) ||
                h.Signature != DUMP_SIGNATURE64 || h.ValidDump != DUMP_VALID_DUMP64 ||
                h.MachineImageType != IMAGE_FILE_MACHINE_AMD64) { return L"unsupported_header"; }
            stop = {h.BugCheckCode, {h.BugCheckParameter1, h.BugCheckParameter2, h.BugCheckParameter3, h.BugCheckParameter4}};
            static_assert(sizeof(context) <= sizeof(h.ContextRecord));
            std::memcpy(&context, h.ContextRecord, sizeof(context));
            hasContext = (context.ContextFlags & 0x00ff0001u) == CONTEXT_CONTROL && context.Rip && context.Rsp;
            knownAttributes = (h.Attributes.Attributes & ~KnownDumpBits) == 0;
            ordinary = knownAttributes && !h.Attributes.LiveDumpGeneratedDump && !h.Attributes.DumpIsGeneratedOffline;
            return nullptr;
        }
    };

    struct SavedCrashProbe
    {
        static constexpr auto Scope = L"saved_crash_probe";
        static constexpr bool ProbesTarget = false;
        static constexpr auto AvailabilityScope = capability_probes::SavedCrash.AvailabilityScope;
        CrashInput input;
        Engine engine;
        const wchar_t* status = L"source_unavailable";
        std::optional<bool> layout, unchanged, matchingStop;
        const wchar_t* sample = L"not_probed";
        const wchar_t* semantic = L"not_probed";

        static bool Covers(std::wstring_view domain, std::wstring_view operation, std::wstring_view backend)
        {
            return capability_probes::For(domain, operation, backend) == &capability_probes::SavedCrash;
        }

        const wchar_t* Check(DumpOrigin origin, const std::wstring& path, const std::wstring& digest)
        {
            if (const auto issue = input.Open(origin, path, digest))
            {
                if (input.opened && input.source.Sha256 == digest) { layout = false; }
                return issue;
            }
            layout = true;
            Inspect(origin, input.source.Handle(), input.context, input.hasContext, engine, input.stop,
                input.ordinary, nullptr, nullptr, input.header.MinorVersion, nullptr, nullptr);
            unchanged = input.Unchanged(origin);
            if (!*unchanged) { layout.reset(); return L"source_changed_or_unreadable"; }

            const auto& e = engine;
            if (!e.kernelDump) { return L"debugger_source_unavailable"; }
            sample = L"failed";
            if (e.stop) { matchingStop = *e.stop == input.stop; }
            if (!e.initialStop) { return L"initial_stop_unavailable"; }
            if (!e.stop) { return L"stop_unavailable"; }
            if (e.frameIps.empty()) { return L"stack_unavailable"; }
            sample = L"passed";

            semantic = L"failed";
            if (!*matchingStop) { return L"stop_conflict"; }
            if (e.topMatches == false) { return L"stack_top_conflict"; }
            if (e.sameContext == false) { return L"register_conflict"; }
            semantic = L"inconclusive";
            if (!input.stop.code) { return L"missing_stop_code"; }
            if (!input.ordinary) { return L"unqualified_dump_attributes"; }
            if (!e.topMatches) { return L"control_context_unavailable"; }
            if (e.sessionEnded != true) { return L"session_end_unconfirmed"; }
            semantic = L"passed";
            return L"compared";
        }

        const wchar_t* Availability(std::wstring_view) const
        {
            if (unchanged != true || !engine.kernelDump) { return L"unavailable"; }
            return std::wstring_view(status) == L"compared" ? L"available" : L"partial";
        }

        std::wstring StagesJson(std::wstring_view) const
        {
            return L"{\"source_opened\":" + Quote(input.opened ? L"passed" : L"failed") +
                L",\"sample_read\":" + Quote(sample) +
                L",\"layout_qualified\":" + Quote(!layout ? L"not_probed" : *layout ? L"passed" : L"failed") +
                L",\"semantic_validation\":" + Quote(semantic) + L",\"environment_regression\":\"not_performed\"}";
        }

        std::wstring EvidenceJson(std::wstring_view) const
        {
            return L",\"crash_probe_status\":" + Quote(status);
        }

        std::wstring Json() const
        {
            const auto flag = [](std::optional<bool> value) { return value ? Bool(*value) : L"null"; };
            const auto& e = engine;
            std::wstring result = L"{\"schema\":\"kn.crash_capability_probe.v1\",\"status\":" + Quote(status) +
                L",\"dump_sha256\":" + (layout.has_value() ? Quote(input.source.Sha256) : L"null") +
                L",\"crash_input_revalidated\":" + flag(unchanged) + L",\"source_authenticated\":false" +
                L",\"debugger_file_version\":" + EngineVersion() + L",\"debugger_input_opened\":" + flag(e.inputOpened) +
                L",\"debugger_session_ended\":" + flag(e.sessionEnded) + L",\"debugger_calls\":{" + e.calls + L"}";
            // A failed final identity check invalidates all data derived from the dump.
            if (unchanged != true) { return result + L",\"crash_sample\":null}"; }
            return result + L",\"crash_sample\":{\"header_build\":" + std::to_wstring(input.header.MinorVersion) +
                L",\"header_dump_type\":" + std::to_wstring(input.header.DumpType) +
                L",\"attribute_bits\":" + Hex(input.header.Attributes.Attributes) +
                L",\"ordinary_dump_attributes\":" + Bool(input.ordinary) +
                L",\"debugger_target\":" + e.type + L",\"execution_status\":" + e.execution +
                L",\"initial_stop\":" + Bool(e.initialStop) + L",\"stop_tuple_match\":" + flag(matchingStop) +
                L",\"header_control_present\":" + Bool(input.hasContext) + L",\"selected_registers_match\":" + flag(e.sameContext) +
                L",\"frames_returned\":" + (e.frames == L"null" ? L"null" : std::to_wstring(e.frameIps.size())) +
                L",\"frame_limit_reached\":" + Bool(e.atLimit) + L",\"header_context_matches_stack_top\":" + flag(e.topMatches) +
                L",\"unwind_verified\":false,\"host_crash_verified\":false}}";
        }
    };

    bool ParseEventHandle(const std::wstring& text, HANDLE& handle)
    {
        uint64_t number = 0;
        if (!ParseEventRecordId(text, number) || text.front() == L'0' || number > UINT32_MAX ||
            (number & 3) != 0) { return false; }
        handle = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(number));
        return true;
    }

    struct WerSelection
    {
        static constexpr size_t SystemFile = 4, ApplicationFile = 10;
        uint64_t systemId = 0, applicationId = 0, restartId = 0;
        std::wstring systemPin, applicationPin;
    };

    struct Options
    {
        EventHandles handles;
        std::optional<WerSelection> wer;
        bool fault = false, exception = false, whea = false, wheaEvent = false, compareTime = false, bootWindow = false;
        bool driver = false;
        uint64_t storageId = 0;
        size_t rebootArg = 0;
        uint64_t recordId = 0, firstClockRecord = 0, wheaRecordId = 0, windowWheaId = 0;
    };

    bool ReadOptions(const std::vector<std::wstring>& args, Options& options, DumpOrigin origin)
    {
        const bool inherited = origin == DumpOrigin::ResidentStdin;
        const auto xmlFlag = inherited ? L"--event-xml-handle" : L"--event-xml";
        const auto logFlag = inherited ? L"--event-log-handle" : L"--event-log";
        const auto rebootFlag = inherited ? L"--reboot-log-handle" : L"--reboot-log";
        if (args.size() < 3 || args[1] != L"--sha256" || !IsDigest(args[2])) { return false; }
        if (args.size() > 3 && args[3] == (inherited ? L"--wer-system-log-handle" : L"--wer-system-log"))
        {
            auto& w = options.wer.emplace();
            if ((args.size() != 15 && args.size() != 17) || args[5] != L"--system-sha256" || !IsDigest(args[6]) ||
                args[7] != L"--system-record" || !ParseEventRecordId(args[8], w.systemId) ||
                args[9] != (inherited ? L"--application-log-handle" : L"--application-log") ||
                args[11] != L"--application-sha256" || !IsDigest(args[12]) ||
                args[13] != L"--application-record" || !ParseEventRecordId(args[14], w.applicationId) ||
                (args.size() == 17 && (args[15] != L"--restart-record" || !ParseEventRecordId(args[16], w.restartId))))
            { return false; }
            w.systemPin = LowerDigest(args[6]);
            w.applicationPin = LowerDigest(args[12]);
            return !inherited || (ParseEventHandle(args[w.SystemFile], options.handles.systemFile) &&
                ParseEventHandle(args[w.ApplicationFile], options.handles.eventFile));
        }
        size_t i = 3;
        if (i < args.size() && args[i] == L"--whea-driver")
        {
            options.driver = true;
            return args.size() == i + 1;
        }
        if (i < args.size() && (args[i] == L"--fault-site" || args[i] == L"--exception-context"))
        {
            options.fault = true;
            options.exception = args[i] == L"--exception-context";
            ++i;
        }
        else if (i < args.size() && args[i] == L"--whea")
        {
            options.whea = true;
            ++i;
            if (i < args.size() && (args[i] == xmlFlag || args[i] == logFlag))
            {
                const bool archive = args[i] == logFlag;
                if (args.size() - i < 4 || args[i + 2] != L"--event-sha256" || !IsDigest(args[i + 3])) { return false; }
                if (inherited && !ParseEventHandle(args[i + 1], options.handles.eventFile)) { return false; }
                options.wheaEvent = true;
                i += 4;
                if (archive)
                {
                    if (args.size() - i < 2 || args[i] != L"--event-record-id" ||
                        !ParseEventRecordId(args[i + 1], options.wheaRecordId)) { return false; }
                    i += 2;
                }
            }
        }
        if (i == args.size()) { return true; }
        if (args.size() - i < 6 || args[i] != rebootFlag || args[i + 2] != L"--log-sha256" ||
            !IsDigest(args[i + 3]) || args[i + 4] != L"--record-id" || !ParseEventRecordId(args[i + 5], options.recordId)) { return false; }
        if (inherited && !ParseEventHandle(args[i + 1], options.handles.systemFile)) { return false; }
        options.rebootArg = i;
        i += 6;
        if (i == args.size()) { return true; }
        if (args[i++] != L"--compare-time") { return false; }
        options.compareTime = true;
        if (i == args.size()) { return true; }
        if (args.size() - i < 2 || args[i] != L"--clock-history-from" || !ParseEventRecordId(args[i + 1], options.firstClockRecord) ||
            !RebootClockHistory::ValidWindow(options.firstClockRecord, options.recordId)) { return false; }
        i += 2;
        if (i == args.size()) { return true; }
        if (args[i++] != L"--boot-window") { return false; }
        options.bootWindow = true;
        if (i == args.size()) { return true; }
        if (!options.whea && !options.fault && args.size() - i == 2 && args[i] == L"--storage-record-id")
        {
            options.driver = true;
            return ParseEventRecordId(args[i + 1], options.storageId) &&
                options.storageId >= options.firstClockRecord && options.storageId < options.recordId;
        }
        return options.whea && !options.wheaEvent && args.size() - i == 2 && args[i] == L"--whea-record-id" &&
            ParseEventRecordId(args[i + 1], options.windowWheaId) && options.windowWheaId >= options.firstClockRecord &&
            options.windowWheaId < options.recordId;
    }


    // A restricted request uses inherited handles exclusively. A named WER
    // request also holds both leases through the last dump and output checks.
    struct CrashEventFiles
    {
        etl_profile::SavedEtlInput eventFile, systemFile;

        const wchar_t* Open(const std::vector<std::wstring>& args, const Options& options, DumpOrigin origin, HANDLE dump)
        {
            const auto& h = options.handles;
            if (!h.Distinct()) { return L"event_source_unavailable"; }
            if (options.wer)
            {
                const auto& w = *options.wer;
                const auto admit = [&](etl_profile::SavedEtlInput& log, HANDLE handle, size_t index, const std::wstring& pin) {
                    return origin == DumpOrigin::ResidentStdin ? OpenResidentEventArchive(log, handle, pin) :
                        OpenNamedWerArchive(log, args[index], pin);
                };
                if (auto issue = admit(systemFile, h.systemFile, w.SystemFile, w.systemPin)) { return issue; }
                if (auto issue = admit(eventFile, h.eventFile, w.ApplicationFile, w.applicationPin)) { return issue; }
                const auto sys = systemFile.File.Handle(), app = eventFile.File.Handle();
                if (!DistinctLocalFileHandles(sys, app) || !DistinctLocalFileHandles(sys, dump) ||
                    !DistinctLocalFileHandles(app, dump)) { return L"event_source_unavailable"; }
                return w.systemPin == w.applicationPin ? L"shared_archive_input" : nullptr;
            }
            if (h.eventFile)
            {
                const auto pin = LowerDigest(args[7]);
                if (options.wheaRecordId)
                {
                    if (auto issue = OpenResidentEventArchive(eventFile, h.eventFile, pin)) { return issue; }
                }
                else
                {
                    if (!eventFile.File.OpenResidentLocalHandle(h.eventFile, MaxWheaXmlBytes)) { return L"event_source_unavailable"; }
                    if (eventFile.File.Sha256 != pin) { return L"event_digest_mismatch"; }
                }
            }
            if (h.systemFile) { return OpenResidentEventArchive(systemFile, h.systemFile, LowerDigest(args[options.rebootArg + 3])); }
            return nullptr;
        }

        bool Unchanged(const Options& options)
        {
            const auto& h = options.handles;
            if (options.wer)
            {
                return h.Distinct() && IsResidentLocalReadFile(eventFile.File.Handle()) &&
                    IsResidentLocalReadFile(systemFile.File.Handle()) && eventFile.Revalidated() && systemFile.Revalidated();
            }
            return h.Distinct() &&
                (!h.eventFile || (IsResidentLocalReadFile(eventFile.File.Handle()) &&
                    (options.wheaRecordId ? eventFile.Revalidated() : eventFile.File.Unchanged()))) &&
                (!h.systemFile || (IsResidentLocalReadFile(systemFile.File.Handle()) && systemFile.Revalidated()));
        }
    };
}

std::wstring SavedCrashStop::Json() const
{
    return L"{\"code\":" + Hex(code) + L",\"parameters\":[" + Hex(args[0]) + L"," + Hex(args[1]) +
        L"," + Hex(args[2]) + L"," + Hex(args[3]) + L"]}";
}

static int Diagnose(const std::vector<std::wstring>& args, const Options& options, DumpOrigin origin)
{
    const bool inherited = origin == DumpOrigin::ResidentStdin;
    const auto& handles = options.handles;
    if (inherited && ((options.wheaEvent || options.wer) != bool(handles.eventFile) ||
        (options.rebootArg || options.wer) != bool(handles.systemFile)))
    { return ERROR_ACCESS_DENIED; }
    const unsigned version = options.wer ? 13 : options.storageId ? 12 : options.driver ? 11 : options.windowWheaId ? 10 : options.wheaRecordId ? 9 : options.exception ? 8 :
        options.fault ? 7 : options.bootWindow ? 6 : options.firstClockRecord ? 5 :
        options.compareTime ? 4 : options.rebootArg ? 3 : options.whea ? 2 : 1;
    const auto expected = LowerDigest(args[2]);
    CrashInput input;
    if (const auto issue = input.Open(origin, args[0], expected))
    {
        if (origin == DumpOrigin::Named && !input.opened)
        { return WriteWithDistinctInput(STD_OUTPUT_HANDLE, args[0], [&] { return Failure(origin, handles, version, issue); }); }
        return Failure(origin, handles, version, issue);
    }
    // Qualify stdin first. An unusable dump cannot establish a file identity
    // for the alias check and must not be reported as a bad event source.
    CrashEventFiles events;
    if (inherited || options.wer)
    {
        if (auto issue = events.Open(args, options, origin, input.source.Handle())) { return Failure(origin, handles, version, issue); }
    }
    auto& source = input.source;
    const auto& h = input.header;
    const auto& stop = input.stop;
    const auto& context = input.context;
    const bool hasContext = input.hasContext, knownAttributes = input.knownAttributes;
    Engine e;
    const bool ordinaryDump = input.ordinary;
    WheaRecord record;
    DriverObservation driver;
    driver.attributes = h.Attributes.Attributes;
    driver.dumpType = h.DumpType;
    driver.fileBytes = source.Bytes();
    if (hasContext) { driver.headerSp = context.Rsp; }
    FaultSite fault;
    fault.exception = options.exception;
    if (options.fault && h.DumpType == DUMP_TYPE_TRIAGE && ordinaryDump &&
        (options.exception ? SavedExceptionTrace::Supported(stop.code) : crash_site::Supported(stop.code)))
    {
        fault.directory.emplace().Read(source.Handle(), source.Bytes());
    }
    SavedCrashClock clock{h.SystemTime.QuadPart, h.SystemUpTime.QuadPart};
    Inspect(origin, source.Handle(), context, hasContext, e, stop, ordinaryDump, options.whea ? &record : nullptr,
        options.compareTime ? &clock : nullptr, h.MinorVersion, options.fault ? &fault : nullptr,
        options.driver ? &driver : nullptr);
    WheaEventComparison event;
    if (options.wheaEvent)
    {
        const auto name = inherited ? std::wstring{} : args[5];
        const auto pin = LowerDigest(args[7]);
        event = options.wheaRecordId ?
            CompareWheaArchive(ReadWheaArchive(name, pin, options.wheaRecordId, inherited ? &events.eventFile : nullptr), record) :
            CompareSavedWheaEvent(name, pin, record, inherited ? &events.eventFile.File : nullptr);
    }
    const bool match = e.stop && *e.stop == stop;
    const bool stopEvidence = e.initialStop && ordinaryDump;
    std::optional<WerDumpComparison> wer;
    if (options.wer)
    {
        const auto& w = *options.wer;
        const auto sys = ReadAdmittedWerArchive(events.systemFile, WerRecordKind::SystemReport, w.systemId, w.restartId);
        const auto app = ReadAdmittedWerArchive(events.eventFile, WerRecordKind::ApplicationReport, w.applicationId);
        wer = CompareWerDump(sys, app, stop, match && stop.code && stopEvidence && e.kernelDump && e.sessionEnded == true);
    }
    std::optional<RebootEventComparison> reboot;
    std::optional<RebootTimeline> timeline;
    std::optional<RebootClockHistory> history;
    std::optional<RebootBootAssessment> boots;
    std::optional<WheaBootAssessment> wheaWindow;
    std::optional<StorageWindowAssessment> storage;
    if (options.rebootArg)
    {
        const auto i = options.rebootArg;
        if (options.firstClockRecord) { history = RebootClockHistory{options.firstClockRecord, options.recordId}; }
        if (options.bootWindow) { history->boots.emplace(); }
        if (options.storageId) { history->storage.emplace().recordId = options.storageId; }
        WheaArchive hardware;
        hardware.recordId = options.windowWheaId;
        reboot = CompareSavedRebootEvent(inherited ? std::wstring{} : args[i + 1], LowerDigest(args[i + 3]), options.recordId,
            match && stopEvidence && stop.code ? &stop : nullptr, options.compareTime, history ? &*history : nullptr,
            options.windowWheaId ? &hardware : nullptr, inherited ? &events.systemFile : nullptr);
        if (options.compareTime) { timeline = CompareRebootTime(clock, *reboot); }
        if (options.bootWindow) { boots = CompareRebootBootWindow(*history, *timeline, *reboot); }
        if (options.storageId)
        {
            storage = CompareStorageWindow(*history, *timeline, *boots, *reboot,
                match && e.initialStop ? &stop : nullptr,
                driver.complete ? std::optional<bool>(driver.hasNvmeName) : std::nullopt, options.storageId);
        }
        if (options.windowWheaId)
        {
            event = CompareWheaArchive(hardware, record);
            wheaWindow = CompareWheaBootWindow(*history, *timeline, *boots, *reboot, hardware, event);
        }
    }
    if (!input.Unchanged(origin)) { return Failure(origin, handles, version, L"source_changed_or_unreadable"); }
    if ((inherited || options.wer) && !events.Unchanged(options))
    { return Failure(origin, handles, version, L"event_source_changed_or_unreadable"); }
    const auto status = !e.stop ? L"header_only" : !match ? L"conflicting_stop_data" : L"matched_stop_data";
    std::wstring report = Prefix(version) + Quote(status) + L",\"dump_sha256\":" + Quote(source.Sha256) +
        L",\"bytes\":" + std::to_wstring(source.Bytes()) + L",\"source_authenticated\":false,\"header\":{\"machine\":" + Hex(h.MachineImageType) + L",\"type\":" + std::to_wstring(h.DumpType) +
        L",\"bugcheck\":" + stop.Json() + L",\"attribute_bits\":" + Hex(h.Attributes.Attributes) +
        L",\"live_dump\":" + (knownAttributes ? Bool(h.Attributes.LiveDumpGeneratedDump != 0) : L"null") +
        L",\"offline_generated\":" + (knownAttributes ? Bool(h.Attributes.DumpIsGeneratedOffline != 0) : L"null") +
        L",\"context_flags\":" + Hex(context.ContextFlags) +
        L",\"control_context\":" + (hasContext ? (L"{\"ip\":" + Hex(context.Rip) + L",\"sp\":" + Hex(context.Rsp) + L"}") : L"null") +
        L"},\"dbgeng\":{\"file_version\":" + EngineVersion() + L",\"calls\":{" + e.calls +
        L"},\"initial_stop\":" + Bool(e.initialStop) + L",\"target\":" + e.type + L",\"execution_status\":" + e.execution + L",\"bugcheck\":" +
        (e.stop ? e.stop->Json() : L"null") + L",\"selected_context\":" + e.selected +
        L",\"frames\":" + e.frames + L",\"frame_limit_reached\":" + Bool(e.atLimit) + L"}";
    if (options.fault) { report += (options.exception ? L",\"exception_context\":" : L",\"fault_site\":") + fault.Json(); }
    if (options.driver) { report += L",\"whea_driver\":" + driver.Json(); }
    if (options.fault || options.driver)
    {
        const auto role = options.driver ? L"saved_stack_top" : options.exception ? L"exception_ip" : L"reported_fault_ip";
        report += L",\"instruction_window\":" + e.window.Json(role);
    }
    if (options.whea) { report += L",\"whea_record\":" + record.Json(); }
    if (options.wheaEvent || wheaWindow) { report += L",\"whea_event\":" + event.report; }
    if (reboot) { report += L",\"reboot_event\":" + reboot->Json(); }
    if (timeline) { report += L",\"reboot_timeline\":" + timeline->report; }
    if (history) { report += L",\"clock_history\":" + history->Json(); }
    if (boots) { report += L",\"boot_window\":" + boots->report; }
    if (storage) { report += L",\"storage_window\":" + storage->report; }
    if (wer) { report += L",\"wer_evidence\":" + wer->report; }
    if (wheaWindow) { report += L",\"whea_window\":" + wheaWindow->report; }
    report += L",\"assessment\":{\"header_context_matches_selected\":" +
        std::wstring(e.sameContext ? Bool(*e.sameContext) : L"null") +
        L",\"header_context_matches_stack_top\":" + (e.topMatches ? Bool(*e.topMatches) : L"null") +
        L",\"unwind_quality\":\"unverified\",\"host_crash_verified\":false,\"attributed_cause\":null,\"hypotheses\":[";
    const bool whea = match && stop.code == 0x124;
    const auto topConfirmed = options.driver ? driver.topConfirmed : fault.topConfirmed;
    const bool checkInventory = options.fault || options.driver;
    const bool located = match && stop.code && e.sameContext.value_or(true) && e.topInModule && e.topMatches.value_or(false) &&
        (!checkInventory || topConfirmed == true);
    report += L"{\"candidate\":\"whea_reported_condition\",\"state\":" +
        Quote(whea ? (stopEvidence ? L"supported_by_stop_tuple" : L"code_recorded_only") :
            (match && stop.code ? L"different_stop_code" : L"unresolved")) +
        L",\"support\":" + (whea ? L"[\"/header/bugcheck\",\"/dbgeng/bugcheck\"]" : L"[]") +
        L",\"contrary\":" + (match && stop.code && !whea ? L"[\"/header/bugcheck\",\"/dbgeng/bugcheck\"]" : L"[]") +
        L",\"next\":" + Quote(options.whea && record.status == L"linked" ? L"inspect_the_linked_whea_sections" :
            L"inspect_the_corresponding_whea_error_record") + L"},";
    if (options.fault) { report += fault.Hypothesis() + L","; }
    if (options.driver)
    {
        report += driver.Hypothesis() + L"," + driver.FrameHypothesis() + L"," + driver.stackWords.Hypothesis() + L",";
    }
    if (options.fault || options.driver) { report += e.window.Hypothesis() + L","; }
    if (options.whea) { report += record.Hypothesis() + L","; }
    if (options.wheaEvent || wheaWindow) { report += event.Hypothesis() + L","; }
    if (storage) { report += storage->hypothesis + L","; }
    if (wer) { report += wer->hypothesis + L","; }
    if (wheaWindow) { report += wheaWindow->hypothesis + L","; }
    if (reboot) { report += reboot->Hypothesis(timeline ? &*timeline : nullptr, boots ? &*boots : nullptr) + L","; }
    if (history) { report += history->Hypothesis() + L","; }
    const std::wstring topPointer = options.driver ? L"/whea_driver/module_inventory/top_range_confirmed" :
        options.exception ? L"/exception_context/details/top_range_confirmed" :
        L"/fault_site/details/top_range_confirmed";
    report += L"{\"candidate\":\"component_present_at_stop\",\"state\":" +
        Quote(located ? L"mapped_frame_observed" : L"unresolved") +
        L",\"support\":" + (!located ? L"[]" : checkInventory ?
            L"[\"/header/control_context\",\"/dbgeng/frames/0\"," + Quote(topPointer) + L"]" :
            L"[\"/header/control_context\",\"/dbgeng/frames/0\"]") +
        L",\"contrary\":" + (e.sameContext && !*e.sameContext ? L"[\"/header/control_context\",\"/dbgeng/selected_context\"]" :
            e.topMatches == false ? L"[\"/header/control_context\",\"/dbgeng/frames/0\"]" :
            topConfirmed == false ? L"[\"/dbgeng/frames/0\"," + Quote(topPointer) + L"]" : L"[]") +
        L",\"next\":\"verify_unwind_and_inspect_the_fault_context\"},";
    report += L"{\"candidate\":\"earlier_corruption\",\"state\":\"unresolved\",\"support\":[],\"contrary\":[],"
        L"\"next\":\"compare_prior_object_and_allocation_history\"}]}}";
    const bool complete = match && (!options.driver || driver.complete) && (!options.fault || fault.complete) && (!options.wheaRecordId || event.samePayload.has_value()) &&
        (!wheaWindow || wheaWindow->complete) && (!storage || storage->complete) && (!wer || wer->matched);
    return ReportAllowed(origin, handles) && WriteCapabilityJson(report) ? (complete ? 0 : 1) : 2;
}

static int ProbeCrash(DumpOrigin origin, const std::wstring& path, const std::wstring& digest, const std::wstring& binaryVersion)
{
    SavedCrashProbe probe;
    probe.status = probe.Check(origin, path, LowerDigest(digest));
    const auto report = RenderSourceCapabilities(binaryVersion, nullptr, &probe);
    if (!ReportAllowed(origin) || !WriteCapabilityJson(report)) { return origin == DumpOrigin::Named ? 2 : 3; }
    return std::wstring_view(probe.status) == L"compared" ? 0 : 1;
}

int RunRestrictedCrashDump(const std::vector<std::wstring>& args, const std::wstring& binaryVersion, bool capability)
{
    constexpr auto origin = DumpOrigin::ResidentStdin;
    Options options;
    if (args.empty() || args[0] != L"-" || (capability && args.size() != 3) ||
        !ReadOptions(args, options, origin)) { return ERROR_ACCESS_DENIED; }
    // Inspect both inherited slots before the controller opens any files.
    if (!EventHandles::Supplied(options.handles.eventFile) || !EventHandles::Supplied(options.handles.systemFile))
    { return ERROR_ACCESS_DENIED; }
    if (!ReportAllowed(origin, options.handles)) { return capability ? 3 : 2; }
    return capability ? ProbeCrash(origin, args[0], args[2], binaryVersion) : Diagnose(args, options, origin);
}

int RunCrashCapabilityProbe(const std::vector<std::wstring>& args, const std::wstring& binaryVersion)
{
    const auto& contract = capability_probes::SavedCrash;
    if (args.size() != 4 || _wcsicmp(args[0].c_str(), contract.Selector) || args[1].empty() ||
        args[1].rfind(L"--", 0) == 0 || args[2] != L"--sha256" || !IsDigest(args[3]))
    {
        // Mixed selectors may put another input anywhere in this malformed invocation.
        if (GetFileType(GetStdHandle(STD_ERROR_HANDLE)) != FILE_TYPE_DISK)
        { std::wcerr << L"usage: KnLiveDbg.exe " << capability_probes::Invocation(contract) << L"\n"; }
        return 2;
    }
    return WriteWithDistinctInput(STD_OUTPUT_HANDLE, args[1], [&] {
        return ProbeCrash(DumpOrigin::Named, args[1], args[3], binaryVersion);
    });
}

int RunCrashDumpDiagnosis(const std::vector<std::wstring>& args)
{
    Options options;
    const auto inputOption = [](const std::wstring& arg) {
        return arg == L"--event-xml" || arg == L"--event-log" || arg == L"--reboot-log";
    };
    if (!ReadOptions(args, options, DumpOrigin::Named))
    {
        // A malformed WER selection has no reliable operand positions.
        if (GetFileType(GetStdHandle(STD_ERROR_HANDLE)) == FILE_TYPE_DISK &&
            std::any_of(args.begin(), args.end(), [](const std::wstring& arg) {
                return arg.rfind(L"--wer-", 0) == 0 || arg.rfind(L"--application-", 0) == 0 ||
                    arg == L"--system-sha256" || arg == L"--system-record" || arg == L"--restart-record";
            })) { return 2; }
        auto usage = [&] {
            return WriteWithDistinctInput(STD_ERROR_HANDLE, args.empty() ? L"" : args.front(), [] {
                std::wcerr << L"usage: KnLiveDbg.exe --crash-diagnose <local-kernel-dump> --sha256 <digest> "
                    L"[--fault-site | --exception-context | --whea-driver | --whea [--event-xml <file> --event-sha256 <digest> | --event-log <local.evtx> --event-sha256 <digest> --event-record-id <decimal>]] "
                    L"[--reboot-log <local.evtx> --log-sha256 <digest> --record-id <decimal> [--compare-time [--clock-history-from <first-record-id> [--boot-window [--whea-record-id <decimal> | --storage-record-id <decimal>]]]]]\n"
                    L"  Or append --wer-system-log <system.evtx> --system-sha256 <digest> --system-record <id> "
                    L"--application-log <application.evtx> --application-sha256 <digest> --application-record <id> [--restart-record <id>]\n"
                    L"  --storage-record-id requires --boot-window without other analysis modes.\n"
                    L"  --whea-driver accepts no other options and compares saved bytes only.\n"
                    L"  --whea-record-id requires --whea and one reboot log without a separate event input.\n";
                return 2;
            });
        };
        if (GetFileType(GetStdHandle(STD_ERROR_HANDLE)) == FILE_TYPE_DISK &&
            (std::count(args.begin(), args.end(), L"--event-xml") + std::count(args.begin(), args.end(), L"--event-log") > 1 ||
             std::count(args.begin(), args.end(), L"--reboot-log") > 1))
        { return 2; }
        return WriteWithDistinctSelectedInputs(STD_ERROR_HANDLE, args, inputOption, usage);
    }
    const HANDLE sink = GetStdHandle(STD_OUTPUT_HANDLE);
    DistinctArtifactInput eventInput, logInput;
    if (GetFileType(sink) == FILE_TYPE_DISK)
    {
        if (options.wer && (!eventInput.Hold(sink, args[WerSelection::ApplicationFile]) ||
            !logInput.Hold(sink, args[WerSelection::SystemFile]))) { return 2; }
        if (options.wheaEvent && !eventInput.Hold(sink, args[5])) { return 2; }
        if (options.rebootArg && !logInput.Hold(sink, args[options.rebootArg + 1])) { return 2; }
    }
    return Diagnose(args, options, DumpOrigin::Named);
}
