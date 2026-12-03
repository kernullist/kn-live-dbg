#pragma once

#include "EtlProfileRecord.h"
#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace etl_platform::kernel_records
{
    inline bool EqualName(std::wstring_view value, std::wstring_view expected)
    {
        return value.size() == expected.size() && (value.empty() || CompareStringOrdinal(value.data(), static_cast<int>(value.size()),
            expected.data(), static_cast<int>(expected.size()), TRUE) == CSTR_EQUAL);
    }

    struct PathProof
    {
        const wchar_t* basis = nullptr;
        ULONG system = 0, volume = 0;
    };

    class KernelPaths
    {
        struct Pair { ULONG record; USHORT logger; bool system, decoded; std::wstring first, second; };
        std::vector<Pair> pairs;
        bool overflow = false;

        static std::wstring Normalize(std::wstring value)
        {
            std::replace(value.begin(), value.end(), L'/', L'\\');
            if (value.size() >= 7 && value[5] == L':' && value[6] == L'\\' &&
                (value.compare(0, 4, L"\\??\\") == 0 || value.compare(0, 4, L"\\\\?\\") == 0))
            { value.erase(0, 4); }
            while (!value.empty() && value.back() == L'\\') { value.pop_back(); }
            return value;
        }

        static bool Rooted(const std::wstring& value)
        {
            const bool drive = value.size() >= 3 && ((value[0] >= L'A' && value[0] <= L'Z') ||
                (value[0] >= L'a' && value[0] <= L'z')) && value[1] == L':' && value[2] == L'\\';
            if (value.empty() || !(drive || (value.front() == L'\\' && value.size() > 1 && value[1] != L'\\'))) { return false; }
            size_t start = 0;
            while (start < value.size())
            {
                const auto end = value.find(L'\\', start);
                const auto part = std::wstring_view(value).substr(start, end == value.npos ? value.size() - start : end - start);
                if (part == L"." || part == L"..") { return false; }
                if (end == value.npos) { break; }
                start = end + 1;
            }
            return true;
        }

    public:
        // These two SysConfig string events are written by the ETL merger.
        // Store their original logger and never resolve a path on the reader PC.
        static constexpr GUID Provider = {0x9b79ee91, 0xb5fd, 0x41c0, {0xa2,0x43,0x42,0x48,0xe2,0x66,0xe9,0xd0}};
        bool Observe(const EVENT_RECORD& event, ULONG ordinal)
        {
            const auto& h = event.EventHeader;
            const auto op = h.EventDescriptor.Opcode;
            if (!IsEqualGUID(h.ProviderId, Provider) || (op != 33 && op != 35)) { return false; }
            if (pairs.size() >= 512) { overflow = true; return false; }
            Pair row{ordinal, event.BufferContext.LoggerId, op == 33, false, {}, {}};
            if (etl_profile::ClassicPointerWidth(h, 0) && event.UserData && event.UserDataLength && !(event.UserDataLength % 2))
            {
                std::wstring fields(event.UserDataLength / 2, L'\0');
                std::memcpy(fields.data(), event.UserData, event.UserDataLength);
                const auto split = fields.find(L'\0');
                if (split != fields.npos && split + 1 < fields.size() && fields.find(L'\0', split + 1) == fields.size() - 1)
                {
                    row.first = Normalize(fields.substr(0, split));
                    row.second = Normalize(fields.substr(split + 1, fields.size() - split - 2));
                    row.decoded = !row.system || (Rooted(row.first) && Rooted(row.second) &&
                        EqualName(row.first, row.second + L"\\System32"));
                }
            }
            pairs.push_back(std::move(row));
            return pairs.back().decoded;
        }

        PathProof Resolve(std::wstring_view imagePath, USHORT logger) const
        {
            const auto sep = imagePath.find_last_of(L"\\/");
            if (sep == imagePath.npos || overflow) { return {}; }
            const auto dir = Normalize(std::wstring(imagePath.substr(0, sep)));
            if (!Rooted(dir)) { return {}; }
            const bool alias = EqualName(dir, L"\\SystemRoot\\System32");
            const Pair* sys = nullptr;
            for (const auto& row : pairs)
            {
                if (!row.system || row.logger != logger) { continue; }
                if (!row.decoded || (sys && !EqualName(sys->first, row.first))) { return {}; }
                if (!sys) { sys = &row; }
            }
            if (!sys) { return alias ? PathProof{L"system_root_alias"} : PathProof{}; }
            if (EqualName(sys->first, dir)) { return {L"recorded_system_directory", sys->record}; }
            const Pair* mapping = nullptr;
            bool ambiguous = false;
            for (const auto& row : pairs)
            {
                if (row.system || row.logger != logger) { continue; }
                if (!row.decoded) { return {}; }
                const auto n = row.first.size();
                if (!n || n > dir.size() || (n < dir.size() && dir[n] != L'\\') ||
                    !EqualName(std::wstring_view(dir).substr(0, n), row.first)) { continue; }
                if (!mapping || n > mapping->first.size()) { mapping = &row; ambiguous = false; }
                else if (n == mapping->first.size() && !EqualName(mapping->second, row.second)) { ambiguous = true; }
            }
            if (mapping)
            {
                if (!ambiguous && EqualName(mapping->second + dir.substr(mapping->first.size()), sys->first))
                { return {L"recorded_volume_mapping", sys->record, mapping->record}; }
                return {};
            }
            return alias ? PathProof{L"recorded_system_root", sys->record} : PathProof{};
        }
    };
}
