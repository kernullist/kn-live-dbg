#pragma once

#include "BoundedObservationJson.h"
#include "DumpObservationSource.h"
#include <limits>
#include <map>
#include <string_view>

namespace dump_image
{
    using Object = bounded_observation_json::IndexedObject;

    inline bool Digest(const std::wstring& value)
    {
        return value.size() == 64 && value.find_first_not_of(L"0123456789abcdef") == std::wstring::npos;
    }

    template<class T>
    bool Decimal(std::wstring_view text, T& out)
    {
        if (text.empty() || text.size() > 20 || (text.size() > 1 && text.front() == L'0'))
        {
            return false;
        }
        uint64_t value = 0;
        for (const auto c : text)
        {
            if (c < L'0' || c > L'9' || value > (UINT64_MAX - (c - L'0')) / 10)
            {
                return false;
            }
            value = value * 10 + (c - L'0');
        }
        if (value > (std::numeric_limits<T>::max)())
        {
            return false;
        }
        out = static_cast<T>(value);
        return true;
    }

    template<class T>
    bool Scalar(const Object& object, const wchar_t* key, T& value)
    {
        std::wstring raw;
        return object.Raw(key, &raw) && Decimal(raw, value);
    }

    template<class T>
    bool OptionalNumber(const Object& object, const wchar_t* key, std::optional<T>& value, bool quoted = false)
    {
        std::wstring raw;
        if (!object.Raw(key, &raw))
        {
            return false;
        }
        value.reset();
        if (raw == L"null")
        {
            return true;
        }
        return Decimal(quoted ? object.String(key) : raw, value.emplace());
    }

    // A v1 report retains digests of opening reads, not the physical run
    // inventory. Validate a one-to-one assignment of observed frames only.
    struct FileLayout
    {
        uint64_t Size = 0;
        std::optional<uint64_t> RootFrame;
        std::map<uint64_t, std::optional<uint64_t>> PhysicalFrames;
        std::map<uint64_t, uint64_t> FileFrames;

        bool Accept(uint64_t address, uint32_t length, std::optional<uint64_t> offset)
        {
            constexpr uint64_t page = 4096;
            if (address >= (1ull << 52) || !length || length > page - address % page)
            {
                return false;
            }
            std::optional<uint64_t> frame;
            if (offset)
            {
                if (*offset < DumpInitializationObservation::HeaderBytes || *offset % page != address % page ||
                    Size < page || *offset - *offset % page > Size - page)
                {
                    return false;
                }
                frame = *offset / page;
                if (FileFrames.emplace(*frame, address / page).first->second != address / page)
                {
                    return false;
                }
            }
            return PhysicalFrames.emplace(address / page, frame).first->second == frame;
        }
    };

    bool ParseDumpOpening(const std::wstring& json, const std::wstring& source, uint32_t levels,
        DumpInitializationObservation& observed, FileLayout& layout);
}
