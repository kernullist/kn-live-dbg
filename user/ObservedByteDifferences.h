#pragma once

#include "BoundedObservationJson.h"

// Both byte vectors describe the same requested range in their own original.
// Offsets are relative to its start. Adjacent differing bytes form one run.
inline std::wstring ObservedByteDifferenceFields(const std::vector<uint8_t>& left, const std::vector<uint8_t>& right)
{
    using bounded_observation_json::N;
    if (left.empty() || left.size() != right.size())
        { return L",\"observed_bytes_equal\":null,\"differing_byte_count\":null,\"differing_ranges\":null"; }
    size_t differences = 0;
    std::wstring ranges = L"[";
    for (size_t i = 0; i < left.size();)
    {
        if (left[i] == right[i]) { ++i; continue; }
        const auto start = i++;
        while (i < left.size() && left[i] != right[i]) { ++i; }
        if (differences) { ranges += L","; }
        differences += i - start;
        ranges += L"{\"offset\":" + N(start) + L",\"length\":" + N(i - start) + L"}";
    }
    return L",\"observed_bytes_equal\":" + bounded_observation_json::B(differences == 0) +
        L",\"differing_byte_count\":" + N(differences) + L",\"differing_ranges\":" + ranges + L"]";
}
