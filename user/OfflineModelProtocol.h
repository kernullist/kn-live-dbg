#pragma once

#include <cstdint>

namespace offline_model
{
    inline constexpr uint32_t MaxInputBytes = 8192;
    inline constexpr int32_t MaxContextTokens = 1536;
    inline constexpr int32_t MaxGeneratedTokens = 96;
    inline constexpr uint32_t MaxTextBytes = 16384;

    // Local x64 protocol. The header is followed by exactly TextBytes of UTF-8.
    struct Reply
    {
        uint32_t Magic = 0x31494e4b; // KNI1
        uint32_t PromptTokens = 0;
        uint32_t GeneratedTokens = 0;
        uint32_t ReachedTokenLimit = 0;
        uint32_t TextBytes = 0;
    };
    static_assert(sizeof(Reply) == 20);
}
