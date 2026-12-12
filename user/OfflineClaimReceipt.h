#pragma once

#include "OfflineModelProtocol.h"
#include "ContentHash.h"
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <string_view>

namespace offline_model
{
    enum class ReceiptKind : uint32_t { CpuDecode = 1, TestProbe = 2 };

    // Fixed little-endian x64 frame. Only the three candidate token scores
    // leave the worker. No general vocabulary, prompt text or model path.
    struct ClaimReceipt
    {
        uint32_t Magic = 0x31524e4b; // KNR1
        uint32_t ProcessId = 0;
        uint64_t Created100ns = 0;
        uint64_t ModelBytes = 0;
        ReceiptKind Kind{};
        uint32_t TokenIds[3]{};
        float Logits[3]{};
        ClaimReply Reply{};
        char ModelSha256[64]{};
        char AdmissionSha256[64]{};
    };
    static_assert(sizeof(ClaimReceipt) == 256 && offsetof(ClaimReceipt, Reply) == 52 &&
                  offsetof(ClaimReceipt, ModelSha256) == 128);

    inline ClaimChoice SelectChoice(const float* scores)
    {
        if (scores[0] > scores[1] && scores[0] > scores[2]) { return ClaimChoice::Support; }
        if (scores[1] > scores[0] && scores[1] > scores[2]) { return ClaimChoice::Refute; }
        return ClaimChoice::Abstain;
    }

    inline bool ConsistentChoice(const ClaimReceipt& record)
    {
        for (size_t i = 0; i < 3; ++i)
        {
            if (record.TokenIds[i] > INT32_MAX || !std::isfinite(record.Logits[i])) { return false; }
            for (size_t j = 0; j < i; ++j)
            {
                if (record.TokenIds[i] == record.TokenIds[j]) { return false; }
            }
        }
        return record.Reply.Choice == SelectChoice(record.Logits);
    }

    // The worker independently reads the inherited file. Hash the same handle
    // the decoder will use, before constructing its buffered stream.
    inline bool StartClaimReceipt(HANDLE model, std::string_view admission, ReceiptKind kind, ClaimReceipt& record)
    {
        if (admission.size() != sizeof(record.AdmissionSha256) ||
            admission.find_first_not_of("0123456789abcdef") != std::string_view::npos) { return false; }
        std::copy(admission.begin(), admission.end(), record.AdmissionSha256);
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) { return false; }
        record.ProcessId = GetCurrentProcessId();
        record.Created100ns = (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        record.Kind = kind;
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(model, &size) || size.QuadPart <= 0 || size.QuadPart > 512ll * 1024 * 1024 ||
            !SetFilePointerEx(model, {}, nullptr, FILE_BEGIN)) { return false; }
        ContentHash hash;
        std::vector<uint8_t> buffer(65536);
        for (;;)
        {
            DWORD count = 0;
            if (!ReadFile(model, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) { return false; }
            if (!count) { break; }
            record.ModelBytes += count;
            if (record.ModelBytes > static_cast<uint64_t>(size.QuadPart) || !hash.Add(buffer.data(), count)) { return false; }
        }
        const auto digest = hash.Finish();
        if (record.ModelBytes != static_cast<uint64_t>(size.QuadPart) || digest.size() != sizeof(record.ModelSha256) ||
            !SetFilePointerEx(model, {}, nullptr, FILE_BEGIN)) { return false; }
        for (size_t i = 0; i < digest.size(); ++i) { record.ModelSha256[i] = static_cast<char>(digest[i]); }
        return true;
    }
}
