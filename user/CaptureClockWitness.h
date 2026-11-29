#pragma once

#include "EtlCaptureStatement.h"
#include "EvidenceOrigin.h"
#include <map>

namespace etl_profile
{
    inline constexpr size_t MaxClockWitnessBytes = 32768;

    inline bool ValidClockId(const std::wstring& value)
    {
        return EvidenceOrigin::Id(value) && value.find_first_not_of(L'0') != value.npos;
    }

    struct ClockExchange
    {
        uint64_t SourceMs = 0, SendQpc = 0, ReceiveQpc = 0;
        // Native QPC samples fit in a nonnegative signed 64-bit counter.
        uint64_t Earliest() const { return SendQpc ? SendQpc - 1 : 0; }
        uint64_t Latest() const { return ReceiveQpc + 1; }
    };

    struct CaptureClockBracket
    {
        std::wstring CollectorScope, BootId;
        uint64_t NativeEpoch = 0;
        ClockExchange Before, After;
    };

    struct CaptureClockWitness
    {
        const wchar_t* Status = L"statement_unavailable";
        std::wstring FileSha256, KeySha256, ClaimsJson;
        std::optional<bool> SignatureValid;
        std::map<std::wstring, CaptureClockBracket> Brackets;
    };

    CaptureClockWitness VerifyCaptureClockWitness(const std::vector<uint8_t>& bytes, const StatementAuthority& key);
    CaptureClockWitness ReadCaptureClockWitness(const std::wstring& path, const StatementAuthority& key);
}
