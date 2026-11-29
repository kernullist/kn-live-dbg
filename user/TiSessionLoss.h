#pragma once

#include <cstdint>
#include <string>

enum class TiLossRequest { None, Query, Stop };

struct TiSessionLoss
{
    uint64_t Generation = 0;
    TiLossRequest Sample = TiLossRequest::None;
    uint64_t SampleFileTime = 0;
    uint32_t Events = 0, LogBuffers = 0, RealTimeBuffers = 0;
    TiLossRequest Attempt = TiLossRequest::None;
    uint64_t AttemptFileTime = 0;
    uint32_t Win32Status = 0;
    bool IdentityMismatch = false;

    bool HasSample() const { return Sample != TiLossRequest::None; }
    bool LatestSucceeded() const { return Attempt != TiLossRequest::None && !Win32Status && !IdentityMismatch; }
    bool HasReportedLoss() const { return HasSample() && (Events || LogBuffers || RealTimeBuffers); }
};

std::wstring BuildTiSessionLossJson(const TiSessionLoss& loss);
