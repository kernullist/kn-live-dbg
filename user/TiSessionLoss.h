#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <tuple>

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

// Counts of callback records in one subscription. Loss notifications can
// describe multiple lost items and are included in Records.
struct TiExcludedCallbacks
{
    uint64_t Generation = 0;
    uint64_t Records = 0;
    uint64_t LostEvent = 0, LostBuffer = 0, LostFile = 0;

    bool HasLossNotice() const { return LostEvent || LostBuffer || LostFile; }
};

std::wstring BuildTiExcludedCallbacksJson(const TiExcludedCallbacks& counts);

struct TiRingProcessor
{
    uint64_t Generation = 0;
    uint16_t LoggerId = 0, Processor = 0;
    bool Indexed = false;

    bool operator<(const TiRingProcessor& other) const
    {
        return std::tie(Generation, LoggerId, Indexed, Processor) <
            std::tie(other.Generation, other.LoggerId, other.Indexed, other.Processor);
    }
};

struct TiRemovalCounts
{
    uint32_t Overflow = 0, Cleared = 0;
};

// Assigned sequences unavailable to one reader between two observations.
struct TiReaderGap
{
    uint64_t FirstSequence = 0, LastSequence = 0, OutsideHistory = 0;
    TiRemovalCounts WithoutHeader;
    std::map<TiRingProcessor, TiRemovalCounts> ByProcessor;
};

std::wstring BuildTiReaderGapJson(const TiReaderGap& gap);
