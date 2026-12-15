#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace intel_pt
{
    constexpr uint32_t MaxTrace = 64 * 1024;
    constexpr uint32_t MaxCode = 4096;
    constexpr uint32_t MaxSteps = 4096;
    constexpr uint32_t MaxPackets = 8192;
    constexpr uint32_t Protocol = 3;
    constexpr uint32_t MaxWindows = 8;

    // One pair of producer samples per enabled interval in a single recording.
    struct CodeWindow
    {
        uint64_t Base, BeginIp, EndIp, BeginTick, EndTick;
        uint32_t CodeOffset, CodeSize;
    };

    struct Input
    {
        uint64_t Root;
        uint32_t Version, Family, Model, Stepping, NonRoot, WindowCount;
        CodeWindow Windows[MaxWindows];
    };

    // The raw recording travels on a read-only handle. Only the selected
    // versions fit in the remaining space in the fixed worker input frame.
    constexpr size_t MaxImage = 8192 - sizeof(Input);
    inline uint32_t ImageBytes(const Input& in)
    {
        if (in.Version != Protocol || !in.WindowCount || in.WindowCount > MaxWindows) return 0;
        uint32_t size = 0;
        for (uint32_t i = 0; i < in.WindowCount; ++i)
        {
            const auto& w = in.Windows[i];
            if (!w.CodeSize || w.CodeSize > MaxCode || w.CodeOffset > size ||
                w.CodeSize > MaxImage - w.CodeOffset || w.BeginTick >= w.EndTick || w.EndTick >= (1ull << 56) ||
                (i && in.Windows[i-1].EndTick >= w.BeginTick)) return 0;
            if (w.CodeOffset == size) size += w.CodeSize;
            else
            {
                // Repeated versions can use an earlier whole image, never
                // bytes that straddle the end of another selected version.
                uint32_t j = 0;
                while (j < i && (in.Windows[j].CodeOffset != w.CodeOffset ||
                    in.Windows[j].CodeSize != w.CodeSize)) ++j;
                if (j == i) return 0;
            }
        }
        return size;
    }

    enum class Gap : uint32_t
    {
        None, Cpu, Sync, Packet, Overflow, Discontinuity, Clock, Paging, Mode,
        Boundary, Code, Decode, Budget, UnusedDecisions, Unsupported, Target
    };

    struct WindowResult
    {
        // Exclusive cumulative counts and byte offsets in the original stream.
        uint32_t EndStep, EndOutcome, BeginTscOffset, ResumeOffset, EndTscOffset, DisableOffset;
    };

    struct Result
    {
        uint32_t Version, Packets, Offset, Outcomes, Count;
        Gap Reason;
        WindowResult Windows[MaxWindows];
    };

    enum class Kind : uint32_t
    {
        Other, Call, Jump, Taken, NotTaken, IndirectCall, IndirectJump, ReturnTip, ReturnTnt
    };

    inline bool UsesTip(Kind kind)
    {
        return kind == Kind::IndirectCall || kind == Kind::IndirectJump || kind == Kind::ReturnTip;
    }

    inline bool UsesTnt(Kind kind)
    {
        return kind == Kind::Taken || kind == Kind::NotTaken || kind == Kind::ReturnTnt;
    }

    struct Step
    {
        uint64_t Ip;
        uint32_t Size;
        Kind Class;
        uint8_t Bytes[16];
        uint64_t Target;
        uint32_t TipOffset, TipBytes;
    };

    static_assert(sizeof(Input) == 416 && sizeof(Result) == 216 && sizeof(Step) == 48);
    constexpr size_t MaxReply = sizeof(Result) + MaxSteps * sizeof(Step);

    bool Decode(std::vector<uint8_t>& trace, const Input& input, const uint8_t* code,
        Result& result, std::vector<Step>& steps);
    bool CrossCheck(const std::vector<uint8_t>& trace, const Input& input, const uint8_t* code,
        Result& result, std::vector<Step>& steps);
}
