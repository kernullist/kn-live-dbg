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
    constexpr uint32_t Protocol = 1;

    // A local protocol between two instances of the same pinned x64 executable.
    // The code follows Input on stdin. The raw recording has its own file lease.
    struct Input
    {
        uint64_t Base, Root, BeginIp, EndIp, BeginTick, EndTick;
        uint32_t Version, Family, Model, Stepping, NonRoot, CodeSize;
    };

    enum class Gap : uint32_t
    {
        None, Cpu, Sync, Packet, Overflow, Discontinuity, Clock, Paging, Mode,
        Boundary, Code, Decode, Budget, UnusedDecisions, Unsupported
    };

    struct Result
    {
        uint32_t Version, Packets, Offset, Decisions, Count;
        Gap Reason;
    };

    enum class Kind : uint32_t { Other, Call, Jump, Taken, NotTaken };

    struct Step
    {
        uint64_t Ip;
        uint32_t Size;
        Kind Class;
        uint8_t Bytes[16];
    };

    static_assert(sizeof(Input) == 72 && sizeof(Result) == 24 && sizeof(Step) == 32);
    constexpr size_t MaxReply = sizeof(Result) + MaxSteps * sizeof(Step);

    bool Decode(std::vector<uint8_t>& trace, const Input& input, const uint8_t* code,
        Result& result, std::vector<Step>& steps);
    bool CrossCheck(const std::vector<uint8_t>& trace, const Input& input, const uint8_t* code,
        Result& result, std::vector<Step>& steps);
}
