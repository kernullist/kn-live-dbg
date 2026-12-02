#pragma once
#include "EtlFileLifetime.h"
#include <array>
#include <utility>

namespace etl_file_lifetime
{
    struct DirectoryDriver
    {
        uint32_t selected, marker;
        bool fileTerminals;
        DirectoryDriver(uint32_t first, uint32_t last, bool ends) : selected(first), marker(last), fileTerminals(ends) {}
        void Observe(PEVENT_RECORD event, uint32_t ordinal);
        void ObserveContext(PEVENT_RECORD event, uint32_t ordinal);
        bool Complete() const;
        std::wstring Json() const;

    private:
        struct Edge
        {
            uint32_t record = 0, incoming = 0, outgoing = 0;
            int64_t tick = 0;
            uint32_t cpu = 0;
            uint16_t logger = 0;
            std::wstring Json() const;
        };
        struct Context
        {
            Record stack;
            uint32_t stackPid = 0, stackTid = 0, frames = 0, stacks = 0, triggers = 0, unplacedStacks = 0;
            bool verified = false;
            Edge before, after;
            std::wstring Json() const;
        };
        struct Point
        {
            Record source;
            uint32_t group = 0, token = 0, match = 0, major = 0, minor = 0;
            Context context;
        };
        struct Packet { uint64_t value; uint32_t first, token; bool completed; };
        struct FileEnd
        {
            Record source;
            uint32_t token;
            bool manifest;
            std::optional<uint32_t> information;
        };
        void ObserveFileEnd(PEVENT_RECORD event, uint32_t ordinal);
        Record opening, closing;
        std::array<uint32_t, 5> counts{};
        std::vector<Packet> packets;
        std::vector<std::pair<uint64_t, uint32_t>> identities;
        std::vector<Point> points;
        std::vector<size_t> calls;
        std::vector<FileEnd> ends;
        std::array<uint32_t, 2> endCounts{}, unplacedEnds{};
        bool endLimit = false;
        uint32_t unplaced = 0;
        bool overflow = false;
    };
}
