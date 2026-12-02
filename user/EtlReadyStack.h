#pragma once
#include "EtlBuildEvidence.h"
#include "EtlReadyOrigin.h"
#include <string>

namespace etl_profile
{
    inline constexpr GUID StackWalkProvider = {0xdef2fe46, 0x7bd6, 0x4b80, {0xbd, 0x94, 0xf5, 0x7f, 0xe2, 0x0d, 0x0c, 0xe3}};

    // StackWalk_Event contains the trigger QPC, PID, TID, then up to 192 pointer-sized frames.
    struct InlineStack
    {
        ScheduleRef at{};
        uint32_t pid = 0, tid = 0;
        uint16_t length = 0, count = 0;
        uint8_t width = 0;
        std::array<uint8_t, 16 + 192 * 8> bytes{};
        const wchar_t* issue = nullptr;
    };

    struct ReadyStack
    {
        std::array<InlineStack, 4> candidates{};
        uint32_t triggers = 0, inlineRecords = 0, otherStackRecords = 0, unplaced = 0, matches = 0;
        uint32_t firstOtherTrigger = 0;
        void Observe(const EVENT_RECORD& event, uint32_t record, const ReadyOrigin& origin);
        const wchar_t* Relation(bool clock, bool gap) const;
        std::wstring Json(const ReadyOrigin& origin, const ImageIndex& images, const BuildIndex& builds,
            const ThreadIndex& threads, const ScheduleHistory& history, bool clock, bool gap) const;
    };
}
