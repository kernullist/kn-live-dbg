#pragma once

#include "EtlProfileRecord.h"
#include <cstddef>

namespace etl_profile
{
    // Versions 2-4 end at byte 24. The 64-bit v5 form retains the scheduler
    // fields used for interval reconstruction and adds four opaque bytes.
    struct SwitchFields
    {
        uint32_t newTid, oldTid;
        int8_t newPriority, oldPriority;
        uint8_t previousCState;
        int8_t spare, oldWaitReason, modeOrFlags, oldState, idealProcessor;
        uint32_t newWaitTime, reserved, v5Tail;
    };

    static_assert(sizeof(SwitchFields) == 28 && offsetof(SwitchFields, modeOrFlags) == 13 &&
        offsetof(SwitchFields, newWaitTime) == 16 && offsetof(SwitchFields, v5Tail) == 24);

    struct SwitchEvent : RecordEnvelope
    {
        SwitchFields fields;
        uint8_t version;
    };

    inline Match DecodeSwitch(const EVENT_RECORD& event, SwitchEvent* output)
    {
        const auto& h = event.EventHeader;
        const auto& d = h.EventDescriptor;
        if (!IsEqualGUID(h.ProviderId, ThreadProvider) || d.Opcode != 36) { return Match::Other; }
        if (d.Version < 2 || d.Version > 5) { return Match::Unsupported; }
        const auto width = ClassicPointerWidth(h, d.Version);
        const bool v5 = d.Version == 5;
        const auto length = v5 ? sizeof(SwitchFields) : offsetof(SwitchFields, v5Tail);
        if (!width || (v5 && width != 8) || !event.UserData || event.UserDataLength != length ||
            (event.ExtendedDataCount && !event.ExtendedData)) { return Match::Unsupported; }
        if (output)
        {
            *output = {};
            ReadEnvelope(event, width, *output);
            output->version = d.Version;
            std::memcpy(&output->fields, event.UserData, length);
        }
        return Match::Decoded;
    }
}
