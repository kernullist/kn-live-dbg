#pragma once

#include "KnLiveDbgIoctl.h"
#include <stddef.h>

// This transport is shared by the three existing drain operations.
// No allocation, callback, handle resolution or I/O under the ring lock.
namespace timeline_drain
{
    using Counters = KNDBG_TIMELINE_DRAIN_COUNTERS;
    using Request = KNDBG_TIMELINE_COUNTER_DRAIN_REQUEST;
    using Response = KNDBG_TIMELINE_DRAIN_RESPONSE;
    constexpr unsigned Header = sizeof(Response) - sizeof(KNDBG_TIMELINE_EVENT_RECORD);
    static_assert(Header == 32 && sizeof(KNDBG_TIMELINE_DRAIN_REQUEST) == 8 &&
        sizeof(KNDBG_TIMELINE_REFERENCE_DRAIN_REQUEST) == 16 && sizeof(Request) == 24 &&
        sizeof(Counters) == 40, "timeline drain wire sizes");
    static_assert(sizeof(KNDBG_TIMELINE_EVENT_RECORD) % 8 == 0 &&
        sizeof(KNDBG_TIMELINE_FILE_EVENT) % 8 == 0 && sizeof(KNDBG_TIMELINE_REFERENCE_EVENT) % 8 == 0,
        "aligned counters after every row type");

    inline Counters Start(KNDBG_UINT64 generation)
    {
        return {sizeof(Counters), KNDBG_TIMELINE_DRAIN_COUNTERS_VERSION, generation, 0, 0, 0};
    }

    inline void Reset(Counters& counters)
    {
        // Zero is reserved. Never recycle a generation after wrap.
        counters = Start(counters.Generation ? counters.Generation + 1 : 0);
    }

    inline Request MakeRequest(unsigned limit, bool compare, KNDBG_UINT64 handle, bool extended)
    {
        Request request{};
        request.Drain.Size = extended ? sizeof(Request) : compare ?
            sizeof(KNDBG_TIMELINE_REFERENCE_DRAIN_REQUEST) : sizeof(KNDBG_TIMELINE_DRAIN_REQUEST);
        request.Drain.MaxEvents = limit;
        request.ReferenceHandle = compare ? handle : 0;
        request.Version = extended ? KNDBG_TIMELINE_DRAIN_COUNTERS_VERSION : 0;
        return request;
    }

    // The caller has checked the common request header and supplied an
    // aligned system buffer. Keep the legacy non-reference padding rule.
    inline bool ParseRequest(const void* buffer, unsigned input, bool compare, bool& extended)
    {
        extended = false;
        if (!buffer || input < sizeof(KNDBG_TIMELINE_DRAIN_REQUEST)) { return false; }
        const auto& request = *static_cast<const KNDBG_TIMELINE_DRAIN_REQUEST*>(buffer);
        if (request.Size == sizeof(Request))
        {
            if (input != sizeof(Request)) { return false; }
            const auto& detail = *static_cast<const Request*>(buffer);
            if (detail.Version != KNDBG_TIMELINE_DRAIN_COUNTERS_VERSION || detail.Reserved ||
                (!compare && detail.ReferenceHandle)) { return false; }
            extended = true;
            return true;
        }
        return compare ? input == sizeof(KNDBG_TIMELINE_REFERENCE_DRAIN_REQUEST) && request.Size == input :
            request.Size == sizeof(KNDBG_TIMELINE_DRAIN_REQUEST) && input >= request.Size;
    }

    inline unsigned Capacity(unsigned bytes, unsigned stride, bool extended)
    {
        const unsigned fixed = Header + (extended ? static_cast<unsigned>(sizeof(Counters)) : 0u);
        return bytes < fixed || !stride ? 0 : (bytes - fixed) / stride;
    }

    inline bool Consistent(const Counters& c, KNDBG_UINT64 next, KNDBG_UINT64 remaining,
        KNDBG_UINT64 dropped, KNDBG_UINT64 rows)
    {
        return c.Size == sizeof(Counters) && c.Version == KNDBG_TIMELINE_DRAIN_COUNTERS_VERSION &&
            c.Generation && remaining <= KNDBG_TIMELINE_MAX_CAPACITY && next > remaining &&
            c.Overwritten <= dropped && c.ThreadShed == dropped - c.Overwritten &&
            c.Drained >= rows && c.Drained < next - remaining &&
            c.Overwritten == next - remaining - 1 - c.Drained;
    }

    // A truncated extension must never turn into a retry of a destructive
    // read. Validate the complete extent before addressing the trailer.
    inline bool ReadCounters(const void* buffer, unsigned received, unsigned maximum,
        unsigned stride, Counters& result)
    {
        if (!buffer || received < Header + sizeof(Counters) || received > KNDBG_MAX_TRANSFER_SIZE ||
            (stride != sizeof(KNDBG_TIMELINE_EVENT_RECORD) && stride != sizeof(KNDBG_TIMELINE_FILE_EVENT) &&
             stride != sizeof(KNDBG_TIMELINE_REFERENCE_EVENT))) { return false; }
        const auto& response = *static_cast<const Response*>(buffer);
        const auto payload = received - Header - sizeof(Counters);
        if (response.Size != received || response.Reserved || response.Count > maximum ||
            payload % stride || payload / stride != response.Count) { return false; }
        const auto* rows = static_cast<const KNDBG_UINT8*>(buffer) + Header;
        const auto& state = *reinterpret_cast<const Counters*>(rows + payload);
        if (!Consistent(state, response.NextSequence, response.Remaining, response.Dropped, response.Count))
            { return false; }
        const auto first = response.NextSequence - response.Remaining - response.Count;
        for (unsigned i = 0; i < response.Count; ++i)
        {
            const auto* row = reinterpret_cast<const KNDBG_TIMELINE_EVENT_RECORD*>(rows + i * stride);
            if (row->Sequence != first + i) { return false; }
        }
        result = state;
        return true;
    }
}
