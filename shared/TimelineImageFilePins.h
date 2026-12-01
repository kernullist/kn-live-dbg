#pragma once

#include "KnLiveDbgIoctl.h"
#include <stddef.h>

namespace timeline_image_files
{
    constexpr unsigned MaxPins = 32;

    // The caller owns the ring lock. An index is internal to a ring slot and
    // is valid only for the sequence that installed it. Clear at every reset.
    template <typename Object>
    struct Pins
    {
        struct Entry { Object File; KNDBG_UINT64 Sequence; };
        Entry Entries[MaxPins]{};
        unsigned Next = 0;

        Object Put(KNDBG_UINT64 sequence, Object owned, KNDBG_UINT32& slot)
        {
            auto& entry = Entries[Next];
            const auto replaced = entry.File;
            entry = {owned, sequence};
            slot = Next + 1;
            Next = (Next + 1) % MaxPins;
            return replaced;
        }

        Object Take(KNDBG_UINT64 sequence, KNDBG_UINT32 slot)
        {
            if (!slot || slot > MaxPins) { return {}; }
            auto& entry = Entries[slot - 1];
            if (entry.Sequence != sequence) { return {}; }
            const auto result = entry.File;
            entry = {};
            return result;
        }

        template <typename Release>
        void Clear(Release release)
        {
            for (auto& entry : Entries)
            {
                if (entry.File) { release(entry.File); }
                entry = {};
            }
            Next = 0;
        }
    };

    constexpr unsigned IdInformationBytes = 24;

    inline unsigned CompareStreams(const void* atLoad, const void* current, const void* reference, bool cleaned)
    {
        if (cleaned) { return KNDBG_IMAGE_STREAM_CLEANUP; }
        if (!atLoad || !current || !reference) { return KNDBG_IMAGE_STREAM_UNAVAILABLE; }
        if (atLoad != current) { return KNDBG_IMAGE_STREAM_CHANGED; }
        return current == reference ? KNDBG_IMAGE_STREAM_SAME : KNDBG_IMAGE_STREAM_DIFFERENT;
    }

    inline bool ValidDrain(const KNDBG_TIMELINE_DRAIN_RESPONSE& response, unsigned received, unsigned maximum, bool reference = false)
    {
        const auto header = offsetof(KNDBG_TIMELINE_DRAIN_RESPONSE, Events);
        if (received < header || received > KNDBG_MAX_TRANSFER_SIZE || response.Size != received ||
            response.Reserved || response.Count > maximum) { return false; }
        const auto payload = received - header;
        const auto stride = reference ? sizeof(KNDBG_TIMELINE_REFERENCE_EVENT) : sizeof(KNDBG_TIMELINE_FILE_EVENT);
        return payload % stride == 0 && payload / stride == response.Count;
    }

    inline bool ValidSample(KNDBG_UINT32 type, KNDBG_UINT32 flags, KNDBG_UINT64 object, const KNDBG_IMAGE_FILE_QUERY& q)
    {
        const bool requested = type == KNDBG_TIMELINE_EVENT_IMAGE_LOAD && (flags & KNDBG_TIMELINE_IMAGE_FLAG_FILE_ID_REQUESTED);
        if (q.Reserved || q.State > KNDBG_IMAGE_FILE_QUERIED || requested != (q.State != KNDBG_IMAGE_FILE_NOT_REQUESTED))
            { return false; }
        if (requested && ((q.State == KNDBG_IMAGE_FILE_NO_OBJECT) != (object == 0) ||
            (object && !(flags & KNDBG_TIMELINE_IMAGE_FLAG_EXTENDED)))) { return false; }
        if (q.State != KNDBG_IMAGE_FILE_QUERIED && (q.BeginUtc || q.EndUtc || q.NtStatus || q.ReturnedBytes)) { return false; }
        if (q.State == KNDBG_IMAGE_FILE_QUERIED && !q.NtStatus && q.ReturnedBytes == IdInformationBytes) { return true; }
        if (q.VolumeSerial) { return false; }
        for (auto byte : q.FileId) { if (byte) { return false; } }
        return true;
    }
}
