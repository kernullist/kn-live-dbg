#pragma once
#include "../shared/KnLiveDbgIoTrace.h"

namespace KnIoTrace
{
    constexpr U32 ReadMajor = 3;
    struct Transfer { U32 Flags; U64 Bytes; };

    template<class ReadInformation>
    Transfer PostTransfer(U32 major, U32 status, U32 length, ReadInformation readInformation)
    {
        // Reparse information can encode a pointer. Consult Information only
        // for a successful READ and retain a count within the submitted length.
        if (major == ReadMajor && status == 0)
        {
            const U64 bytes = readInformation();
            if (bytes <= length) return {HasStatus | HasBytes, bytes};
        }
        return {HasStatus, 0};
    }

    struct SignalWindow
    {
        U64 Begin, End;
        SignalSource Source;
    };

    // The fixture lock serializes all sets and the decision snapshot.
    // Always perform the original notification, including repeated calls.
    template<class Clock, class Notify>
    void SignalResume(bool observe, SignalWindow& first, SignalSource source, Clock now, Notify notify)
    {
        if (!observe || first.Source != NoSignal)
        {
            notify();
            return;
        }
        first.Begin = now();
        notify();
        first.End = now();
        first.Source = source;
    }

    template<class Publish>
    void RecordFirstSignal(const SignalWindow& first, Publish publish)
    {
        if (first.Source == NoSignal) return;
        publish(FirstSignalEntered, static_cast<U32>(first.Source), 0u, first.Begin);
        publish(FirstSignalReturned, 0u, 0u, first.End);
    }

    template<class Publish>
    void RecordPreWait(U64 entered, U64 returned, U32 status, U32 wake, bool polled,
        bool missingMdl, bool stopping, bool instanceStopping, Publish publish)
    {
        const U32 flags = wake | (polled ? PolledCancel : 0u) | (missingMdl ? MissingMdl : 0u) |
            (stopping ? FixtureStopping : 0u) | (instanceStopping ? InstanceStopping : 0u);
        publish(PreWaitEntered, 0u, 0u, entered);
        publish(PreWaitReturned, flags, status, returned);
    }

    // All calls in the driver hold the fixture spin lock. The client owns the
    // ring. Operations retain only scalar generation numbers across callbacks.
    struct Ring
    {
        Epoch Capture;
        U64 Frequency, Last, NextRequest, LossFlags;
        Event Events[Capacity];
        U32 SelectedVersion;

        U32 WireVersion() const { return SelectedVersion ? SelectedVersion : Version; }

        U64 BeginRequest()
        {
            if (NextRequest != ~U64{0}) return ++NextRequest;
            LossFlags |= LostRequest;
            return 0;
        }

        void Record(Event event)
        {
            if (event.Instance == 0) LossFlags |= LostInstance;
            if (event.Request == 0 || event.Instance == 0) return;
            if (Last == ~U64{0})
            {
                LossFlags |= LostSequence;
                return;
            }
            event.Sequence = ++Last;
            Events[(event.Sequence - 1) % Capacity] = event;
        }

        PageResult Select(const Query& query, Page& page) const
        {
            if (query.Magic != Magic || query.Size != sizeof(Query) ||
                query.Reserved != 0 || query.After > Last) return PageResult::BadQuery;
            if (query.Version != WireVersion()) return PageResult::WrongVersion;
            bool same = true, empty = true;
            for (U32 i = 0; i < 4; ++i)
            {
                if (query.Capture.Words[i] != Capture.Words[i]) same = false;
                if (query.Capture.Words[i] != 0) empty = false;
            }
            if (!same && !(empty && query.After == 0)) return PageResult::WrongEpoch;
            page = {};
            page.Magic = Magic;
            page.Version = WireVersion();
            page.Size = sizeof(Page);
            page.Capture = Capture;
            page.Frequency = Frequency;
            page.After = query.After;
            page.Last = Last;
            page.First = Last == 0 ? 0 : (Last <= Capacity ? 1 : Last - Capacity + 1);
            page.LossFlags = LossFlags;
            U64 cursor = query.After;
            if (page.First && cursor < page.First - 1) cursor = page.First - 1;
            while (page.Count < PageSize && cursor < Last)
            {
                page.Events[page.Count++] = Events[cursor % Capacity];
                ++cursor;
            }
            return PageResult::Returned;
        }

        bool Read(const Query& query, Page& page) const { return Select(query, page) == PageResult::Returned; }
    };

    // Each callback reserves its own slot using the existing PageStarted counter.
    // Publication occurs after unregister. Exhaustion never changes query results.
    inline PageReceipt* Reserve(PageLedger& ledger, U64 ordinal)
    {
        return ordinal && ordinal <= AuditLimit ? &ledger.Entries[ordinal - 1] : nullptr;
    }

    inline PageResult SelectPage(bool connected, bool caller, const Ring* ring, const Query& request,
        Page& page, PageReceipt* entry)
    {
        if (!connected) return PageResult::MissingClient;
        if (!caller) return PageResult::ForeignCaller;
        if (!ring) return PageResult::NoTrace;
        const auto result = ring->Select(request, page);
        if (entry && result == PageResult::WrongVersion &&
            request.Version >= Version && request.Version <= SignalVersion)
            entry->RejectedVersion = request.Version;
        return result;
    }

    inline void RecordReceipt(PageReceipt* entry, PageResult result, U32 status, const Page* delivered)
    {
        if (!entry) return;
        entry->Reason = result;
        entry->Status = status;
        if (result != PageResult::Returned || status || !delivered) return;
        entry->ReturnedBytes = sizeof(Page);
        const auto bytes = reinterpret_cast<const unsigned char*>(delivered);
        for (U32 n = 0; n < HeaderBytes; ++n) entry->Header[n] = bytes[n];
    }
}
