#include "TimelineSelfTest.h"

#include "SnapshotDiff.h"
#include "SnapshotJson.h"
#include "DeviceClient.h"
#include "TimelineDashboard.h"
#include "TimelineStore.h"
#include "TimelineDrainTiming.h"

#include "../shared/KnLiveDbgIoctl.h"
#include "../shared/TimelineDrainCounters.h"

#include <algorithm>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
    struct SelfTestContext
    {
        uint32_t Passed = 0;
        uint32_t Failed = 0;
    };

    void Check(
        SelfTestContext* context,
        bool condition,
        const wchar_t* name)
    {
        do
        {
            if (context == nullptr)
            {
                break;
            }

            if (condition)
            {
                ++context->Passed;
                std::wcout << L"[timeline.selftest] PASS " << name << L"\n";
            }
            else
            {
                ++context->Failed;
                std::wcerr << L"[timeline.selftest] FAIL " << name << L"\n";
            }
        } while (false);
    }

    TimelineEvent MakeProcessEvent(
        uint32_t pid,
        const std::wstring& image)
    {
        TimelineEvent event = {};
        event.Source = L"live";
        event.Domain = L"process";
        event.Action = L"process-create";
        event.ProcessId = pid;
        event.Entity = image;
        event.Summary = L"process create " + image;
        event.Risk = L"info";
        event.Confidence = L"event-backed";
        event.Evidence[L"image"] = image;
        return event;
    }

    TimelineEvent MakeImageEvent(
        uint32_t pid,
        const std::wstring& image)
    {
        TimelineEvent event = {};
        event.Source = L"live";
        event.Domain = L"image";
        event.Action = L"image-load";
        event.ProcessId = pid;
        event.Entity = image;
        event.Summary = L"image load " + image;
        event.Risk = L"medium";
        event.Confidence = L"event-backed";
        event.Evidence[L"image"] = image;
        return event;
    }

    TimelineEvent MakeKernelLiveEvent(
        uint64_t timestamp,
        const std::wstring& domain,
        const std::wstring& action,
        uint32_t pid,
        uint32_t tid,
        const std::wstring& entity)
    {
        TimelineEvent event = {};
        event.TimestampFileTime = timestamp;
        event.Source = L"kernel-live";
        event.Domain = domain;
        event.Action = action;
        event.ProcessId = pid;
        event.ThreadId = tid;
        event.Entity = entity;
        event.Summary = action + L" pid=" + std::to_wstring(pid);
        if (tid != 0)
        {
            event.Summary += L" tid=" + std::to_wstring(tid);
        }
        event.Risk = L"info";
        event.Confidence = L"kernel-callback";
        return event;
    }

    TimelineEvent MakeSemanticEvent(
        uint64_t timestamp,
        const std::wstring& source,
        const std::wstring& domain,
        const std::wstring& action,
        uint32_t pid,
        uint32_t targetPid,
        const std::wstring& entity,
        const std::wstring& risk)
    {
        TimelineEvent event = {};
        event.TimestampFileTime = timestamp;
        event.Source = source;
        event.Domain = domain;
        event.Action = action;
        event.ProcessId = pid;
        event.TargetProcessId = targetPid;
        event.Entity = entity;
        event.Summary = action + L" " + entity;
        event.Risk = risk;
        event.Confidence = L"fixture";
        return event;
    }

    uint64_t g_tiTestSequence = 1;

    TiEventRecord MakeTiEvent(
        uint64_t timestamp,
        uint32_t pid,
        uint32_t targetPid,
        const std::wstring& taskName,
        const std::wstring& image)
    {
        TiEventRecord event = {};
        event.Sequence = g_tiTestSequence++;
        event.Timestamp = timestamp;
        event.ProcessId = pid;
        event.ThreadId = 44;
        event.TargetProcessId = targetPid;
        event.TaskId = 77;
        event.TaskName = taskName;
        event.ImagePath = image;
        event.TargetImageBase = L"target.exe";
        event.DecodedByTdh = true;

        TiPayloadField field = {};
        field.Name = L"Operation";
        field.Value = taskName;
        field.TypeName = L"UnicodeString";
        event.Payload.push_back(field);

        return event;
    }

    void AddTiPayloadField(
        TiEventRecord* event,
        const std::wstring& name,
        const std::wstring& value,
        const std::wstring& typeName)
    {
        if (event != nullptr)
        {
            TiPayloadField field = {};
            field.Name = name;
            field.Value = value;
            field.TypeName = typeName;
            event->Payload.push_back(field);
        }
    }

    SnapshotDocument MakeSnapshotFixture()
    {
        SnapshotDocument document = {};
        document.Schema = L"kn-live-dbg.snapshot.v1";
        document.Label = L"timeline-selftest";
        document.TimestampUtc = L"2026-06-30T00:00:00Z";
        document.BootId = SnapshotCurrentBootId();
        document.BootSource = SnapshotBootSource::LocalCapture;

        SnapshotProcessRecord process = {};
        process.ProcessId = 100;
        process.ImageName = L"clean.exe";
        process.Identity = L"pid:100 clean.exe";
        document.Processes.push_back(process);

        SnapshotRecord record = {};
        record.Domain = L"image";
        record.Identity = L"hidden.dll";
        record.Display = L"hidden image evidence";
        record.Risk = L"high";
        record.Evidence[L"pid"] = L"300";
        record.Evidence[L"image"] = L"hidden.dll";
        document.Records.push_back(record);

        document.DomainWarnings[L"image"].push_back(L"fixture warning");
        return document;
    }

    bool HasGraphNode(
        const TimelineGraphResult& graph,
        const std::wstring& kind,
        const std::wstring& label)
    {
        bool found = false;
        for (const TimelineGraphNode& node : graph.Nodes)
        {
            if (node.Kind == kind && node.Label == label)
            {
                found = true;
                break;
            }
        }
        return found;
    }

    bool HasGraphEdgeKind(
        const TimelineGraphResult& graph,
        const std::wstring& kind)
    {
        bool found = false;
        for (const TimelineGraphEdge& edge : graph.Edges)
        {
            if (edge.Kind == kind)
            {
                found = true;
                break;
            }
        }
        return found;
    }

    bool HasReconcileFinding(
        const TimelineReconcileResult& result,
        const std::wstring& kind,
        uint32_t pid,
        const std::wstring& subject,
        const std::wstring& confidence)
    {
        bool found = false;
        for (const TimelineReconcileFinding& finding : result.Findings)
        {
            if (finding.Kind == kind &&
                (pid == 0 || finding.ProcessId == pid) &&
                (subject.empty() || finding.Subject == subject) &&
                (confidence.empty() || finding.Confidence == confidence))
            {
                found = true;
                break;
            }
        }
        return found;
    }

    void CheckDrainCounters(SelfTestContext* context)
    {
        using namespace timeline_drain;
        bool requests = Header == offsetof(Response, Events);
        for (bool compare : {false, true})
        {
            for (bool detail : {false, true})
            {
                auto request = MakeRequest(11, compare, 42, detail);
                bool actual = !detail;
                requests = requests && request.Drain.MaxEvents == 11 &&
                    request.Drain.Size == (detail ? 24u : compare ? 16u : 8u) &&
                    request.ReferenceHandle == (compare ? 42u : 0u) &&
                    ParseRequest(&request, request.Drain.Size, compare, actual) && actual == detail &&
                    !ParseRequest(&request, request.Drain.Size - 1, compare, actual);
                if (detail)
                {
                    requests = requests && !ParseRequest(&request, 25, compare, actual);
                    ++request.Version;
                    requests = requests && !ParseRequest(&request, 24, compare, actual);
                    --request.Version;
                    request.Reserved = 1;
                    requests = requests && !ParseRequest(&request, 24, compare, actual);
                    request.Reserved = 0;
                    request.ReferenceHandle = 42;
                    requests = requests && !ParseRequest(&request, 24, false, actual);
                }
            }
        }
        Check(context, requests, L"live-driver-negotiated-and-legacy-request-sizes");

        bool bounds = true, malformed = true;
        for (unsigned stride : {static_cast<unsigned>(sizeof(KNDBG_TIMELINE_EVENT_RECORD)),
            static_cast<unsigned>(sizeof(KNDBG_TIMELINE_FILE_EVENT)),
            static_cast<unsigned>(sizeof(KNDBG_TIMELINE_REFERENCE_EVENT))})
        {
            for (unsigned n : {0u, 1u, 1024u})
            {
                const unsigned length = Header + n * stride + static_cast<unsigned>(sizeof(Counters));
                bounds = bounds && length <= KNDBG_MAX_TRANSFER_SIZE && Capacity(length, stride, true) == n &&
                    Capacity(Header + n * stride, stride, false) == n &&
                    (!n || Capacity(length - 1, stride, true) == n - 1);
                std::vector<uint64_t> storage(length / 8 + 1);
                auto* buffer = reinterpret_cast<uint8_t*>(storage.data());
                auto& response = *reinterpret_cast<Response*>(buffer);
                response.Size = length;
                response.Count = n;
                response.Remaining = 3;
                response.NextSequence = 8 + n;
                response.Dropped = 5;
                auto* rows = buffer + Header;
                for (unsigned i = 0; i < n; ++i)
                {
                    auto& event = *reinterpret_cast<KNDBG_TIMELINE_EVENT_RECORD*>(rows + i * stride);
                    event.Size = sizeof(event);
                    event.Sequence = 5 + i;
                }
                auto& c = *reinterpret_cast<Counters*>(rows + n * stride);
                c = Start(6);
                c.ThreadShed = 3;
                c.Overwritten = 2;
                c.Drained = 2 + n;
                Counters decoded{};
                const auto valid = [&]() { return ReadCounters(buffer, length, n, stride, decoded); };
                bounds = bounds && valid() && decoded.Generation == 6 && decoded.Drained == 2 + n &&
                    decoded.Overwritten == 2 && decoded.ThreadShed == 3;
                malformed = malformed && !ReadCounters(buffer, length - 1, n, stride, decoded) &&
                    !ReadCounters(buffer, length + 1, n, stride, decoded) &&
                    !ReadCounters(buffer, length, n, 0, decoded);
                if (n)
                {
                    ++reinterpret_cast<KNDBG_TIMELINE_EVENT_RECORD*>(rows)->Sequence;
                    malformed = malformed && !valid() && !ReadCounters(buffer, length, n - 1, stride, decoded);
                    --reinterpret_cast<KNDBG_TIMELINE_EVENT_RECORD*>(rows)->Sequence;
                }
                const auto original = c;
                for (unsigned i = 0; i < sizeof(Counters); ++i)
                {
                    // Generation has no independent expected value on a single reply.
                    if (i >= 8 && i < 16) { continue; }
                    reinterpret_cast<uint8_t*>(&c)[i] ^= 1;
                    malformed = malformed && !valid();
                    c = original;
                }
                c.Generation = 0;
                malformed = malformed && !valid();
                c = original;
                response.Reserved = 1;
                malformed = malformed && !valid();
                response.Reserved = 0;
                response.Count = UINT32_MAX;
                malformed = malformed && !valid();
                response.Count = n;
                --response.Size;
                malformed = malformed && !valid();
                ++response.Size;
                malformed = malformed && valid();
            }
        }
        Check(context, bounds, L"live-driver-counts-after-all-three-row-layouts");
        Check(context, malformed, L"live-driver-rejects-invalid-counter-and-row-extents");

        auto state = Start(8);
        state.ThreadShed = 3;
        state.Overwritten = 2;
        state.Drained = 1;
        Reset(state);
        const bool cleared = state.Generation == 9 && Consistent(state, 1, 0, 0, 0);
        state = Start(UINT64_MAX);
        Reset(state);
        Reset(state);
        Check(context, cleared && !Consistent(state, 1, 0, 0, 0), L"live-driver-reset-generation-does-not-wrap");

        TimelineStore source(1024);
        TimelineLiveStatus status{};
        std::mutex io;
        const auto sample = [&](uint64_t connection, uint64_t generation, uint64_t overwritten)
        {
            TimelineStore::LiveDrain batch(source);
            return batch.Read(io, status, [&](auto*, auto* current)
            {
                *current = {0, 0, 0, 8, 21};
                if (connection)
                {
                    current->Connection = connection;
                    current->Counters = Start(generation);
                    current->Counters.Drained = 20 - overwritten;
                    current->Counters.Overwritten = overwritten;
                    current->Counters.ThreadShed = 8 - overwritten;
                }
                return true;
            }) && !batch.Ingest().Added;
        };
        const bool series = sample(0, 0, 0) && sample(2, 1, 2) && sample(2, 1, 2) &&
            sample(2, 2, 2) && sample(3, 2, 2) && sample(3, 2, 1) && sample(0, 0, 0) && sample(3, 2, 1);
        const auto tail = source.LiveTail().Admission;
        Check(context, series && tail.CounterSamples == 6 && tail.CounterBreaks == 6 &&
            !tail.Regressions && !tail.Invalid && tail.Samples == 8,
            L"live-driver-reopen-reset-downgrade-and-hidden-counter-breaks");
    }

    void CheckDrainWindows(SelfTestContext* context)
    {
        TimelineDrainTiming time;
        time.Begin(100);
        time.Observe(90, 99, 101, 105, true, true, 0);
        time.Observe(105, 106, 111, 113, false, false, 0);
        time.Observe(114, 114, 119, 120, true, false, 1);
        time.Observe(121, 125, 141, 142, true, true, 2);
        time.Finish(179); // Leading gap 5, then 37 twice. Keep the first tie.
        Check(context, time.Valid && time.ValidReplies == 2 && time.First == 5 && time.Last == 42 &&
            time.Empty == 1 && time.BeforeArm == 1 && time.Duration == 79 && time.Gaps.Count == 3 &&
            time.Gaps.Max == 37 && time.Gaps.Total == 79 && time.LongestStart == 5 &&
            time.LongestFailures == 1 && time.LongestInvalid == 1, L"live-timing-whole-gaps-and-earliest-tie");
        Check(context, time.Wait.Count == 4 && time.Wait.Total == 14 && time.Wait.Bins[0] == 1 &&
            time.Wait.Bins[1] == 1 && time.Wait.Bins[2] == 1 && time.Wait.Bins[3] == 1 &&
            time.Read.Count == 3 && time.Read.Total == 23 && time.Read.Bins[3] == 2 &&
            time.FailedRead.Count == 1 && time.FailedRead.Max == 5 && time.Publish.Total == 8,
            L"live-timing-separate-wait-reader-and-publication");

        TimelineDrainTiming bad;
        bad.Begin(10);
        bad.Observe(11, 13, 12, 14, true, true, 0);
        TimelineDrainTiming::Distribution wide;
        bool sound = true;
        wide.Add(16777216, sound);
        wide.Add(16777217, sound);
        const bool range = sound && wide.Bins[13] == 1 && wide.Bins[14] == 1;
        wide.Add(UINT64_MAX, sound);
        Check(context, !bad.Valid && !sound && range, L"live-timing-clock-order-and-overflow");

        TimelineStore source(1024), unrelated(1024);
        TimelineStore::DrainWatch first, second;
        std::mutex io;
        using Batch = TimelineStore::LiveDrain;
        const auto read = [&](unsigned mode)
        {
            Batch batch(source);
            TimelineLiveStatus status{};
            return batch.Read(io, status, [&](auto*, auto* sample)
            {
                if (!mode) { throw std::runtime_error("expected read failure"); }
                if (mode == 1) { return false; }
                sample->NextSequence = mode == 2 ? 0 : 1;
                return true;
            });
        };
        source.BeginLive(first);
        bool caught = false;
        try { read(0); } catch (const std::runtime_error&) { caught = true; }
        source.BeginLive(second);
        const bool actions = !read(1) && read(2);
        source.Clear();
        const auto foreign = unrelated.EndLive(first);
        const auto stopped = source.EndLive(first);
        const auto& a = stopped.Timing;
        Check(context, caught && actions && !foreign.Timing && a && a->Valid && !a->ValidReplies &&
            a->Wait.Count == 3 && a->FailedRead.Count == 2 && a->Read.Count == 1 && a->Gaps.Count == 1 &&
            a->Gaps.Max == a->Duration && a->LongestFailures == 2 && a->LongestInvalid == 1,
            L"live-timing-failures-invalid-and-clear-do-not-close-gap");
        const bool next = read(3);
        const auto b = source.EndLive(second).Timing;
        Check(context, next && b && b->Valid && b->Wait.Count == 3 && b->FailedRead.Count == 1 &&
            b->Read.Count == 2 && b->Empty == 1 && b->Gaps.Count == 2 && b->Gaps.Total == b->Duration &&
            a && a->Read.Count == 1 && !source.EndLive(second).Timing, L"live-timing-disjoint-fences");

        std::promise<void> entered, release;
        auto ready = entered.get_future();
        auto gate = release.get_future();
        auto outstanding = std::async(std::launch::async, [&]
        {
            Batch batch(source);
            TimelineLiveStatus status{};
            return batch.Read(io, status, [&](auto*, auto* sample)
            {
                entered.set_value();
                gate.wait();
                sample->NextSequence = 1;
                return true;
            });
        });
        ready.wait();
        TimelineStore::LivePosition arm, cut;
        try
        {
            arm = source.BeginLive(first);
            source.BeginLive(second);
            cut = source.EndLive(second);
        }
        catch (...) { release.set_value(); throw; }
        release.set_value();
        const bool replied = outstanding.get();
        const auto done = source.EndLive(first);
        Check(context, replied && cut.Timing && !cut.Timing->Wait.Count && cut.Timing->Gaps.Count == 1 &&
            cut.Admission.Samples == arm.Admission.Samples && done.Admission.Samples == arm.Admission.Samples + 1 &&
            done.Timing && done.Timing->Valid && done.Timing->Read.Count == 1 && done.Timing->ValidReplies == 1,
            L"live-timing-inflight-reader-counted-at-publication");
    }

    void CheckLiveAdmission(SelfTestContext* context)
    {
        TimelineStore source(1024);
        std::mutex io;
        TimelineLiveStatus status{};
        using Batch = TimelineStore::LiveDrain;
        const auto read = [&](Batch& batch, uint64_t first, uint64_t next, uint32_t remaining, uint64_t drops)
        {
            return batch.Read(io, status, [&](auto* rows, auto* sample)
            {
                TimelineLiveEvent event{};
                event.Type = KNDBG_TIMELINE_EVENT_PROCESS_CREATE;
                event.ProcessId = 500;
                event.Timestamp100ns = 133700000000000000;
                event.Sequence = first;
                rows->push_back(event);
                event.Sequence = first + 1;
                rows->push_back(event);
                *sample = {0, 0, remaining, drops, next};
                return true;
            });
        };
        Batch first(source);
        const bool accepted = read(first, 10, 15, 3, 4);
        const auto arm = source.LiveTail();
        auto overtook = std::async(std::launch::async, [&]()
        {
            Batch next(source);
            TimelineLiveStatus local{};
            return next.Read(io, local, [](auto* rows, auto* sample)
            {
                TimelineLiveEvent event{};
                event.Sequence = 12;
                event.ProcessId = 4;
                rows->push_back(event);
                *sample = {0, 0, 2, 4, 15};
                return true;
            }) && next.Ingest().Added == 1;
        });
        const bool earlier = overtook.get();
        source.Clear();
        const auto fence = source.LiveTail();
        const auto result = first.Ingest();
        const auto done = source.LiveTail();
        Check(context, accepted && earlier && arm.Admission.Pending == 2 && arm.Admission.Rows == 2 &&
            fence.Admission.Pending == 2 && fence.Admission.Samples == 2 && !fence.Admission.Regressions &&
            result.Added == 2 && done.Assigned() == 3 && done.Admission.Pending == 0 &&
            done.Admission.Last.Remaining == 2 && done.Admission.Last.Rows == 1 && !done.Admission.Invalid,
            L"live-admission-ordered-reads-out-of-order-ingest-across-clear");
        bool reused = false, twice = false;
        try { first.Ingest(); } catch (const std::logic_error&) { reused = true; }
        try { read(first, 10, 15, 3, 4); } catch (const std::logic_error&) { twice = true; }
        {
            Batch abandoned(source);
            read(abandoned, 13, 15, 0, 4);
        }
        Batch replay(source);
        read(replay, 10, 12, 0, 0);
        const auto duplicate = replay.Ingest();
        const auto reset = source.LiveTail();
        Check(context, reused && twice && reset.Admission.Abandoned == 2 && !reset.Admission.Pending &&
            reset.Admission.Samples == 4 && reset.Admission.Rows == 7 && reset.Admission.Regressions == 1 &&
            reset.Admission.Duplicates[TimelineStore::RingCreate] == 2 && !duplicate.Added &&
            reset.Assigned() == 3, L"live-admission-cancel-reuse-and-replay");
        Batch failed(source), threw(source);
        const bool rejected = !failed.Read(io, status, [](auto* rows, auto*) { rows->resize(4); return false; });
        bool unavailable = false, propagated = false;
        try { failed.Ingest(); } catch (const std::logic_error&) { unavailable = true; }
        try { threw.Read(io, status, [](auto*, auto*) -> bool { throw std::runtime_error("owned read"); }); }
        catch (const std::runtime_error&) { propagated = true; }
        const auto errors = source.LiveTail().Admission;
        Check(context, rejected && unavailable && propagated && errors.Failures == 2 &&
            errors.Samples == 4 && errors.Rows == 7 && !errors.Pending && errors.Abandoned == 2,
            L"live-admission-failed-reads-have-unknown-row-counts");
        Batch invalid(source), underflow(source);
        read(invalid, 15, 18, 0, 0);
        read(underflow, 1, 1, UINT32_MAX, 0);
        const auto bad = source.LiveTail().Admission;
        Check(context, !bad.Last.Valid && bad.Invalid == 2 && bad.Regressions == 1 && bad.Pending == 4,
            L"live-admission-does-not-trust-malformed-sequences");
    }

    void CheckLiveSourceCounts(SelfTestContext* context)
    {
        TimelineStore store(1024);
        auto label = MakeProcessEvent(101, L"label.exe");
        label.Source = L"KeRnEl-LiVe";
        label.Action = L"PrOcEsS-CrEaTe";
        label.Origin = TimelineOrigin::KernelRing;
        TimelineEvent truncated = label;
        truncated.Source.push_back(0);
        auto badAction = label;
        badAction.Action.push_back(0);
        auto low = label;
        low.ProcessId = 4;
        auto exit = label;
        exit.Action = L"process-exit";
        const auto supplied = store.IngestEvents({label, label, truncated, badAction, low, exit});
        const auto first = store.LiveTail();
        Check(context, supplied.Added == 5 && first.Assigned() == 5 && first.Counts[TimelineStore::LabelCreate] == 1 &&
            first.Counts[TimelineStore::LabelExit] == 1 && first.Counts[TimelineStore::LabelOther] == 2 &&
            first.Counts[TimelineStore::OtherSource] == 1 && !first.Counts[TimelineStore::RingCreate],
            L"live-counts-use-stored-origin-and-full-tokens-after-dedup");

        std::vector<TimelineLiveEvent> arrivals(1027);
        for (size_t i = 0; i < arrivals.size(); ++i)
        {
            auto& raw = arrivals[i];
            raw.Sequence = i + 1;
            raw.ProcessId = static_cast<uint32_t>(500 + i);
            raw.Type = i % 3 == 0 ? KNDBG_TIMELINE_EVENT_PROCESS_CREATE :
                i % 3 == 1 ? KNDBG_TIMELINE_EVENT_PROCESS_EXIT : KNDBG_TIMELINE_EVENT_THREAD_CREATE;
        }
        const auto admitted = store.IngestKernelLive(arrivals);
        const auto end = store.LiveTail();
        const auto clipped = store.ReadLivePage({}, 2, &first);
        const auto retained = store.ReadLivePage(first, 2, &end);
        Check(context, admitted.Added == 1027 && admitted.Dropped == 8 &&
            clipped.Rows.empty() && clipped.Before.At(first) && clipped.Before.Counts == first.Counts &&
            retained.Before.Assigned() == 8 && retained.Before.Counts[TimelineStore::RingCreate] == 1 &&
            retained.Before.Counts[TimelineStore::RingExit] == 1 && retained.Before.Counts[TimelineStore::RingOther] == 1 &&
            retained.Rows.size() == 2 && retained.Rows.front().ProcessId == 503,
            L"live-counts-clip-evicted-groups-to-frozen-position");
        auto progress = retained.Before;
        for (const auto& row : retained.Rows) { progress.Advance(row); }
        store.Clear();
        store.IngestEvents({label});
        const auto lost = store.ReadLivePage(progress, 512, &end);
        const auto next = store.ReadLivePage(end, 1);
        Check(context, end.Counts[TimelineStore::RingCreate] == 343 &&
            end.Counts[TimelineStore::RingExit] == 342 && end.Counts[TimelineStore::RingOther] == 342 &&
            progress.Counts[TimelineStore::RingCreate] == 2 && progress.Counts[TimelineStore::RingExit] == 2 &&
            lost.Rows.empty() && lost.Before.Counts == end.Counts && next.Before.Counts == end.Counts &&
            next.Rows.size() == 1 && store.LiveTail().Counts[TimelineStore::LabelCreate] == 2,
            L"live-counts-carry-forward-only-the-retired-prefix");
    }

    void CheckLiveCursor(SelfTestContext* context)
    {
        TimelineStore store(1024);
        const auto first = MakeProcessEvent(101, L"first.exe");
        const auto second = MakeProcessEvent(102, L"second.exe");
        const auto third = MakeProcessEvent(103, L"third.exe");
        store.IngestEvents({first, second});
        const auto armed = store.LiveTail();
        store.IngestEvents({third});
        store.Clear();
        store.IngestEvents({third, second});
        // The old scalar predicate cannot distinguish the replacement rows.
        const auto equal = store.LiveTail();
        const auto zero = store.ReadLivePage(armed, 0);
        const auto page = store.ReadLivePage(armed, 1);
        Check(context, equal.EventId == armed.EventId && store.PeekNextEventId() > armed.EventId &&
            store.RecentAfterEventId(armed.EventId, 10).empty() && zero.Before.At(armed) && zero.Rows.empty() &&
            page.Before.Generation == 1 && page.Before.Assigned() == 3 && page.Rows.size() == 1 &&
            page.Rows[0].EventId == 1 && page.Rows[0].ProcessId == 103,
            L"live-equal-refill-keeps-first-row-and-counts-unread-prefix");

        auto cursor = page.Before;
        if (!page.Rows.empty()) { cursor.Advance(page.Rows.front()); }
        store.IngestEvents({first});
        const auto bounded = store.ReadLivePage(cursor, 10, &equal);
        Check(context, bounded.Before.At(cursor) && bounded.Rows.size() == 1 &&
            bounded.Rows[0].ProcessId == 102 && bounded.Rows[0].EventId == 2,
            L"live-fence-excludes-later-appends");
        store.Clear();
        store.IngestEvents({first, second, third});
        const auto stale = store.ReadLivePage(cursor, 10, &equal);
        Check(context, stale.Rows.empty() && stale.Before.At(equal) &&
            stale.Before.Assigned() - cursor.Assigned() == 1 && bounded.Rows.size() == 1 &&
            bounded.Rows[0].ProcessId == 102, L"live-fence-excludes-recycled-ids-and-keeps-copied-rows");

        store.Clear();
        store.Clear();
        const auto empty = store.ReadLivePage(equal, 1);
        Check(context, empty.Rows.empty() && empty.Before.Generation == 4 && !empty.Before.EventId &&
            empty.Before.Assigned() - equal.Assigned() == 4 && store.PeekNextEventId() == 1,
            L"live-multiple-clears-count-assigned-rows-only");

        // An external serial is independent of the store's recycled ID.
        // Replay uneven reads, bounded retention, repeated clears and fences.
        uint64_t serial = 0, consumed = 0, cleared = 0;
        cursor = store.LiveTail();
        const auto start = cursor;
        bool matched = true;
        for (uint32_t turn = 1; turn <= 128 && matched; ++turn)
        {
            if (turn % 23 == 0)
            {
                cleared = serial;
                store.Clear();
            }
            std::vector<TimelineEvent> batch;
            const uint32_t arrivals = 1 + (turn * 37) % 113;
            for (uint32_t i = 0; i < arrivals; ++i)
            {
                batch.push_back(MakeProcessEvent(static_cast<uint32_t>(1000 + ++serial), L"fixture.exe"));
            }
            matched = store.IngestEvents(batch).Added == arrivals;
            const auto fence = store.LiveTail();
            const auto limit = 1u + (turn * 17) % 53;
            const auto next = store.ReadLivePage(cursor, limit, &fence);
            const auto oldest = (std::max)(cleared, serial > 1024 ? serial - 1024 : uint64_t{0});
            consumed = (std::max)(consumed, oldest);
            matched = matched && next.Before.Assigned() - start.Assigned() == consumed &&
                next.Before.Counts[TimelineStore::OtherSource] - start.Counts[TimelineStore::OtherSource] == consumed &&
                next.Rows.size() == (std::min<uint64_t>)(limit, serial - consumed);
            cursor = next.Before;
            for (const auto& row : next.Rows)
            {
                ++consumed;
                matched = matched && row.ProcessId == 1000 + consumed && row.EventId == consumed - cleared;
                cursor.Advance(row);
            }
        }
        Check(context, matched, L"live-bounded-read-order-matches-independent-arrival-serials");

        // Hold the first page across a clear on another thread. A read
        // racing that clear can see either side, never a mixed generation.
        TimelineStore shared(1024);
        std::vector<TimelineEvent> original, replacement;
        for (uint32_t i = 0; i < 257; ++i)
        {
            original.push_back(MakeProcessEvent(2000 + i, L"original.exe"));
            replacement.push_back(MakeProcessEvent(3000 + i, L"replacement.exe"));
        }
        shared.IngestEvents(original);
        const auto stop = shared.LiveTail();
        const auto prefix = shared.ReadLivePage({}, 17, &stop);
        auto position = prefix.Before;
        for (const auto& row : prefix.Rows) { position.Advance(row); }
        const auto verify = [](const TimelineStore::LivePage& slice, size_t count, uint32_t firstPid)
        {
            if (slice.Rows.size() != count) { return false; }
            for (size_t i = 0; i < count; ++i)
            {
                if (slice.Rows[i].ProcessId != firstPid + i ||
                    slice.Rows[i].EventId != slice.Before.EventId + 1 + i) { return false; }
            }
            return true;
        };
        const auto before = shared.ReadLivePage(position, 512, &stop);
        auto writer = std::async(std::launch::async, [&] {
            shared.Clear();
            return shared.IngestEvents(replacement).Added;
        });
        const auto racing = shared.ReadLivePage(position, 512, &stop);
        const auto added = writer.get();
        const auto after = shared.ReadLivePage(position, 512, &stop);
        const auto refill = shared.ReadLivePage(stop, 512);
        Check(context, added == 257 && verify(prefix, 17, 2000) && verify(before, 240, 2017) &&
            ((racing.Before.At(position) && verify(racing, 240, 2017)) ||
                (racing.Before.At(stop) && racing.Rows.empty())) &&
            after.Before.At(stop) && after.Before.Counts == stop.Counts && after.Rows.empty() &&
            racing.Before.Counts == (racing.Rows.empty() ? stop.Counts : position.Counts) &&
            refill.Before.Generation == 1 && refill.Before.Counts == stop.Counts &&
            refill.Before.Assigned() == stop.Assigned() && verify(refill, 257, 3000),
            L"live-clear-on-another-thread-keeps-frozen-page-consistent");
    }

    void CheckReviewedTimeline(SelfTestContext* context)
    {
        TimelineStore store(2048);
        const auto empty = store.CaptureReviewWindow();
        const auto first = MakeProcessEvent(101, L"first.exe");
        const auto second = MakeProcessEvent(102, L"second.exe");
        store.IngestEvents({first, second});
        uint64_t total = 99;
        std::atomic<uint32_t> none{0};
        TimelineScanBudget emptyRead(0, none, {}, empty);
        Check(context, store.Query({}, &total, &emptyRead).empty() && total == 0 &&
            store.GetStats(&emptyRead).NextEventId == 1 && !emptyRead.IsIncomplete() && emptyRead.WindowReads() == 2,
            L"reviewed-empty-timeline-cannot-grow");

        const auto window = store.CaptureReviewWindow();
        // Synchronize with a completed append, independent of scheduler timing.
        auto writer = std::async(std::launch::async, [&store]()
        {
            store.SetCapacity(1024);
            return store.IngestEvents({MakeProcessEvent(103, L"later.exe")}).Added;
        });
        const auto added = writer.get();
        std::atomic<uint32_t> remaining{10};
        TimelineScanBudget read(10, remaining, {}, window);
        const auto stats = store.GetStats(&read);
        Check(context, added == 1 && store.Retains(*window) && window->FirstId() == 1 && window->LastId() == 2 &&
            stats.Capacity == 2048 && stats.Stored == 2 && stats.NextEventId == 3 && stats.BySource.at(L"live") == 2 &&
            store.GetStats().Stored == 3 && store.GetStats().Capacity == 1024, L"reviewed-status-binds-prefix-and-metadata");

        TimelineQueryOptions query{};
        query.NewestFirst = true;
        const auto newest = store.Query(query, &total, &read);
        query.NewestFirst = false;
        const auto oldest = store.Query(query, nullptr, &read);
        Check(context, total == 2 && newest.size() == 2 && oldest.size() == 2 && newest.front().ProcessId == 102 &&
            oldest.front().ProcessId == 101 && store.Query(query).size() == 3, L"reviewed-query-bounds-both-orders");

        TimelineGraphQueryOptions graphOptions{};
        graphOptions.NewestFirst = true;
        graphOptions.Limit = 2;
        const auto graph = store.BuildGraph(graphOptions, &read);
        Check(context, graph.TotalEvents == 2 && graph.MatchedEvents == 2 && !graph.Truncated &&
            store.BuildGraph(graphOptions).Truncated, L"reviewed-graph-excludes-later-lookahead");
        const auto result = store.ReconcileSnapshot({}, {}, &read);
        Check(context, result.TimelineEvents == 2 && read.WindowReads() == 5 && read.ExaminedCount() == 10 &&
            remaining.load() == 0 && !read.IsIncomplete(), L"reviewed-reconcile-and-plan-wide-visits");

        const auto checkExpired = [&](TimelineStore& target)
        {
            std::atomic<uint32_t> left{10};
            TimelineScanBudget stale(10, left, {}, window);
            return !target.Retains(*window) && target.Query({}, &total, &stale).empty() && !total &&
                stale.WindowExpired() && stale.IsIncomplete() && !stale.WindowReads() &&
                !target.GetStats(&stale).Stored && !target.BuildGraph({}, &stale).TotalEvents &&
                !target.ReconcileSnapshot({}, {}, &stale).TimelineEvents && left.load() == 10;
        };
        TimelineStore other;
        other.IngestEvents({first, second});
        Check(context, checkExpired(other), L"reviewed-window-is-store-specific");
        store.Clear();
        store.IngestEvents({first, second});
        Check(context, store.PeekNextEventId() == stats.NextEventId && checkExpired(store),
            L"reviewed-window-rejects-reset-and-id-reuse");

        TimelineStore full(2048);
        std::vector<TimelineEvent> rows;
        for (uint32_t pid = 1; pid <= 1025; ++pid) { rows.push_back(MakeProcessEvent(pid, L"row.exe")); }
        full.IngestEvents(rows);
        const auto wide = full.CaptureReviewWindow();
        full.SetCapacity(1024);
        const auto narrow = full.CaptureReviewWindow();
        Check(context, !full.Retains(*wide) && full.Retains(*narrow) && narrow->Stored() == 1024 && narrow->Dropped() == 1,
            L"reviewed-window-expires-on-capacity-eviction");
        std::atomic<uint32_t> left{2048};
        TimelineScanBudget active(2048, left, {}, narrow);
        const auto before = full.GetStats(&active);
        full.IngestEvents({MakeProcessEvent(1026, L"roll.exe")});
        Check(context, before.Stored == 1024 && full.GetStats().Stored == 1024 &&
            full.Query({}, &total, &active).empty() && active.WindowExpired() && active.ExaminedCount() == 1024 &&
            active.WindowReads() == 1 && left.load() == 1024, L"reviewed-window-evicted-between-reads");
    }

    void CheckReconcileProvenance(SelfTestContext* context)
    {
        SnapshotDocument doc = MakeSnapshotFixture();
        doc.TimestampUtc = SnapshotCurrentUtcTimestamp();
        FILETIME created = {}, ended = {}, kernel = {}, user = {};
        if (!GetProcessTimes(GetCurrentProcess(), &created, &ended, &kernel, &user))
        {
            Check(context, false, L"reconcile-read-self-creation-time");
            return;
        }
        const uint32_t pid = GetCurrentProcessId();
        const uint64_t generation = (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        auto& process = doc.Processes.front();
        process.ProcessId = pid;
        process.CreateTime = generation;
        process.HasCreateTime = true;
        process.ImageName = L"capture.exe";
        auto& record = doc.Records.front();
        record.Evidence = {{L"pid", std::to_wstring(pid)}, {L"image", L"capture.exe"},
            {L"BOOT-ID", L"record-boot"}, {L"payload.ProcessInstanceID", L"claimed"},
            {L"record.BOOT-ID", L"original prefix"}};

        TimelineStore store;
        SnapshotDiffResult diff;
        SnapshotDiffFinding change;
        change.Kind = L"added";
        change.NewRecord = record;
        diff.Findings.push_back(change);
        store.IngestSnapshot(doc, L"baseline");
        store.IngestSnapshotDiff(diff, L"baseline");
        const auto imported = store.AllEvents();
        const auto selfOnly = store.ReconcileSnapshot(doc, {});
        Check(context, imported.size() == 3 && selfOnly.SnapshotEvents == 3 && selfOnly.ComparedEvents == 0 &&
            selfOnly.UnassessedRecords == 1 && selfOnly.CandidateRecords == 0 &&
            HasReconcileFinding(selfOnly, L"snapshot-record-unassessed", pid, record.Identity, L"coverage-unknown"),
            L"reconcile-snapshot-and-diff-cannot-corroborate-themselves");
        Check(context, imported.size() == 3 && imported[1].Evidence.at(L"record.BOOT-ID") == L"record-boot" &&
            imported[1].Evidence.at(L"record.record.BOOT-ID") == L"original prefix" &&
            imported[1].Evidence.at(L"record.payload.ProcessInstanceID") == L"claimed" &&
            !imported[2].Evidence.count(L"process_instance_id"), L"snapshot-identity-aliases-preserved-as-record-fields");

        TiEventRecord header = {};
        header.ProcessId = pid;
        header.ProcessCreateTime = generation;
        header.ProcessBootId = doc.BootId;
        header.Timestamp = generation + 1;
        header.ImagePath = L"C:\\fixture\\capture.exe";
        header.TargetProcessId = pid + 1;
        header.TargetImageBase = L"other.exe";
        header.Sequence = 1;
        store.IngestThreatIntel({header}, L"all");
        auto supplied = store.AllEvents().back();
        Check(context, store.IngestEvents({supplied, supplied}).Added == 1 &&
            store.AllEvents().back().Origin == TimelineOrigin::Supplied && store.AllEvents().back().HeaderCreateTime == 0,
            L"reingesting-typed-row-resets-acquisition-and-generation");

        const auto exact = store.ReconcileSnapshot(doc, {});
        Check(context, exact.LocalTargetEvents == 1 && exact.UnboundEvents == 1 && exact.SnapshotEvents == 3 &&
            exact.ComparedEvents == 1 && exact.GenerationMatches == 1 && exact.CandidateRecords == 1 &&
            HasReconcileFinding(exact, L"event-process-generation-match", pid, L"", L"same-boot-generation") &&
            HasReconcileFinding(exact, L"snapshot-record-candidate", pid, record.Identity, L"candidate-only"),
            L"typed-header-generation-and-label-candidate-stay-distinct");
        auto changed = doc;
        changed.Processes[0].HasExitTime = true;
        changed.Processes[0].ExitTime = header.Timestamp;
        const auto atExit = store.ReconcileSnapshot(changed, {});
        --changed.Processes[0].ExitTime;
        const auto pastExit = store.ReconcileSnapshot(changed, {});
        Check(context, atExit.GenerationMatches == 1 && !pastExit.GenerationMatches && pastExit.GenerationConflicts == 1,
            L"etw-header-must-fit-known-process-exit");
        changed = doc;
        ++changed.Processes[0].CreateTime;
        const auto reused = store.ReconcileSnapshot(changed, {});
        changed.Processes.push_back(process);
        const auto competing = store.ReconcileSnapshot(changed, {});
        changed.Processes[0].HasCreateTime = false;
        const auto incomplete = store.ReconcileSnapshot(changed, {});
        Check(context, reused.GenerationConflicts == 1 && !reused.GenerationMatches && competing.GenerationConflicts == 1 &&
            !competing.GenerationMatches && !incomplete.GenerationMatches && !incomplete.GenerationConflicts && incomplete.UnassessedGenerations == 1,
            L"reused-competing-and-incomplete-process-generations");

        changed = doc;
        changed.Records.front().Evidence[L"image"] = L"other.exe";
        TimelineReconcileOptions observedZero;
        observedZero.LiveDropped = 0;
        const auto split = store.ReconcileSnapshot(changed, observedZero);
        changed.Records.front().Evidence = {{L"pid", std::to_wstring(pid + 2)}};
        const auto pidOnly = store.ReconcileSnapshot(changed, observedZero);
        changed.Records.front().Evidence.clear();
        const auto noLabels = store.ReconcileSnapshot(changed, {});
        changed.Records.front().Evidence[L"pid"] = std::to_wstring(pid) + std::wstring(1, L'\0') + L"extra";
        const auto invalidLabel = store.ReconcileSnapshot(changed, {});
        Check(context, split.CandidateRecords == 0 && HasReconcileFinding(split, L"snapshot-record-without-event", pid, L"", L"coverage-unknown") &&
            HasReconcileFinding(pidOnly, L"snapshot-record-without-event", pid + 2, L"", L"coverage-unknown") &&
            noLabels.UnassessedRecords == 1 && invalidLabel.UnassessedRecords == 1,
            L"pid-name-must-share-endpoint-and-missing-labels-stay-unknown");
        changed = doc;
        changed.BootId[0] = changed.BootId[0] == L'1' ? L'2' : L'1';
        const auto otherBoot = store.ReconcileSnapshot(changed, {});
        changed.BootId.assign(32, L'0');
        const auto noBoot = store.ReconcileSnapshot(changed, {});
        changed = doc;
        changed.SameBootOnly = false;
        const auto disabled = store.ReconcileSnapshot(changed, {});
        Check(context, otherBoot.BootComparison == L"different_boot" && noBoot.BootComparison == L"boot_unknown" &&
            disabled.BootComparison == L"comparison_disabled" && !disabled.ComparedEvents && !noBoot.ComparedEvents &&
            !otherBoot.ComparedEvents && otherBoot.UnassessedRecords == 1, L"mismatched-unknown-and-disabled-boots-withhold-comparison");

        TimelineReconcileOptions filter;
        filter.Source = L"SNAPSHOT";
        const auto snapshotOnly = store.ReconcileSnapshot(doc, filter);
        filter = {};
        filter.Limit = 1;
        const auto limited = store.ReconcileSnapshot(doc, filter);
        Check(context, snapshotOnly.SnapshotEvents == 2 && snapshotOnly.Findings.empty() && !snapshotOnly.ComparedEvents &&
            limited.Truncated && limited.Findings.size() == 1 && limited.GenerationMatches == exact.GenerationMatches &&
            limited.CandidateRecords == exact.CandidateRecords && limited.Findings[0].Kind == exact.Findings[0].Kind,
            L"reconcile-filtered-and-prelimit-denominators");

        TimelineStore ineligible;
        auto stale = header;
        stale.Timestamp = generation - 1;
        auto foreign = header;
        foreign.ProcessBootId[0] = foreign.ProcessBootId[0] == L'1' ? L'2' : L'1';
        ineligible.IngestThreatIntel({stale, foreign}, L"all");
        const auto gaps = ineligible.ReconcileSnapshot(doc, {});
        Check(context, gaps.UnboundEvents == 2 && !gaps.ComparedEvents && gaps.UnassessedRecords == 1,
            L"unbound-foreign-and-pre-creation-etw-observations");
        TimelineStore recent;
        auto boundary = header;
        boundary.Sequence = 0;
        auto missing = boundary;
        missing.ProcessBootId.clear();
        const bool firstBoundary = recent.IngestThreatIntel({missing}, L"recent").Added == 1;
        const bool newBinding = recent.IngestThreatIntel({missing, boundary}, L"recent").Added == 1;
        const auto repeated = recent.IngestThreatIntel({missing, boundary}, L"recent");
        Check(context, firstBoundary && newBinding && !repeated.Added && recent.ReconcileSnapshot(doc, {}).GenerationMatches == 1,
            L"legacy-timestamp-cursor-retains-new-header-binding");

        TimelineStore headers;
        auto first = missing;
        EVENT_RECORD native{};
        native.EventHeader.EventDescriptor.Id = 9;
        native.BufferContext.ProcessorIndex = 2;
        first.EtwHeader = TiEtwHeader::Capture(native, 7);
        auto second = first;
        native.EventHeader.Flags = EVENT_HEADER_FLAG_PROCESSOR_INDEX;
        native.EventHeader.EventDescriptor.Id = 10;
        native.BufferContext.ProcessorIndex = 258;
        second.EtwHeader = TiEtwHeader::Capture(native, 7);
        const bool firstPage = headers.IngestThreatIntel({first}, L"recent").Added == 1;
        const bool secondPage = headers.IngestThreatIntel({first, second}, L"recent").Added == 1;
        const auto replay = headers.IngestThreatIntel({first, second}, L"recent");
        const auto kept = headers.AllEvents();
        Check(context, firstPage && secondPage && !replay.Added && kept.size() == 2 &&
            kept[0].Evidence.count(L"ti_etw_header_json") && kept[1].Evidence.count(L"ti_etw_header_json") &&
            kept[0].Evidence.at(L"ti_etw_header_json") == BuildTiEtwHeaderJson(first.EtwHeader) &&
            kept[1].Evidence.at(L"ti_etw_header_json") == BuildTiEtwHeaderJson(second.EtwHeader) &&
            kept[1].Origin == TimelineOrigin::EtwUnbound && !kept[1].HeaderCreateTime,
            L"distinct-ETW-headers-survive-the-same-timestamp-without-creating-a-process-binding");
        if (!kept.empty())
        {
            TimelineStore suppliedHeaders;
            suppliedHeaders.IngestEvents({kept.back()});
            const auto rows = suppliedHeaders.AllEvents();
            Check(context, rows.size() == 1 && rows[0].Origin == TimelineOrigin::Supplied && !rows[0].HeaderCreateTime &&
                !rows[0].AcquiredTargetPid && rows[0].Evidence.count(L"ti_etw_header_json") &&
                rows[0].Evidence.at(L"ti_etw_header_json") == BuildTiEtwHeaderJson(second.EtwHeader),
                L"supplied-raw-header-keeps-its-fields-and-supplied-origin");
        }

        TimelineStore ring(1024);
        std::vector<TimelineLiveEvent> batch(1025);
        for (size_t i = 0; i < batch.size(); ++i)
        {
            batch[i].Type = KNDBG_TIMELINE_EVENT_IMAGE_LOAD;
            batch[i].ProcessId = pid;
            batch[i].Sequence = i + 1;
            batch[i].ImagePath = L"capture.exe";
        }
        ring.IngestKernelLive(batch);
        changed = doc;
        changed.Records.front().Evidence = {{L"pid", std::to_wstring(pid + 2)}};
        const auto evicted = ring.ReconcileSnapshot(changed, {});
        Check(context, evicted.TimelineDropped == 1 && evicted.ComparedEvents == 1024 && !evicted.LiveDropped &&
            HasReconcileFinding(evicted, L"snapshot-record-without-event", pid + 2, record.Identity, L"loss-limited"),
            L"retained-view-eviction-limits-negative-findings");
        changed.Records.clear();
        changed.Processes.front().ImageName = L"other.exe";
        filter.Limit = 2;
        const auto tied = ring.ReconcileSnapshot(changed, filter);
        Check(context, tied.Truncated && tied.Findings.size() == 2 && tied.Findings[0].EventId == 2 &&
            tied.Findings[1].EventId == 3, L"equal-label-finding-limit-orders-by-retained-event-id");

        wchar_t directory[MAX_PATH] = {}, file[MAX_PATH] = {};
        const auto length = GetTempPathW(MAX_PATH, directory);
        if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"ktr", 0, file))
        {
            Check(context, false, L"reconcile-owned-archive-path");
            return;
        }
        const auto checkSaved = [&]() {
            SnapshotDocument saved;
            std::wstring error, text;
            bool sealed = false;
            if (!WriteSnapshotJsonFile(file, doc, &error, &sealed) || !sealed || !ReadSnapshotJsonFile(file, &saved, &error) ||
                saved.BootSource != SnapshotBootSource::LocalReceipt) { return false; }
            const auto authentic = store.ReconcileSnapshot(saved, {});
            if (authentic.GenerationMatches != 1 || authentic.SnapshotBootSource != L"local_receipt") { return false; }
            if (!ReadSnapshotTextFile(file, &text, &error)) { return false; }
            const auto label = text.find(doc.Label);
            if (label == std::wstring::npos) { return false; }
            text[label] = L'X';
            if (!WriteSnapshotTextFile(file, text, &error) || !ReadSnapshotJsonFile(file, &saved, &error)) { return false; }
            const auto edited = store.ReconcileSnapshot(saved, {});
            TimelineStore archive;
            archive.IngestSnapshot(saved, L"copy");
            const auto rows = archive.AllEvents();
            if (rows.size() != 2 || rows[1].Evidence.count(L"boot_id") || rows[1].Evidence.count(L"process_instance_id") ||
                rows[1].Evidence.at(L"reported_boot_id") != doc.BootId || rows[1].SnapshotBoot != SnapshotBootSource::UnverifiedReceipt ||
                TimelineEventToJson(rows[1]).find(L"\"snapshotBootSource\":\"receipt_unverified\"") == std::wstring::npos) { return false; }
            if (!WriteSnapshotTextFile(file, BuildSnapshotJson(doc), &error) || !ReadSnapshotJsonFile(file, &saved, &error)) { return false; }
            const auto legacy = store.ReconcileSnapshot(saved, {});
            return edited.SnapshotBootSource == L"receipt_unverified" && legacy.SnapshotBootSource == L"receipt_missing" &&
                !edited.ComparedEvents && !legacy.GenerationMatches && legacy.UnassessedRecords == 1 &&
                BuildTimelineReconcileJson(edited).find(L"\"bootComparison\":\"unverified_snapshot\"") != std::wstring::npos;
        };
        const bool archiveOk = checkSaved();
        const bool removed = DeleteFileW(file) != FALSE;
        Check(context, archiveOk && removed, L"saved-edited-and-unsigned-snapshot-boot-replay");
    }

    bool HasAnalysisFinding(
        const TimelineAnalysisResult& result,
        const std::wstring& kind)
    {
        bool found = false;
        for (const TimelineAnalysisFinding& finding : result.Findings)
        {
            if (finding.Kind == kind)
            {
                found = true;
                break;
            }
        }
        return found;
    }

    bool HasEventEvidence(
        const std::vector<TimelineEvent>& events,
        const std::wstring& key,
        const std::wstring& value)
    {
        bool found = false;
        for (const TimelineEvent& event : events)
        {
            auto it = event.Evidence.find(key);
            if (it != event.Evidence.end() && (value.empty() || it->second == value))
            {
                found = true;
                break;
            }
        }
        return found;
    }

    bool HasEventEvidencePair(
        const std::vector<TimelineEvent>& events,
        const std::wstring& firstKey,
        const std::wstring& firstValue,
        const std::wstring& secondKey,
        const std::wstring& secondValue)
    {
        bool found = false;
        for (const TimelineEvent& event : events)
        {
            auto firstIt = event.Evidence.find(firstKey);
            auto secondIt = event.Evidence.find(secondKey);
            if (firstIt != event.Evidence.end() &&
                secondIt != event.Evidence.end() &&
                (firstValue.empty() || firstIt->second == firstValue) &&
                (secondValue.empty() || secondIt->second == secondValue))
            {
                found = true;
                break;
            }
        }
        return found;
    }
}

int RunTimelineSelfTest()
{
    int exitCode = 1;
    SelfTestContext context = {};
    CheckLiveCursor(&context);
    CheckLiveSourceCounts(&context);
    CheckDrainWindows(&context);
    CheckLiveAdmission(&context);
    CheckDrainCounters(&context);
    CheckReviewedTimeline(&context);

    do
    {
        // Use the production ring writer and page reader with a private
        // subscriber. No trace session is needed for the controlled records.
        TiSubscriber source;
        source.Options.RingCapacity = 3;
        source.TraceLifecycle.Generation = 1;
        source.LogHandle = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, 0, nullptr);
        if (source.LogHandle == INVALID_HANDLE_VALUE) { Check(&context, false, L"ti-ring-fixture-log"); break; }
        const auto doc = MakeSnapshotFixture();
        uint64_t written = 0;
        const auto emit = [&](size_t count)
        {
            for (size_t i = 0; i < count; ++i)
            {
                auto item = MakeTiEvent(100 + ++written, 100, 0, L"FixtureRead", L"clean.exe");
                item.Sequence = 0; // assigned by RecordKeep
                item.ProcessCreateTime = 1;
                item.ProcessBootId = doc.BootId;
                source.RecordKeep(std::move(item));
            }
        };
        TimelineStore reader, late;
        reader.IngestTiRing(source, L"recent");
        const auto prior = reader.CaptureReviewWindow();
        auto emptyTi = source.CaptureReviewWindow();
        emit(2);
        auto prefix = source.CaptureReviewWindow(6);
        auto interrupted = source.CaptureReviewWindow(2);
        emit(1);
        Check(&context, source.Recent(0, false, &emptyTi).empty() && !emptyTi.Failed() &&
            emptyTi.Reads() == 1 && emptyTi.MaximumVisits() == 0 && !emptyTi.FirstSequence() &&
            !emptyTi.LastSequence(), L"reviewed-ti-empty-prefix-stays-empty");
        const auto newest = source.Recent(1, true, &prefix);
        const auto ordered = source.Recent(0, false, &prefix);
        const auto liveTi = source.Recent(1, true);
        Check(&context, source.Retains(prefix) && prefix.Stored() == 2 && prefix.FirstSequence() == 1 &&
            prefix.LastSequence() == 2 && prefix.MaximumVisits() == 12 && newest.size() == 1 &&
            newest[0].Sequence == 2 && ordered.size() == 2 && ordered[0].Sequence == 1 &&
            ordered[1].Sequence == 2 && liveTi.size() == 1 && liveTi[0].Sequence == 3,
            L"reviewed-ti-order-and-live-control");
        const auto pid = source.FilterByPid(100, 1, &prefix);
        const auto task = source.FilterByTask(L"fixtureread", 0, &prefix);
        const auto matches = source.Grep(L"operation=fixtureread", 0, &prefix);
        Check(&context, pid.size() == 1 && pid[0].Sequence == 2 && task.size() == 2 &&
            task[0].Sequence == 2 && task[1].Sequence == 1 && matches.size() == 2 &&
            matches[0].Sequence == 2 && matches[1].Sequence == 1 && source.FilterByPid(100, 0).size() == 3 &&
            source.Grep(L"fixture", 0).size() == 3 && source.FilterByTask(L"fixture", 0).size() == 3,
            L"reviewed-ti-pid-task-and-payload");
        std::map<std::wstring, uint64_t> tasks, images;
        size_t total = 0;
        source.Histogram(&tasks, &images, &total, &prefix);
        Check(&context, total == 2 && tasks[L"FixtureRead"] == 2 && images[L"clean.exe"] == 2 &&
            prefix.Reads() == 6 && !prefix.Failed(), L"reviewed-ti-histogram-excludes-append");
        source.Histogram(&tasks, &images, &total);
        Check(&context, total == 3 && tasks[L"FixtureRead"] == 3 && images[L"clean.exe"] == 3 &&
            source.Recent(1, false, &prefix).empty() && prefix.Failed() && !prefix.Expired() &&
            prefix.Reads() == 6, L"reviewed-ti-budget-rejects-extra-read");
        Check(&context, source.Grep(L"absent", 0, &interrupted).empty() && !interrupted.Failed() &&
            interrupted.Reads() == 1, L"reviewed-ti-no-match-consumes-pass");
        TiSubscriber other;
        auto initial = other.CaptureReviewWindow();
        auto foreign = source.CaptureReviewWindow();
        Check(&context, !other.Retains(foreign) && other.Recent(1, false, &foreign).empty() &&
            foreign.Expired() && foreign.Failed() && !foreign.Reads(), L"reviewed-ti-cross-subscriber");
        other.Clear();
        Check(&context, !other.Retains(initial) && other.Recent(0, true, &initial).empty() &&
            initial.Expired(), L"reviewed-ti-empty-clear-expires");
        emit(3);
        source.Histogram(&tasks, &images, &total, &interrupted);
        Check(&context, !source.Retains(interrupted) && interrupted.Expired() && interrupted.Failed() &&
            interrupted.Reads() == 1 && !total && tasks.empty() && images.empty() &&
            source.FilterByTask(L"fixture", 0, &interrupted).empty(), L"reviewed-ti-eviction-between-reads");
        const auto tail = reader.IngestTiRing(source, L"all", 1);
        const auto cursorBeforeRecent = reader.GetStats().TiRing.Cursor;
        const auto first = reader.IngestTiRing(source, L"recent", 1);
        auto ring = reader.GetStats().TiRing;
        std::atomic<uint32_t> noRows{0};
        TimelineScanBudget priorRead(0, noRows, {}, prior);
        const auto retained = reader.GetStats(&priorRead);
        const auto comparison = reader.ReconcileSnapshot(doc, {}, &priorRead);
        Check(&context, retained.TiRing.Sampled && retained.TiRing.Cursor == 0 &&
            comparison.TiRing.MissingSequences == 0 && !priorRead.IsIncomplete() && ring.MissingSequences == 3,
            L"reviewed-ti-coverage-does-not-advance-with-ring");
        Check(&context, tail.Added == 1 && cursorBeforeRecent == 0 && first.Added == 1 && ring.Sampled &&
            ring.Cursor == 4 && ring.MissingSequences == 3 && first.TiRingRecords == 3 && first.SourceRecords == 1,
            L"ti-early-empty-baseline-detects-eviction-after-limited-rescan");
        const auto second = reader.IngestTiRing(source, L"recent", 1);
        const auto duplicate = reader.IngestTiRing(source, L"recent", 1);
        ring = reader.GetStats().TiRing;
        Check(&context, second.Added == 1 && duplicate.SourceRecords == 1 && !duplicate.Added &&
            ring.Cursor == 6 && ring.MissingSequences == 3, L"ti-page-limit-and-dedup-preserve-coverage");
        late.IngestTiRing(source, L"all", 1);
        Check(&context, !late.GetStats().TiRing.Sampled && late.IngestTiRing(source, L"recent").SourceRecords == 3 &&
            late.GetStats().TiRing.MissingSequences == 0, L"ti-first-recent-read-withholds-prior-loss");
        emit(2);
        source.Clear();
        const auto cleared = reader.IngestTiRing(source, L"recent");
        const auto again = reader.IngestTiRing(source, L"recent");
        ring = reader.GetStats().TiRing;
        Check(&context, !cleared.SourceRecords && !cleared.Warnings.empty() && again.Warnings.empty() &&
            ring.Cursor == 8 && ring.MissingSequences == 5, L"ti-empty-cleared-ring-charges-once");

        emit(6);
        std::promise<void> start;
        auto release = start.get_future().share();
        const auto drain = [&] { release.wait(); return reader.IngestTiRing(source, L"recent", 1); };
        auto left = std::async(std::launch::async, drain);
        auto right = std::async(std::launch::async, drain);
        start.set_value();
        const auto a = left.get(), b = right.get();
        ring = reader.GetStats().TiRing;
        Check(&context, a.Added == 1 && b.Added == 1 && ring.Cursor == 13 && ring.MissingSequences == 8,
            L"ti-two-readers-consume-distinct-pages-and-count-gap-once");
        reader.IngestTiRing(source, L"recent");
        TimelineStore boundary;
        boundary.IngestTiRing(source, L"recent");
        ++source.TraceLifecycle.Generation;
        reader.IngestTiRing(source, L"recent");
        boundary.IngestTiRing(source, L"recent");
        const auto changed = boundary.ReconcileSnapshot(doc, {});
        Check(&context, changed.TiRing.GenerationChanges == 1 && changed.TiRing.Generation == 2 &&
            !changed.TiRing.MissingSequences && HasReconcileFinding(changed, L"snapshot-record-without-event",
                300, L"hidden.dll", L"source-discontinuous"), L"ti-session-boundary-without-assigned-loss");

        TimelineLiveEvent live = {};
        live.Type = KNDBG_TIMELINE_EVENT_IMAGE_LOAD;
        live.ProcessId = 100;
        live.Sequence = 1;
        reader.IngestKernelLive({live});
        const auto lost = reader.ReconcileSnapshot(doc, {});
        TimelineReconcileOptions onlyLive;
        onlyLive.Source = L"kernel-live";
        onlyLive.LiveDropped = 0;
        const auto unaffected = reader.ReconcileSnapshot(doc, onlyLive);
        TimelineReconcileOptions onlyImage;
        onlyImage.Domain = L"image";
        onlyImage.LiveDropped = 0;
        const auto imageView = reader.ReconcileSnapshot(doc, onlyImage);
        Check(&context, lost.TiRing.MissingSequences == 8 && !lost.LiveDropped && !lost.TimelineDropped &&
            HasReconcileFinding(lost, L"snapshot-record-without-event", 300, L"hidden.dll", L"loss-limited") &&
            unaffected.ComparedEvents == 1 && imageView.ComparedEvents == 1 &&
            HasReconcileFinding(unaffected, L"snapshot-record-without-event", 300, L"hidden.dll", L"no-live-event") &&
            HasReconcileFinding(imageView, L"snapshot-record-without-event", 300, L"hidden.dll", L"no-live-event") &&
            BuildTimelineReconcileJson(lost).find(L"\"missingSequences\":8") != std::wstring::npos,
            L"ti-negative-coverage-respects-source-filter");
        source.Clear();
        source.NextRingSequence = 1;
        emit(1);
        const auto recovered = reader.IngestTiRing(source, L"recent");
        ring = reader.GetStats().TiRing;
        Check(&context, recovered.SourceRecords == 1 && ring.Cursor == 1 && ring.CursorResets == 1 &&
            ring.MissingSequences == 8, L"ti-cursor-ahead-rebaselines-and-reads-new-record");
        reader.Clear();
        Check(&context, !reader.GetStats().TiRing.Sampled && reader.GetStats().TiRing.MissingSequences == 0 &&
            BuildTimelineStatusJson(reader.GetStats()).find(L"\"sampled\":false") != std::wstring::npos,
            L"timeline-clear-resets-ti-coverage");
        source.TraceLifecycle.Generation = 7;
        source.TraceLifecycle.FirstSequence = source.NextRingSequence;
        source.SessionLoss.Generation = 6;
        source.SessionLoss.Sample = source.SessionLoss.Attempt = TiLossRequest::Query;
        source.SessionLoss.Events = 10;
        reader.IngestTiRing(source, L"recent");
        ring = reader.GetStats().TiRing;
        Check(&context, ring.Generation == 7 && ring.SessionLoss.Generation == 7 && !ring.SessionLoss.HasSample() &&
            !ring.LastPositiveSessionLoss.HasSample() && ring.ReadEarlierGeneration,
            L"recent-page-rejects-another-generations-loss-receipt");
        source.SessionLoss.Generation = 7;
        source.SessionLoss.Events = 0;
        source.SessionLoss.SampleFileTime = source.SessionLoss.AttemptFileTime = 100;
        reader.IngestTiRing(source, L"recent");
        TimelineReconcileOptions sessionOnly;
        sessionOnly.Source = L"ti";
        const auto older = reader.ReconcileSnapshot(doc, sessionOnly);
        Check(&context, older.TiRing.SessionLoss.LatestSucceeded() && older.TiRing.GenerationChanges == 0 &&
            older.TiRing.GenerationFirstSequence == 2 && HasReconcileFinding(older, L"snapshot-record-without-event",
                300, L"hidden.dll", L"source-discontinuous"), L"current-session-zero-cannot-cover-older-retained-rows");
        source.SessionLoss.RealTimeBuffers = 2;
        reader.IngestTiRing(source, L"all");
        const auto afterAll = reader.GetStats().TiRing;
        reader.IngestTiRing(source, L"recent");
        ring = reader.GetStats().TiRing;
        Check(&context, !afterAll.LastPositiveSessionLoss.HasSample() && ring.LastPositiveSessionLoss.RealTimeBuffers == 2 &&
            ring.LastPositiveSessionLoss.Events == 0, L"only-recent-ingest-collects-session-loss");
        source.TraceLifecycle.Generation = source.SessionLoss.Generation = 8;
        source.SessionLoss.RealTimeBuffers = 0;
        source.SessionLoss.SampleFileTime = source.SessionLoss.AttemptFileTime = 200;
        reader.IngestTiRing(source, L"recent");
        const auto withPriorLoss = reader.ReconcileSnapshot(doc, sessionOnly);
        Check(&context, withPriorLoss.TiRing.SessionLoss.Generation == 8 && !withPriorLoss.TiRing.SessionLoss.HasReportedLoss() &&
            withPriorLoss.TiRing.LastPositiveSessionLoss.Generation == 7 && withPriorLoss.TiRing.LastPositiveSessionLoss.SampleFileTime == 100 &&
            HasReconcileFinding(withPriorLoss, L"snapshot-record-without-event", 300, L"hidden.dll", L"loss-limited"),
            L"later-zero-retains-the-original-session-with-buffer-loss");
        reader.Clear();
        const auto clearedCoverage = reader.GetStats().TiRing;
        Check(&context, !clearedCoverage.SessionLoss.HasSample() && !clearedCoverage.LastPositiveSessionLoss.HasSample() &&
            !clearedCoverage.ReadEarlierGeneration, L"clear-releases-session-loss-observations");
        source.Clear();
        source.TraceLifecycle.Generation = source.SessionLoss.Generation = 9;
        source.TraceLifecycle.FirstSequence = source.NextRingSequence;
        source.SessionLoss.SampleFileTime = source.SessionLoss.AttemptFileTime = 300;
        emit(1);
        reader.IngestTiRing(source, L"recent");
        const auto cleanSession = reader.ReconcileSnapshot(doc, sessionOnly);
        source.SessionLoss.Win32Status = ERROR_MORE_DATA;
        source.SessionLoss.AttemptFileTime = 400;
        reader.IngestTiRing(source, L"recent");
        const auto failedQuery = reader.ReconcileSnapshot(doc, sessionOnly);
        Check(&context, HasReconcileFinding(cleanSession, L"snapshot-record-without-event", 300, L"hidden.dll", L"no-live-event") &&
            HasReconcileFinding(failedQuery, L"snapshot-record-without-event", 300, L"hidden.dll", L"coverage-unknown") &&
            failedQuery.TiRing.SessionLoss.HasSample() && !failedQuery.TiRing.SessionLoss.LatestSucceeded() &&
            failedQuery.TiRing.SessionLoss.Events == 0 && failedQuery.TiRing.SessionLoss.SampleFileTime == 300 &&
            failedQuery.TiRing.SessionLoss.AttemptFileTime == 400, L"failed-query-retains-measured-zero-and-qualifies-a-ti-miss");
        source.SessionLoss.Win32Status = ERROR_SUCCESS;
        source.ExcludedCallbacks = {9, 5, 0, 0, 0};
        reader.IngestTiRing(source, L"recent");
        const auto metadataOnly = reader.ReconcileSnapshot(doc, sessionOnly);
        source.ExcludedCallbacks = {9, 6, 0, 0, 1};
        reader.IngestTiRing(source, L"all");
        const auto all = reader.GetStats().TiRing;
        reader.IngestTiRing(source, L"recent");
        reader.IngestKernelLive({live});
        const auto notice = reader.ReconcileSnapshot(doc, sessionOnly);
        const auto kernelView = reader.ReconcileSnapshot(doc, onlyLive);
        Check(&context, metadataOnly.TiRing.ExcludedCallbacks.Records == 5 &&
            HasReconcileFinding(metadataOnly, L"snapshot-record-without-event", 300, L"hidden.dll", L"no-live-event") &&
            !all.LastCallbackLoss.HasLossNotice() && notice.TiRing.LastCallbackLoss.LostFile == 1 &&
            !notice.TiRing.SessionLoss.HasReportedLoss() && !notice.TiRing.MissingSequences &&
            HasReconcileFinding(notice, L"snapshot-record-without-event", 300, L"hidden.dll", L"loss-limited") &&
            BuildTimelineReconcileJson(notice).find(L"\"ti_callback_loss_generation\":\"9\"") != std::wstring::npos &&
            HasReconcileFinding(kernelView, L"snapshot-record-without-event", 300, L"hidden.dll", L"no-live-event"),
            L"only-TI-scoped-misses-use-session-notifications-from-recent-reads");
        source.TraceLifecycle.Generation = source.SessionLoss.Generation = 10;
        source.ExcludedCallbacks = {10, 0, 0, 0, 0};
        reader.IngestTiRing(source, L"recent");
        const auto restarted = reader.GetStats().TiRing;
        reader.Clear();
        Check(&context, restarted.ExcludedCallbacks.Generation == 10 && !restarted.ExcludedCallbacks.HasLossNotice() &&
            restarted.LastCallbackLoss.Generation == 9 && restarted.LastCallbackLoss.LostFile == 1 &&
            !reader.GetStats().TiRing.LastCallbackLoss.HasLossNotice(), L"callback-loss-keeps-its-generation-until-reader-clear");
        source.CloseLogLocked();
    } while (false);

    do
    {
        TiSubscriber source;
        source.Options.RingCapacity = 3;
        source.LogHandle = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, 0, nullptr);
        if (source.LogHandle == INVALID_HANDLE_VALUE) { Check(&context, false, L"ti-removal-fixture-log"); break; }
        TimelineStore reader;
        reader.IngestTiRing(source, L"recent");
        const auto emit = [&](std::optional<TiEtwHeader> header) {
            TiEventRecord row;
            row.EtwHeader = header;
            source.RecordKeep(std::move(row));
        };
        const auto header = [](uint64_t generation, uint16_t logger, uint16_t cpu, bool indexed) {
            TiEtwHeader h;
            h.SubscriptionGeneration = generation;
            h.LoggerId = logger;
            h.Processor = cpu;
            h.Flags = indexed ? EVENT_HEADER_FLAG_PROCESSOR_INDEX : 0;
            return h;
        };
        emit(header(7, 19, 0, false));
        emit(header(7, 19, 0, true));
        emit(header(8, 19, 0, true));
        emit(header(8, 20, 0, true));
        emit(header(8, 20, 257, true));
        emit(std::nullopt);
        emit(header(0, 0, 0, true));
        emit(std::nullopt);
        emit(header(7, 19, 0, false));
        emit(header(7, 19, 0, true));
        source.Clear();
        reader.IngestTiRing(source, L"recent");
        const auto stats = reader.GetStats();
        const auto& gap = stats.TiRing.LastReaderGap;
        const auto counts = [&](TiRingProcessor cpu, unsigned overflow, unsigned cleared) {
            if (!gap) { return false; }
            const auto found = gap->ByProcessor.find(cpu);
            return found != gap->ByProcessor.end() && found->second.Overflow == overflow && found->second.Cleared == cleared;
        };
        Check(&context, gap && gap->FirstSequence == 1 && gap->LastSequence == 10 && !gap->OutsideHistory &&
            gap->ByProcessor.size() == 6 && counts({7, 19, 0, false}, 1, 1) && counts({7, 19, 0, true}, 1, 1) &&
            counts({8, 19, 0, true}, 1, 0) && counts({8, 20, 0, true}, 1, 0) && counts({8, 20, 257, true}, 1, 0) &&
            counts({0, 0, 0, true}, 1, 0) && gap->WithoutHeader.Overflow == 1 && gap->WithoutHeader.Cleared == 1 &&
            source.SnapshotStats().EventsDropped == 7, L"ti-gap-preserves-origin-cpu-encoding-and-removal-cause");
        const auto fenced = source.RecentAfterSequenceWithStatus(2, 1, false, 5);
        Check(&context, fenced.ReaderGap && fenced.ReaderGap->FirstSequence == 3 && fenced.ReaderGap->LastSequence == 5 &&
            fenced.ReaderGap->ByProcessor.size() == 3 && fenced.MissingBeforeFirst == 3 &&
            !source.RecentAfterSequenceWithStatus(2, 1, false, 2).ReaderGap &&
            !source.RecentAfterSequenceWithStatus(12, 1, false, UINT64_MAX).ReaderGap, L"ti-gap-clips-to-reader-fence");
        const auto reconciled = reader.ReconcileSnapshot(MakeSnapshotFixture(), {});
        Check(&context, gap && BuildTimelineReconcileJson(reconciled).find(BuildTiReaderGapJson(*gap)) != std::wstring::npos &&
            BuildTimelineStatusJson(stats).find(BuildTiReaderGapJson(*gap)) != std::wstring::npos &&
            !stats.TiRing.SessionLoss.HasSample(), L"ti-gap-is-local-to-the-reader-without-session-loss-sample");

        const size_t capacity = TiSubscriber::RemovalHistoryCapacity;
        source.Options.RingCapacity = static_cast<uint32_t>(capacity + 3);
        for (size_t i = 0; i < capacity + 6; ++i) { emit(std::nullopt); }
        source.Clear();
        reader.IngestTiRing(source, L"recent");
        const auto bulk = reader.GetStats().TiRing;
        const auto prefix = source.RecentAfterSequenceWithStatus(10, 1, false, 18);
        Check(&context, bulk.LastReaderGap && bulk.LastReaderGap->FirstSequence == 11 &&
            bulk.LastReaderGap->LastSequence == capacity + 16 && bulk.LastReaderGap->OutsideHistory == 6 &&
            bulk.LastReaderGap->ByProcessor.empty() && bulk.LastReaderGap->WithoutHeader.Cleared == capacity &&
            !bulk.LastReaderGap->WithoutHeader.Overflow && prefix.ReaderGap && prefix.ReaderGap->OutsideHistory == 6 &&
            prefix.ReaderGap->WithoutHeader.Cleared == 2, L"ti-gap-counts-expired-receipts-including-clipped-history");
        for (size_t i = 0; i < capacity + 3; ++i) { emit(std::nullopt); }
        source.Options.RingCapacity = 2;
        emit(std::nullopt);
        reader.IngestTiRing(source, L"recent");
        const auto shrink = reader.GetStats().TiRing.LastReaderGap;
        reader.Clear();
        Check(&context, shrink && shrink->OutsideHistory == 2 && shrink->WithoutHeader.Overflow == capacity &&
            !reader.GetStats().TiRing.LastReaderGap, L"ti-gap-bounded-on-capacity-reduction-and-reset-by-clear");
        source.Clear();
        source.NextRingSequence = UINT64_MAX - 3;
        source.TraceLifecycle.Generation = (1ULL << 53) + 1;
        reader.IngestTiRing(source, L"recent");
        emit(header(source.TraceLifecycle.Generation, 0, 0, true));
        source.Clear();
        reader.IngestTiRing(source, L"recent");
        const auto high = reader.GetStats().TiRing.LastReaderGap;
        const auto json = high ? BuildTiReaderGapJson(*high) : L"";
        Check(&context, high && high->FirstSequence == UINT64_MAX - 3 && high->LastSequence == high->FirstSequence &&
            !high->OutsideHistory && json.find(L"\"lastSequence\":\"18446744073709551612\"") != json.npos &&
            json.find(L"\"subscriptionGeneration\":\"9007199254740993\"") != json.npos,
            L"ti-gap-serializes-full-width-sequences-and-generations");
    } while (false);

    do
    {
        TimelineStore store(1024);

        std::vector<TimelineEvent> events;
        events.push_back(MakeProcessEvent(100, L"clean.exe"));
        events.push_back(MakeImageEvent(200, L"ghost.dll"));

        TimelineIngestResult ingest = store.IngestEvents(events);
        TimelineStats stats = store.GetStats();
        Check(&context, ingest.Added == 2 && stats.Stored == 2, L"ingest-counts");

        TimelineIngestResult duplicateIngest = store.IngestEvents(events);
        stats = store.GetStats();
        Check(
            &context,
            duplicateIngest.SourceRecords == 2 &&
                duplicateIngest.Added == 0 &&
                stats.Stored == 2,
            L"ingest-deduplicates-repeat-events");

        std::vector<TiEventRecord> tiEvents;
        tiEvents.push_back(MakeTiEvent(1000, 400, 500, L"KERNEL_THREATINT_TASK_ALLOCVM", L"suspect.exe"));
        AddTiPayloadField(&tiEvents.back(), L"BaseAddress", L"0x0000000012340000", L"ptr");
        AddTiPayloadField(&tiEvents.back(), L"RegionSize", L"8192", L"u64");
        AddTiPayloadField(&tiEvents.back(), L"Protection", L"PAGE_EXECUTE_READWRITE", L"u32");
        AddTiPayloadField(&tiEvents.back(), L"AllocationType", L"MEM_COMMIT|MEM_RESERVE", L"u32");
        tiEvents.push_back(MakeTiEvent(2000, 400, 500, L"KERNEL_THREATINT_TASK_WRITEVM", L"suspect.exe"));
        AddTiPayloadField(&tiEvents.back(), L"DesiredAccess", L"0x001F0FFF", L"hex32");
        AddTiPayloadField(&tiEvents.back(), L"StartAddress", L"0x0000000012350000", L"ptr");

        TimelineIngestResult tiIngest = store.IngestThreatIntel(tiEvents, L"recent");
        stats = store.GetStats();
        Check(
            &context,
            tiIngest.SourceRecords == 2 &&
                tiIngest.Added == 2 &&
                stats.BySource[L"ti"] == 2 &&
                stats.ByDomain[L"threat-intelligence"] == 2,
            L"ti-ingest-counts");

        TimelineQueryOptions tiQuery = {};
        tiQuery.Source = L"ti";
        tiQuery.Domain = L"threat-intelligence";
        tiQuery.HasProcessId = true;
        tiQuery.ProcessId = 400;
        tiQuery.Limit = 10;
        tiQuery.NewestFirst = false;
        std::vector<TimelineEvent> tiFiltered = store.Query(tiQuery);
        Check(
            &context,
            tiFiltered.size() == 2 &&
                tiFiltered[0].Action == L"KERNEL_THREATINT_TASK_ALLOCVM" &&
                tiFiltered[0].Risk == L"warning" &&
                tiFiltered[0].Evidence[L"memory_address"] == L"0x0000000012340000" &&
                tiFiltered[0].Evidence[L"allocation_size"] == L"8192" &&
                tiFiltered[0].Evidence[L"protection"] == L"PAGE_EXECUTE_READWRITE" &&
                tiFiltered[0].Evidence[L"allocation_type"] == L"MEM_COMMIT|MEM_RESERVE" &&
                tiFiltered[0].Evidence[L"payload.BaseAddress"] == L"0x0000000012340000" &&
                tiFiltered[0].Evidence[L"payload_type.BaseAddress"] == L"ptr" &&
                tiFiltered[1].Action == L"KERNEL_THREATINT_TASK_WRITEVM" &&
                tiFiltered[1].Risk == L"critical" &&
                tiFiltered[1].Evidence[L"desired_access"] == L"0x001F0FFF" &&
                tiFiltered[1].Evidence[L"start_address"] == L"0x0000000012350000" &&
                tiFiltered[1].Evidence[L"classification_reason"] == L"writevm",
            L"ti-classification-action-risk");

        // Re-present the already-ingested seq=1 record plus a newer seq event.
        // Sequence cursor must skip seq<=cursor while still accepting the new one,
        // even if a later synthetic batch reused an older timestamp.
        std::vector<TiEventRecord> repeatedTiEvents;
        repeatedTiEvents.push_back(tiEvents[0]); // same Sequence as first ingest
        repeatedTiEvents.push_back(MakeTiEvent(3000, 401, 500, L"KERNEL_THREATINT_TASK_OPENPROCESS", L"tool.exe"));
        TimelineIngestResult tiCursorIngest = store.IngestThreatIntel(repeatedTiEvents, L"recent");
        Check(
            &context,
            tiCursorIngest.SourceRecords == 1 &&
                tiCursorIngest.Added == 1 &&
                !tiCursorIngest.Warnings.empty(),
            L"ti-recent-cursor-skips-older-records");

        TimelineIngestResult tiBoundaryRepeat = store.IngestThreatIntel(repeatedTiEvents, L"recent");
        Check(
            &context,
            tiBoundaryRepeat.SourceRecords == 0 &&
                tiBoundaryRepeat.Added == 0 &&
                !tiBoundaryRepeat.Warnings.empty(),
            L"ti-recent-cursor-skips-boundary-records");

        TimelineIngestResult tiAllIngest = store.IngestThreatIntel(repeatedTiEvents, L"all");
        Check(
            &context,
            tiAllIngest.SourceRecords == 2 &&
                tiAllIngest.Added == 0,
            L"ti-all-rescans-ring-with-dedupe");

        // SetWindowsHook and SuspendThread promote to critical risk.
        std::vector<TiEventRecord> hookTiEvents;
        hookTiEvents.push_back(MakeTiEvent(310000, 402, 500, L"KERNEL_THREATINT_TASK_SETWINDOWSHOOK", L"injector.exe"));
        hookTiEvents.push_back(MakeTiEvent(320000, 402, 500, L"SuspendThread", L"injector.exe"));
        TimelineIngestResult hookIngest = store.IngestThreatIntel(hookTiEvents, L"all");
        TimelineQueryOptions hookQuery = {};
        hookQuery.Source = L"ti";
        hookQuery.HasProcessId = true;
        hookQuery.ProcessId = 402;
        hookQuery.Limit = 10;
        std::vector<TimelineEvent> hookFiltered = store.Query(hookQuery);
        bool hookCritical = false;
        bool suspendCritical = false;
        for (const TimelineEvent& item : hookFiltered)
        {
            if (item.Action == L"KERNEL_THREATINT_TASK_SETWINDOWSHOOK" &&
                item.Risk == L"critical")
            {
                hookCritical = true;
            }
            if (item.Action == L"SuspendThread" && item.Risk == L"critical")
            {
                suspendCritical = true;
            }
        }
        Check(
            &context,
            hookIngest.Added == 2 &&
                hookFiltered.size() == 2 &&
                hookCritical &&
                suspendCritical,
            L"ti-windowshook-and-suspendthread-are-critical");

        // Out-of-order ETW timestamp must not be skipped when Sequence advances.
        TimelineStore oooStore(1024);
        std::vector<TiEventRecord> oooFirst;
        oooFirst.push_back(MakeTiEvent(5000, 410, 500, L"KERNEL_THREATINT_TASK_ALLOCVM", L"ooo.exe"));
        Check(
            &context,
            oooStore.IngestThreatIntel(oooFirst, L"recent").Added == 1,
            L"ti-ooo-cursor-seed");
        std::vector<TiEventRecord> oooLate;
        TiEventRecord late = MakeTiEvent(1000, 411, 500, L"KERNEL_THREATINT_TASK_WRITEVM", L"ooo.exe");
        oooLate.push_back(late);
        TimelineIngestResult oooIngest = oooStore.IngestThreatIntel(oooLate, L"recent");
        Check(
            &context,
            oooIngest.SourceRecords == 1 &&
                oooIngest.Added == 1 &&
                late.Timestamp < oooFirst[0].Timestamp,
            L"ti-sequence-cursor-accepts-earlier-timestamp");

        TimelineQueryOptions query = {};
        query.Source = L"live";
        query.Domain = L"process";
        query.HasProcessId = true;
        query.ProcessId = 100;
        query.Limit = 10;
        query.NewestFirst = false;

        std::vector<TimelineEvent> filtered = store.Query(query);
        Check(
            &context,
            filtered.size() == 1 &&
                filtered[0].EventId == 1 &&
                filtered[0].ProcessId == 100,
            L"query-source-domain-pid");

        TimelineGraphQueryOptions graphOptions = {};
        graphOptions.Limit = 10;
        graphOptions.NewestFirst = false;
        TimelineGraphResult graph = store.BuildGraph(graphOptions);
        Check(&context, HasGraphNode(graph, L"process", L"100"), L"graph-process-node");
        Check(&context, HasGraphNode(graph, L"image", L"ghost.dll"), L"graph-image-node");
        Check(&context, HasGraphEdgeKind(graph, L"process-loads-image"), L"graph-image-edge");

        TimelineStore semanticStore(1024);
        std::vector<TimelineEvent> semanticEvents;
        TimelineEvent cross = MakeSemanticEvent(
            400000000,
            L"sensor",
            L"process",
            L"WriteVirtualMemory",
            900,
            901,
            L"writer.exe",
            L"info");
        cross.Evidence[L"boot_id"] = L"boot-semantic";
        semanticEvents.push_back(cross);

        TimelineEvent network = MakeSemanticEvent(
            401000000,
            L"sensor",
            L"network",
            L"tcp-connect",
            900,
            0,
            L"",
            L"warning");
        network.Evidence[L"remote_ip"] = L"203.0.113.10";
        network.Evidence[L"remote_port"] = L"443";
        semanticEvents.push_back(network);

        TimelineEvent dns = MakeSemanticEvent(
            402000000,
            L"sensor",
            L"dns",
            L"dns-query",
            900,
            0,
            L"",
            L"warning");
        dns.Evidence[L"dns_query"] = L"stage.example.test";
        semanticEvents.push_back(dns);

        TimelineEvent file = MakeSemanticEvent(
            403000000,
            L"sensor",
            L"file",
            L"file-write",
            900,
            0,
            L"",
            L"info");
        file.Evidence[L"file_path"] = L"C:\\Users\\Public\\dropper.exe";
        semanticEvents.push_back(file);

        TimelineEvent registry = MakeSemanticEvent(
            404000000,
            L"sensor",
            L"registry",
            L"set-value",
            900,
            0,
            L"",
            L"info");
        registry.Evidence[L"registry_key"] = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Bad";
        semanticEvents.push_back(registry);

        TimelineEvent service = MakeSemanticEvent(
            405000000,
            L"sensor",
            L"service",
            L"create-service",
            900,
            0,
            L"",
            L"info");
        service.Evidence[L"service_name"] = L"BadSvc";
        semanticEvents.push_back(service);

        TimelineEvent task = MakeSemanticEvent(
            406000000,
            L"sensor",
            L"scheduled-task",
            L"register-task",
            900,
            0,
            L"",
            L"info");
        task.Evidence[L"task_name"] = L"\\BadTask";
        semanticEvents.push_back(task);

        TimelineEvent wmi = MakeSemanticEvent(
            407000000,
            L"sensor",
            L"wmi",
            L"consumer-binding",
            900,
            0,
            L"",
            L"info");
        wmi.Evidence[L"wmi_consumer"] = L"BadConsumer";
        semanticEvents.push_back(wmi);

        TimelineEvent memory = MakeSemanticEvent(
            408000000,
            L"sensor",
            L"vad",
            L"RW->RX protect",
            900,
            0,
            L"",
            L"info");
        memory.Evidence[L"vad_address"] = L"0x000001234000";
        memory.Evidence[L"protection"] = L"RW->RX";
        semanticEvents.push_back(memory);

        TimelineEvent remoteThread = MakeSemanticEvent(
            409000000,
            L"kernel-live",
            L"thread",
            L"thread-create",
            900,
            0,
            L"pid:900 tid:60000",
            L"info");
        remoteThread.ThreadId = 60000;
        remoteThread.Evidence[L"creator_pid"] = L"901";
        remoteThread.Evidence[L"creator_tid"] = L"70000";
        remoteThread.Evidence[L"source_pid"] = L"901";
        remoteThread.Evidence[L"target_pid"] = L"900";
        remoteThread.Evidence[L"remote_thread"] = L"true";
        remoteThread.Evidence[L"cross_process_operation"] = L"createremotethread";
        semanticEvents.push_back(remoteThread);

        TimelineIngestResult semanticIngest = semanticStore.IngestEvents(semanticEvents);
        Check(&context, semanticIngest.Added == semanticEvents.size(), L"semantic-ingest-counts");

        SnapshotDiffResult diffFixture = {};
        diffFixture.BaselineLabel = L"before";
        diffFixture.CurrentLabel = L"after";
        SnapshotDiffFinding diffFinding = {};
        diffFinding.Kind = L"added";
        diffFinding.NewRecord.Domain = L"drivers";
        diffFinding.NewRecord.Identity = L"bad.sys dispatch hook";
        diffFinding.NewRecord.Display = L"bad.sys dispatch hook";
        diffFinding.NewRecord.Risk = L"high";
        diffFinding.NewRecord.Evidence[L"pid"] = L"900";
        diffFixture.Findings.push_back(diffFinding);
        SnapshotDiffFinding registryDiffFinding = {};
        registryDiffFinding.Kind = L"added";
        registryDiffFinding.NewRecord.Domain = L"registry";
        registryDiffFinding.NewRecord.Identity = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Bad";
        registryDiffFinding.NewRecord.Display = L"Run key added";
        registryDiffFinding.NewRecord.Risk = L"high";
        registryDiffFinding.NewRecord.Evidence[L"pid"] = L"900";
        registryDiffFinding.NewRecord.Evidence[L"key_path"] =
            L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Bad";
        diffFixture.Findings.push_back(registryDiffFinding);
        TimelineIngestResult diffIngest = semanticStore.IngestSnapshotDiff(diffFixture, L"selftest");
        Check(&context, diffIngest.Added == 2, L"snapshot-diff-ingest");

        std::vector<TimelineEvent> semanticStored = semanticStore.AllEvents();
        Check(
            &context,
            HasEventEvidence(semanticStored, L"process_instance_id", L"boot:boot-semantic|pid:900") &&
                HasEventEvidence(semanticStored, L"process_instance_id_basis", L"pid-only") &&
                HasEventEvidence(semanticStored, L"cross_process_operation", L"writevm") &&
                HasEventEvidence(semanticStored, L"network_endpoint", L"203.0.113.10:443") &&
                HasEventEvidence(semanticStored, L"file_executable", L"true") &&
                HasEventEvidence(semanticStored, L"registry_persistence", L"true") &&
                HasEventEvidence(semanticStored, L"remote_thread", L"true") &&
                HasEventEvidencePair(
                    semanticStored,
                    L"snapshot_diff_subject",
                    L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Bad",
                    L"analysis_family",
                    L"snapshot-diff"),
            L"semantic-normalization-evidence");

        TimelineGraphQueryOptions semanticGraphOptions = {};
        semanticGraphOptions.Limit = 64;
        semanticGraphOptions.NewestFirst = false;
        TimelineGraphResult semanticGraph = semanticStore.BuildGraph(semanticGraphOptions);
        Check(
            &context,
            HasGraphEdgeKind(semanticGraph, L"cross-process-writevm") &&
                HasGraphEdgeKind(semanticGraph, L"process-connects-host") &&
                HasGraphEdgeKind(semanticGraph, L"process-queries-dns") &&
                HasGraphEdgeKind(semanticGraph, L"process-touches-file") &&
                HasGraphEdgeKind(semanticGraph, L"process-modifies-registry") &&
                HasGraphEdgeKind(semanticGraph, L"process-controls-service") &&
                HasGraphEdgeKind(semanticGraph, L"process-controls-task") &&
                HasGraphEdgeKind(semanticGraph, L"process-controls-wmi") &&
                HasGraphEdgeKind(semanticGraph, L"process-changes-memory") &&
                HasGraphEdgeKind(semanticGraph, L"cross-process-createremotethread"),
            L"semantic-graph-edges");

        TimelineAnalysisResult semanticAnalysis = semanticStore.AnalyzeLiveSignals(64);
        Check(
            &context,
                HasAnalysisFinding(semanticAnalysis, L"cross-process-manipulation") &&
                HasAnalysisFinding(semanticAnalysis, L"network-near-suspicious-activity") &&
                HasAnalysisFinding(semanticAnalysis, L"network-dns-activity") &&
                HasAnalysisFinding(semanticAnalysis, L"executable-file-artifact") &&
                HasAnalysisFinding(semanticAnalysis, L"registry-persistence-change") &&
                HasAnalysisFinding(semanticAnalysis, L"service-persistence-change") &&
                HasAnalysisFinding(semanticAnalysis, L"scheduled-task-change") &&
                HasAnalysisFinding(semanticAnalysis, L"wmi-persistence-change") &&
                HasAnalysisFinding(semanticAnalysis, L"memory-executable-transition") &&
                HasAnalysisFinding(semanticAnalysis, L"snapshot-diff-milestone"),
            L"semantic-analysis-findings");

        TimelineStore analysisStore(1024);
        std::vector<TimelineEvent> analysisEvents;
        analysisEvents.push_back(MakeKernelLiveEvent(100000000, L"process", L"process-create", 700, 0, L"blink.exe"));
        analysisEvents.push_back(MakeKernelLiveEvent(115000000, L"process", L"process-exit", 700, 0, L"blink.exe"));
        analysisEvents.push_back(MakeKernelLiveEvent(120000000, L"thread", L"thread-create", 700, 9001, L"pid:700 tid:9001"));
        analysisEvents.push_back(MakeKernelLiveEvent(122000000, L"thread", L"thread-exit", 700, 9001, L"pid:700 tid:9001"));
        analysisEvents.push_back(MakeKernelLiveEvent(130000000, L"image", L"image-load", 800, 0, L"inject.dll"));
        analysisEvents.push_back(MakeKernelLiveEvent(131000000, L"thread", L"thread-create", 800, 9002, L"pid:800 tid:9002"));
        analysisStore.IngestEvents(analysisEvents);
        Check(
            &context,
            HasEventEvidence(analysisStore.AllEvents(), L"process_image_context", L"inject.dll"),
            L"thread-event-process-image-context");
        std::vector<TiEventRecord> analysisTiEvents;
        analysisTiEvents.push_back(MakeTiEvent(129000000, 400, 800, L"KERNEL_THREATINT_TASK_WRITEVM", L"suspect.exe"));
        analysisStore.IngestThreatIntel(analysisTiEvents, L"all");
        TimelineAnalysisResult analysis = analysisStore.AnalyzeLiveSignals(16);
        Check(
            &context,
            HasAnalysisFinding(analysis, L"short-lived-process") &&
                HasAnalysisFinding(analysis, L"short-lived-thread") &&
                HasAnalysisFinding(analysis, L"ti-near-thread-activity") &&
                HasAnalysisFinding(analysis, L"ti-near-image-load"),
            L"analysis-live-findings");
        std::wstring analysisJson = BuildTimelineAnalysisJson(analysis);
        Check(
            &context,
            analysisJson.find(L"kn-live-dbg.timeline-analysis.v1") != std::wstring::npos &&
                analysisJson.find(L"short-lived-process") != std::wstring::npos &&
                analysisJson.find(L"ti-near-thread-activity") != std::wstring::npos,
            L"analysis-json-schema");

        TimelineDashboardDocument dashboard = {};
        dashboard.Stats = store.GetStats();
        dashboard.Analysis = analysis;
        dashboard.Events = store.AllEvents();
        std::vector<TimelineEvent> semanticDashboardEvents = semanticStore.AllEvents();
        for (const TimelineEvent& event : semanticDashboardEvents)
        {
            dashboard.Events.push_back(event);
            ++dashboard.Stats.BySource[event.Source.empty() ? L"<unknown>" : event.Source];
            ++dashboard.Stats.ByDomain[event.Domain.empty() ? L"<unknown>" : event.Domain];
        }
        dashboard.Stats.Stored = static_cast<uint64_t>(dashboard.Events.size());
        dashboard.GeneratedUtc = L"2026-06-30T00:00:00Z";
        dashboard.Warnings.push_back(L"self-test dashboard warning");
        dashboard.TotalStored = dashboard.Stats.Stored;
        dashboard.MaxEvents = 10000;
        dashboard.HasLiveStatus = true;
        dashboard.LiveFlags =
            KNDBG_TIMELINE_STATUS_ACTIVE |
            KNDBG_TIMELINE_STATUS_PROCESS_CALLBACK |
            KNDBG_TIMELINE_STATUS_IMAGE_CALLBACK |
            KNDBG_TIMELINE_STATUS_THREAD_CALLBACK;
        dashboard.LiveCapacity = 4096;
        dashboard.LiveQueued = 64;
        dashboard.LiveDropped = 1;
        dashboard.LiveNextSequence = 42;
        dashboard.AutoDrainRunning = true;
        dashboard.AutoDrainBatches = 3;
        dashboard.AutoDrainEvents = 10;
        dashboard.AutoDrainAdded = 9;
        std::wstring dashboardHtml = BuildTimelineDashboardHtml(dashboard);
        Check(
            &context,
            dashboardHtml.find(L"kn-live-dbg.timeline-dashboard.v1") != std::wstring::npos &&
                dashboardHtml.find(L"kn-live-dbg.timeline-analysis.v1") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"pidFilter\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"imageFilter\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"taskFilter\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"analystFocus\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"tiFocus\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"findingFocus\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"exportJsonl\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"snapshotStatus\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"statusGenerated\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"liveMode\"") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"autoDrainState\"") != std::wstring::npos &&
                dashboardHtml.find(L"\"threadCallback\":true") != std::wstring::npos &&
                dashboardHtml.find(L"function exportJsonl()") != std::wstring::npos &&
                dashboardHtml.find(L"function renderLiveStatus") != std::wstring::npos &&
                dashboardHtml.find(L"function renderAnalystFocus") != std::wstring::npos &&
                dashboardHtml.find(L"function isMemorySignal") != std::wstring::npos &&
                dashboardHtml.find(L"RWX VAlloc is not present") != std::wstring::npos &&
                dashboardHtml.find(L"Injection-relevant activity present") != std::wstring::npos &&
                dashboardHtml.find(L"function renderFindings") != std::wstring::npos &&
                dashboardHtml.find(L"function renderEvidenceFields") != std::wstring::npos &&
                dashboardHtml.find(L"Evidence Fields") != std::wstring::npos &&
                dashboardHtml.find(L"evidence-table") != std::wstring::npos &&
                dashboardHtml.find(L"function selectableFindingEventId") != std::wstring::npos &&
                dashboardHtml.find(L"function relatedEvents") != std::wstring::npos &&
                dashboardHtml.find(L"function timelineScale") != std::wstring::npos &&
                dashboardHtml.find(L"markerPosition(scale, item.index, events.length)") != std::wstring::npos &&
                dashboardHtml.find(L"self-test dashboard warning") != std::wstring::npos &&
                dashboardHtml.find(L"function relationshipLabel") != std::wstring::npos &&
                dashboardHtml.find(L"function relationshipHint") != std::wstring::npos &&
                dashboardHtml.find(L"Relationship graph") != std::wstring::npos &&
                dashboardHtml.find(L"Existing process baseline") != std::wstring::npos &&
                dashboardHtml.find(L"data-ti-task") != std::wstring::npos &&
                dashboardHtml.find(L"View: generated snapshot") != std::wstring::npos &&
                dashboardHtml.find(L"id=\"appWindow\"") != std::wstring::npos &&
                dashboardHtml.find(L"data-view=\"events\"") != std::wstring::npos &&
                dashboardHtml.find(L"data-view=\"relationships\"") != std::wstring::npos &&
                dashboardHtml.find(L"data-view=\"evidence\"") != std::wstring::npos &&
                dashboardHtml.find(L"class=\"events-panel\"") != std::wstring::npos &&
                dashboardHtml.find(L"class=\"relationships-panel\"") != std::wstring::npos &&
                dashboardHtml.find(L"mode-events") != std::wstring::npos &&
                dashboardHtml.find(L"mode-relationships") != std::wstring::npos &&
                dashboardHtml.find(L"mode-evidence") != std::wstring::npos &&
                dashboardHtml.find(L"function setDashboardMode") != std::wstring::npos &&
                dashboardHtml.find(L"function applyDashboardMode") != std::wstring::npos &&
                dashboardHtml.find(L"function focusDashboardTarget") == std::wstring::npos &&
                dashboardHtml.find(L"--left-width") != std::wstring::npos &&
                dashboardHtml.find(L"--side-width") != std::wstring::npos &&
                dashboardHtml.find(L"--timeline-height") != std::wstring::npos &&
                dashboardHtml.find(L"--relationships-width") != std::wstring::npos &&
                dashboardHtml.find(L"data-resize=\"left\"") != std::wstring::npos &&
                dashboardHtml.find(L"data-resize=\"side\"") != std::wstring::npos &&
                dashboardHtml.find(L"data-resize=\"timeline\"") != std::wstring::npos &&
                dashboardHtml.find(L"data-resize=\"relationships\"") != std::wstring::npos &&
                dashboardHtml.find(L"function initSplitters") != std::wstring::npos &&
                dashboardHtml.find(L"function resizeValue") != std::wstring::npos &&
                dashboardHtml.find(L"height: 100vh") != std::wstring::npos &&
                dashboardHtml.find(L"overflow-y: auto") != std::wstring::npos &&
                dashboardHtml.find(L"grid-template-rows: auto auto minmax(0, 1fr)") != std::wstring::npos &&
                dashboardHtml.find(L"grid-template-rows: auto minmax(0, 1fr)") != std::wstring::npos &&
                dashboardHtml.find(L"min-width: 1360px") != std::wstring::npos &&
                dashboardHtml.find(L"min-width: 1532px") != std::wstring::npos &&
                dashboardHtml.find(L"<div>Target</div>") != std::wstring::npos &&
                dashboardHtml.find(L"function eventSearchText") != std::wstring::npos &&
                dashboardHtml.find(L"function eventPidValues") != std::wstring::npos &&
                dashboardHtml.find(L"function targetPidValue") != std::wstring::npos &&
                dashboardHtml.find(L"function sourcePidValue") != std::wstring::npos &&
                dashboardHtml.find(L"function attachEventSelectionHandlers") != std::wstring::npos &&
                dashboardHtml.find(L"role=\\\"button\\\" tabindex=\\\"0\\\" data-event-id") != std::wstring::npos &&
                dashboardHtml.find(L"grid-template-columns: 52px 86px minmax(0, 1fr)") != std::wstring::npos &&
                dashboardHtml.find(L"overflow-wrap: anywhere") != std::wstring::npos &&
                dashboardHtml.find(L"class=\\\"related-summary\\\"") != std::wstring::npos &&
                dashboardHtml.find(L"function hasValue") != std::wstring::npos &&
                dashboardHtml.find(L"function entityCorrelationValues") != std::wstring::npos &&
                dashboardHtml.find(L"remote_thread") != std::wstring::npos &&
                dashboardHtml.find(L"Creator PID") != std::wstring::npos &&
                dashboardHtml.find(L"\"targetPid\":900") != std::wstring::npos &&
                dashboardHtml.find(L"\"creator_pid\":\"901\"") != std::wstring::npos &&
                dashboardHtml.find(L"cross-process-") != std::wstring::npos &&
                dashboardHtml.find(L"process-connects-host") != std::wstring::npos &&
                dashboardHtml.find(L"Related Events") != std::wstring::npos &&
                dashboardHtml.find(L"application/jsonl;charset=utf-8") != std::wstring::npos &&
                dashboardHtml.find(L"KERNEL_THREATINT_TASK_WRITEVM") != std::wstring::npos &&
                dashboardHtml.find(L"payload.BaseAddress") != std::wstring::npos &&
                dashboardHtml.find(L"payload_type.BaseAddress") != std::wstring::npos &&
                dashboardHtml.find(L"allocation_size") != std::wstring::npos &&
                dashboardHtml.find(L"ghost.dll") != std::wstring::npos &&
                dashboardHtml.find(L"https://") == std::wstring::npos,
            L"dashboard-html-self-contained");

        SnapshotDocument snapshot = MakeSnapshotFixture();
        CheckReconcileProvenance(&context);
        TimelineStore reconcileStore;
        TimelineLiveEvent clean = {}, ghost = {};
        clean.Type = KNDBG_TIMELINE_EVENT_PROCESS_CREATE;
        clean.ProcessId = 100;
        clean.ImagePath = L"clean.exe";
        ghost.Type = KNDBG_TIMELINE_EVENT_IMAGE_LOAD;
        ghost.ProcessId = 200;
        ghost.ImagePath = L"ghost.dll";
        reconcileStore.IngestKernelLive({clean, ghost});
        TimelineReconcileOptions reconcileOptions = {};
        reconcileOptions.Limit = 10;
        reconcileOptions.LiveDropped = 7;
        TimelineReconcileResult reconcile = reconcileStore.ReconcileSnapshot(snapshot, reconcileOptions);

        Check(
            &context,
            HasReconcileFinding(
                reconcile,
                L"event-without-snapshot-process",
                200,
                L"pid:200",
                L"event-backed"),
            L"reconcile-event-process-miss");
        Check(
            &context,
            HasReconcileFinding(
                reconcile,
                L"event-without-snapshot-image",
                200,
                L"ghost.dll",
                L"event-backed"),
            L"reconcile-event-image-miss");
        Check(
            &context,
            HasReconcileFinding(
                reconcile,
                L"snapshot-record-without-event",
                300,
                L"hidden.dll",
                L"loss-limited"),
            L"reconcile-snapshot-miss-loss-limited");
        Check(&context, !reconcile.Warnings.empty(), L"reconcile-warning-propagation");

        const auto noSample = reconcileStore.ReconcileSnapshot(snapshot, {});
        TimelineReconcileOptions failed;
        failed.LiveStatusError = L"Short timeline status response";
        const auto unavailable = reconcileStore.ReconcileSnapshot(snapshot, failed);
        TimelineReconcileOptions zero;
        zero.LiveDropped = 0;
        zero.Source = L"kernel-live";
        const auto measured = reconcileStore.ReconcileSnapshot(snapshot, zero);
        Check(&context, HasReconcileFinding(noSample, L"snapshot-record-without-event", 300, L"hidden.dll", L"coverage-unknown") &&
            BuildTimelineReconcileJson(noSample).find(L"\"kernelRingLoss\":{\"status\":\"not_sampled\",\"dropped\":null}") != std::wstring::npos,
            L"kernel-ring-counter-without-a-sample");
        Check(&context, HasReconcileFinding(unavailable, L"snapshot-record-without-event", 300, L"hidden.dll", L"coverage-unknown") &&
            BuildTimelineReconcileJson(unavailable).find(L"\"status\":\"unavailable\",\"dropped\":null,\"error\":\"Short timeline status response\"") != std::wstring::npos,
            L"kernel-ring-status-failure-retains-the-original-error");
        Check(&context, HasReconcileFinding(measured, L"snapshot-record-without-event", 300, L"hidden.dll", L"no-live-event") &&
            BuildTimelineReconcileJson(measured).find(L"\"kernelRingLoss\":{\"status\":\"sampled\",\"dropped\":0}") != std::wstring::npos,
            L"kernel-ring-reported-zero-differs-from-unavailable");
        TiEventRecord tiRow{};
        tiRow.ProcessId = 100;
        tiRow.Sequence = 1;
        tiRow.Timestamp = 100;
        tiRow.ProcessBootId = snapshot.BootId;
        tiRow.ProcessCreateTime = 1;
        reconcileStore.IngestThreatIntel({tiRow}, L"all");
        reconcileOptions.Source = L"TI";
        const auto tiOnly = reconcileStore.ReconcileSnapshot(snapshot, reconcileOptions);
        Check(&context, tiOnly.LiveDropped == 7 && tiOnly.ComparedEvents == 1 &&
            HasReconcileFinding(tiOnly, L"snapshot-record-without-event", 300, L"hidden.dll", L"coverage-unknown") &&
            BuildTimelineReconcileJson(tiOnly).find(L"\"ti_session_loss_status\":\"not_sampled\"") != std::wstring::npos &&
            BuildTimelineReconcileJson(tiOnly).find(L"\"live_dropped\"") == std::wstring::npos,
            L"kernel-ring-loss-does-not-qualify-a-ti-only-search");

        std::wstring json = BuildTimelineReconcileJson(reconcile);
        Check(
            &context,
            json.find(L"kn-live-dbg.timeline-reconcile.v1") != std::wstring::npos &&
                json.find(L"\"liveDropped\":7") != std::wstring::npos,
            L"reconcile-json-schema");

        std::wcout << L"[timeline.selftest] passed=" << context.Passed
                   << L" failed=" << context.Failed << L"\n";
        if (context.Failed == 0)
        {
            exitCode = 0;
        }
    } while (false);

    return exitCode;
}
