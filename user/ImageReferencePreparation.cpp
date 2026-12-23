#include "ImageReferencePreparation.h"
#include "KmonAnalysisIdle.h"
#include "KmonWriterRuntime.h"
#include "ObservationPublicationClock.h"
#include "KmonFairRing.h"
#include "KmonCaptureScheduling.h"
#include <condition_variable>
#include <chrono>
#include <map>
#include <mutex>
#include <thread>

namespace
{
    // A worker can finish before acquiring Mutex to publish. Never
    // inspect a running result or assume Ready is in finish order.
    constexpr uint64_t BusyCheckMs = 100;
    constexpr uint64_t LeaseCheckMs(uint64_t now, uint64_t finished)
    {
        constexpr auto lifetime = ImageReferencePreparation::ContentReadyLifetimeMs;
        if (finished > now) { return BusyCheckMs; }
        const auto age = now - finished;
        return age < lifetime ? lifetime - age : 0;
    }

#if defined(KN_PREPARATION_TEST)
    static_assert(LeaseCheckMs(7000, 7000) == 5000);
    static_assert(LeaseCheckMs(7000, 2001) == 1);
    static_assert(LeaseCheckMs(7000, 2000) == 0 && LeaseCheckMs(7000, 1999) == 0);
    static_assert(LeaseCheckMs(UINT64_MAX, UINT64_MAX - 1) == 4999);
    static_assert(LeaseCheckMs(5, 6) == BusyCheckMs);
#endif

    // Owned fixture only. The observer borrows both worker handles until
    // Close, before either thread is joined. It never takes the queue mutex.
    class WorkerActivity
    {
        static constexpr size_t Capacity = 1024;
        static constexpr DWORD PeriodMs = 2;
        using Handles = std::array<HANDLE, 2>;
        struct Pair
        {
            std::array<KmonThreadRuntimeReading, 2> Workers{};
            void Sample(const Handles& threads) noexcept
            {
                for (size_t i = 0; i < Workers.size(); ++i) { Workers[i].Sample(threads[i]); }
            }
            std::wstring Json() const { return L"[" + Workers[0].Json() + L"," + Workers[1].Json() + L"]"; }
        };
        struct Window
        {
            uint64_t Episode = 0;
            Pair Before, After;
        };
        struct Round
        {
            uint64_t Ticket = 0, Claimed = 0;
            Pair Data;
        };
        Handles Threads{};
        std::array<Window, 4> Windows{};
        std::array<Round, Capacity> Rounds{};
        size_t Used = 0;
        std::thread Observer;
        std::mutex Mutex;
        std::condition_variable Change;
        uint64_t Active = 0;
        bool Done = false, Invalid = false;
        uint64_t StartUs = 0, EndUs = 0;

        void Observe()
        {
            std::unique_lock<std::mutex> lock(Mutex);
            while (Used < Capacity)
            {
                Change.wait(lock, [&] { return Done || Active; });
                if (Done) { return; }
                auto& row = Rounds[Used++];
                row.Ticket = Active;
                row.Claimed = ObservationPublicationNowUs();
                lock.unlock();
                row.Data.Sample(Threads);
                lock.lock();
                if (Used < Capacity)
                {
                    Change.wait_for(lock, std::chrono::milliseconds(PeriodMs),
                        [&] { return Done || Active != row.Ticket; });
                }
            }
        }

    public:
        ~WorkerActivity() { Close(); }

        void Start(const Handles& threads)
        {
            Threads = threads;
            StartUs = ObservationPublicationNowUs();
            Observer = std::thread(&WorkerActivity::Observe, this);
        }

        // The pressure fixture has a single outstanding request in each
        // pool. A second admission cannot replace an active measurement.
        void Begin(uint64_t ticket, uint64_t episode)
        {
            if (ticket < 1 || ticket > Windows.size() || EndUs) { Invalid = true; return; }
            auto& window = Windows[static_cast<size_t>(ticket - 1)];
            window.Episode = episode;
            window.Before.Sample(Threads);
            {
                std::lock_guard<std::mutex> lock(Mutex);
                if (Active) { Invalid = true; return; }
                Active = ticket;
            }
            Change.notify_one();
        }

        void Returned()
        {
            uint64_t ticket;
            {
                std::lock_guard<std::mutex> lock(Mutex);
                ticket = Active;
                Active = 0;
            }
            Change.notify_one();
            if (!ticket) { Invalid = true; return; }
            Windows[static_cast<size_t>(ticket - 1)].After.Sample(Threads);
        }

        void Close()
        {
            if (!Observer.joinable()) { return; }
            {
                std::lock_guard<std::mutex> lock(Mutex);
                Done = true;
            }
            Change.notify_one();
            Observer.join();
            EndUs = ObservationPublicationNowUs();
        }

        std::wstring Json() const
        {
            if (Invalid || !EndUs || Active) { return {}; }
            const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
            std::wstring windows, rounds;
            for (size_t i = 0; i < Windows.size(); ++i)
            {
                const auto& w = Windows[i];
                if (!w.Episode || !w.After.Workers.back().End) { return {}; }
                if (i) { windows += L","; }
                windows += L"{\"ticket\":" + n(i + 1) + L",\"episode\":" + n(w.Episode) +
                    L",\"before\":" + w.Before.Json() + L",\"after\":" + w.After.Json() + L"}";
            }
            for (size_t i = 0; i < Used; ++i)
            {
                const auto& r = Rounds[i];
                if (i) { rounds += L","; }
                rounds += L"{\"ticket\":" + n(r.Ticket) + L",\"claimed_us\":" + n(r.Claimed) +
                    L",\"workers\":" + r.Data.Json() + L"}";
            }
            return L"{\"start_us\":" + n(StartUs) + L",\"end_us\":" + n(EndUs) + L",\"capacity\":" + n(Capacity) +
                L",\"period_ms\":" + n(PeriodMs) + L",\"capacity_reached\":" + (Used == Capacity ? L"true" : L"false") +
                L",\"round_count\":" + n(Used) + L",\"windows\":[" + windows + L"],\"rounds\":[" + rounds + L"]}";
        }
    };

    uint64_t RetainedBytes(const ImageReferencePreparation::Prepared& p)
    {
        const auto& r = p.Reference;
        uint64_t bytes = sizeof(p) + r.Sections.capacity() * sizeof(executable_image::DiskPeSection) +
            r.RelocationPages.size() * 64ull + r.BaseRelocations.capacity() * sizeof(executable_image::DiskPeBaseRelocation) +
            (r.CrossPageRelocationRanges.capacity() + r.LoaderMutableRanges.capacity() + r.DynamicRelocationRanges.capacity()) *
                sizeof(executable_image::DiskPeMutableRange) + r.Rel32Overrides.capacity() * sizeof(executable_image::DiskPeRel32Override) +
            p.Sweep.Ranges.capacity() * sizeof(ObservationRange);
        for (const auto& section : r.Sections) { bytes += section.Name.capacity() * sizeof(wchar_t); }
        for (const auto& range : r.Rel32Overrides) { bytes += range.Targets.capacity() * sizeof(uint32_t); }
        return bytes + (p.Content ? p.Content->RetainedBytes() : 0);
    }
}

struct ImageReferencePreparation::State
{
    struct Entry
    {
        std::unique_ptr<Result> Output;
        std::atomic<bool> Cancel{false};
        bool Running = false, Ready = false;
        uint64_t ReleaseUs = 0;
        size_t WaitersAtSubmit = 0;
        bool SoleRequest = false, SignalOnSubmit = false;
    };
    struct Timing
    {
        uint64_t Attempts = 0, Prepared = 0, Failed = 0, Cancelled = 0;
        uint64_t RetainedSnapshots = 0, UnretainedLeases = 0;
        KmonLatencyHistogram Queue, Service, PreparedService, FailedService, CancelledService, AdmissionToReady;
    };
    struct Deferred { Request Work; Admission Reason; uint64_t First = 0, Last = 0, Attempts = 0; };
    mutable std::mutex Mutex;
    std::mutex Lifecycle;
    std::condition_variable Changed;
    std::map<uint64_t, std::shared_ptr<Entry>> Entries;
    std::map<ObservationIdentity::Key, std::deque<uint64_t>> Queues;
    KmonFairRing<ObservationIdentity::Key> Order;
    std::vector<uint64_t> Ready;
    std::deque<Deferred> Deferrals;
    std::array<std::thread, WorkerCount> Threads;
    std::array<Timing, 2> Timings;
    Loader Load;
    Kind Mode = Kind::Metadata;
    bool Started = false, Closing = false;
    size_t Running = 0, Peak = 0, Waiting = 0;
    uint64_t NextId = 0, Admitted = 0, Refused = 0, Invalid = 0, Applied = 0, Stale = 0;
    uint64_t CancelledQueued = 0, DiscardedReady = 0, DeferredEvicted = 0, Abandoned = 0;
    uint64_t InvalidClocks = 0, CancelIoRequests = 0, CancelIoAccepted = 0, WorkerFaults = 0;
    uint64_t ExpiredReady = 0;
    KmonLatencyHistogram ReadyToConsumer;
    // Take, disposition and expiry are distinct. Count the immutable result
    // once at transfer, including failed loads and later stale dispositions.
    struct Totals
    {
        uint64_t Samples = 0, Invalid = 0;
        uint64_t Queue = 0, Worker = 0, Publish = 0, ReadyToTake = 0;
        void Add(const Delivery& t) noexcept
        {
            if (t.StartedUs < t.QueuedUs || t.FinishedUs < t.StartedUs ||
                t.ReadyUs < t.FinishedUs || t.TakenUs < t.ReadyUs ||
                UINT64_MAX - Queue < t.StartedUs - t.QueuedUs ||
                UINT64_MAX - Worker < t.FinishedUs - t.StartedUs ||
                UINT64_MAX - Publish < t.ReadyUs - t.FinishedUs ||
                UINT64_MAX - ReadyToTake < t.TakenUs - t.ReadyUs)
            { ++Invalid; return; }
            ++Samples;
            Queue += t.StartedUs - t.QueuedUs;
            Worker += t.FinishedUs - t.StartedUs;
            Publish += t.ReadyUs - t.FinishedUs;
            ReadyToTake += t.TakenUs - t.ReadyUs;
        }
    };
    Totals PreparedTaken, OtherTaken;
    Delivery LastTaken;
    // Count starts, even if the owner later cancels or never takes the result.
    // All access (including the first longest sample on ties) is under Mutex.
    struct DispatchTotals
    {
        struct Sample
        {
            uint64_t Id = 0, Episode = 0;
            uint64_t QueueToRelease = 0, ReleaseToPick = 0, PickToStart = 0;
            size_t Waiters = 0;
            bool Sole = false, Signalled = false;
            uint64_t Duration() const noexcept { return QueueToRelease + ReleaseToPick + PickToStart; }
        } Longest;
        uint64_t Samples = 0, Invalid = 0, Sole = 0, Signalled = 0, WithWaiters = 0;
        uint64_t QueueToRelease = 0, ReleaseToPick = 0, PickToStart = 0;

        void Add(const Entry& entry, uint64_t picked) noexcept
        {
            const auto& t = entry.Output->Transit;
            if (entry.ReleaseUs < t.QueuedUs || picked < entry.ReleaseUs || t.StartedUs < picked)
            { ++Invalid; return; }
            const Sample row{t.Id, t.Episode, entry.ReleaseUs - t.QueuedUs, picked - entry.ReleaseUs,
                t.StartedUs - picked, entry.WaitersAtSubmit, entry.SoleRequest, entry.SignalOnSubmit};
            if (UINT64_MAX - QueueToRelease < row.QueueToRelease ||
                UINT64_MAX - ReleaseToPick < row.ReleaseToPick || UINT64_MAX - PickToStart < row.PickToStart)
            { ++Invalid; return; }
            if (!Samples || row.Duration() > Longest.Duration()) { Longest = row; }
            ++Samples;
            if (row.Sole) { ++Sole; }
            if (row.Signalled) { ++Signalled; }
            if (row.Waiters) { ++WithWaiters; }
            QueueToRelease += row.QueueToRelease;
            ReleaseToPick += row.ReleaseToPick;
            PickToStart += row.PickToStart;
        }
    } Dispatch;
    struct DispatchSignals
    {
        uint64_t Submit = 0, Take = 0, Abandon = 0, Cancel = 0, Expire = 0;
    } Signals;

    // Allocated before Start only for the four-ticket pressure fixture.
    // Mutex protects both the registration mask and the saved ticket rows.
    struct WorkerTrace
    {
        struct Wait
        {
            uint64_t RunUs = 0, EnterUs = 0, LastFalseUs = 0, ReturnUs = 0;
        };
        struct Row
        {
            uint64_t Episode = 0, QueuedUs = 0, NotifyBeginUs = 0, NotifyEndUs = 0;
            uint64_t ReleaseUs = 0, PickedUs = 0, StartedUs = 0;
            size_t Mask = 0, Worker = 0;
            Wait Window;
        };
        std::unique_ptr<WorkerActivity> Activity;
        size_t Registered = 0;
        std::array<Row, 4> Rows{};
        Row* TicketRow(uint64_t id) noexcept
        { return id && id <= Rows.size() ? &Rows[static_cast<size_t>(id - 1)] : nullptr; }
    };
    std::unique_ptr<WorkerTrace> Trace;

    // Under Mutex. A sleeping worker needs both queued work and a free
    // output slot. The predicate is authoritative even before registration.
    bool Dispatchable() const noexcept
    {
        return !Queues.empty() && Ready.size() + Running < ResultSlots;
    }
    bool SignalWork(uint64_t& counter, bool multiple = false, WorkerTrace::Row* row = nullptr) noexcept
    {
        if (Closing || Running == WorkerCount || !Dispatchable()) { return false; }
        ++counter;
        if (multiple) { Changed.notify_all(); }
        else
        {
            if (row) { row->NotifyBeginUs = ObservationPublicationNowUs(); }
            Changed.notify_one();
            if (row) { row->NotifyEndUs = ObservationPublicationNowUs(); }
        }
        return true;
    }

    void RemoveQueued(uint64_t id, const ObservationIdentity::Key& subject)
    {
        const auto it = Queues.find(subject);
        if (it == Queues.end()) { return; }
        auto& queue = it->second;
        queue.erase(std::remove(queue.begin(), queue.end(), id), queue.end());
        if (queue.empty()) { Queues.erase(it); Order.Remove(subject); }
    }
    void ExpireReady(uint64_t now)
    {
        if (Mode != Kind::Content) { return; }
        const auto before = Ready.size();
        for (auto it = Ready.begin(); it != Ready.end();)
        {
            const auto& result = *Entries.at(*it)->Output;
            if (result.Finished > now || now - result.Finished < ContentReadyLifetimeMs) { ++it; continue; }
            Entries.erase(*it); it = Ready.erase(it);
            ++ExpiredReady; ++DiscardedReady;
        }
        if (Ready.size() < before) { SignalWork(Signals.Expire, before - Ready.size() > 1); }
    }
};

ImageReferencePreparation::ImageReferencePreparation(Loader loader) : ImageReferencePreparation(Kind::Metadata, std::move(loader)) {}
ImageReferencePreparation::ImageReferencePreparation(Kind kind, Loader loader, std::shared_ptr<KmonAnalysisIdle> idle)
    : Data(std::make_unique<State>()), Idle(std::move(idle))
{ Data->Mode = kind; Data->Load = loader ? std::move(loader) : kind == Kind::Content ? LoadContent : LoadNative; }
ImageReferencePreparation::~ImageReferencePreparation() { RequestStop(); Join(); }

const wchar_t* ImageReferencePreparation::OutcomeName(Outcome outcome, Kind kind)
{
    switch (outcome)
    {
    case Outcome::Prepared: return kind == Kind::Content ? L"prepared_content_lease" : L"prepared_metadata";
    case Outcome::Unavailable: return L"reference_unavailable";
    case Outcome::NoExecutableRanges: return L"no_supported_executable_ranges";
    case Outcome::StorageLimit: return L"prepared_storage_limit";
    case Outcome::Cancelled: return L"cancelled";
    default: return L"fault";
    }
}
const wchar_t* ImageReferencePreparation::AdmissionName(Admission status)
{
    switch (status)
    {
    case Admission::Queued: return L"queued";
    case Admission::GlobalLimit: return L"global_limit";
    case Admission::SubjectLimit: return L"subject_limit";
    case Admission::Stopping: return L"stopping";
    default: return L"invalid";
    }
}

ImageReferencePreparation::Outcome ImageReferencePreparation::LoadNative(const Request& work,
    const std::atomic<bool>& stop, Prepared& value, std::wstring& error)
{
    if (stop.load()) { return Outcome::Cancelled; }
    if (!executable_image::ReadDiskPeMetadataCancelable(work.Path, &value.Reference, &error, stop))
    { return stop.load() ? Outcome::Cancelled : Outcome::Unavailable; }
    if (stop.load()) { return Outcome::Cancelled; }
    if (!value.Sweep.Initialize(value.Reference)) { return Outcome::NoExecutableRanges; }
    return stop.load() ? Outcome::Cancelled : Outcome::Prepared;
}

ImageReferencePreparation::Outcome ImageReferencePreparation::LoadContent(const Request& work,
    const std::atomic<bool>& stop, Prepared& value, std::wstring& error)
{
    if (stop.load()) { return Outcome::Cancelled; }
    value.Content = std::make_unique<ExecutableReferenceLease>();
    if (!value.Content->Open(work.Path, stop))
    { error = L"reference content lease unavailable"; return stop.load() ? Outcome::Cancelled : Outcome::Unavailable; }
    return stop.load() ? Outcome::Cancelled : Outcome::Prepared;
}

void ImageReferencePreparation::Start()
{
    auto& s = *Data;
    std::lock_guard<std::mutex> lifecycle(s.Lifecycle);
    std::unique_lock<std::mutex> lock(s.Mutex);
    if (s.Started || s.Closing) { return; }
    try
    {
        s.Ready.reserve(ResultSlots);
        for (size_t i = 0; i < s.Threads.size(); ++i)
        { s.Threads[i] = std::thread(&ImageReferencePreparation::Run, this, i); }
        if (s.Trace && s.Trace->Activity)
        {
            static_assert(WorkerCount == 2);
            s.Trace->Activity->Start({s.Threads[0].native_handle(), s.Threads[1].native_handle()});
        }
        s.Started = true;
    }
    catch (...)
    {
        s.Closing = true;
        lock.unlock(); s.Changed.notify_all();
        for (auto& thread : s.Threads) { if (thread.joinable()) { thread.join(); } }
        throw;
    }
}

ImageReferencePreparation::Ticket ImageReferencePreparation::Submit(Request work, uint64_t now)
{
    Start();
    auto& s = *Data;
    std::unique_lock<std::mutex> lock(s.Mutex);
    s.ExpireReady(GetTickCount64());
    if (work.Key.empty() || work.Key.size() > 65536 || work.Path.empty() || work.Path.size() > 32768 ||
        work.Key.find(L'\0') != std::wstring::npos || work.Path.find(L'\0') != std::wstring::npos ||
        work.Identity.BootId.empty() || work.Identity.BootId.size() > 128 || work.Base == 0 || work.Episode == 0 ||
        (work.Identity.ProcessId != 0 && !work.Identity.HasCanonicalKey()) || work.FirstSeen > now || s.NextId == UINT64_MAX)
    { ++s.Invalid; return {}; }
    Admission reason = Admission::Queued;
    const auto subject = work.Identity.CanonicalKey();
    size_t own = 0;
    for (const auto& item : s.Entries) { own += item.second->Output->Work.Identity.CanonicalKey() == subject; }
    if (s.Closing) { reason = Admission::Stopping; }
    else if (s.Entries.size() >= Capacity) { reason = Admission::GlobalLimit; }
    else if (own >= SubjectCapacity) { reason = Admission::SubjectLimit; }
    if (reason != Admission::Queued)
    {
        ++s.Refused;
        for (auto& d : s.Deferrals)
        { if (d.Work.Key == work.Key && d.Work.Episode == work.Episode) { d.Last = now; ++d.Attempts; d.Reason = reason; return {reason, 0}; } }
        if (s.Deferrals.size() == 64) { s.Deferrals.pop_front(); ++s.DeferredEvicted; }
        s.Deferrals.push_back({std::move(work), reason, now, now, 1});
        return {reason, 0};
    }
    auto entry = std::make_shared<State::Entry>();
    entry->Output = std::make_unique<Result>();
    auto& out = *entry->Output;
    out.Work = std::move(work); out.Id = ++s.NextId; out.Queued = now;
    s.Entries.emplace(out.Id, entry);
    try { s.Order.Add(subject); s.Queues[subject].push_back(out.Id); }
    catch (...)
    {
        s.RemoveQueued(out.Id, subject);
        if (s.Queues.count(subject) == 0) { s.Order.Remove(subject); }
        s.Entries.erase(out.Id); throw;
    }
    s.Deferrals.erase(std::remove_if(s.Deferrals.begin(), s.Deferrals.end(), [&](const auto& d)
        { return d.Work.Key == out.Work.Key && d.Work.Episode == out.Work.Episode; }), s.Deferrals.end());
    ++s.Admitted; s.Peak = (std::max)(s.Peak, s.Entries.size());
    out.Transit.Id = out.Id;
    out.Transit.Episode = out.Work.Episode;
    out.Transit.QueuedUs = ObservationPublicationNowUs();
    const Ticket ticket{Admission::Queued, out.Id};
    entry->WaitersAtSubmit = s.Waiting;
    entry->SoleRequest = s.Entries.size() == 1;
    auto* row = s.Trace ? s.Trace->TicketRow(out.Id) : nullptr;
    if (row) { row->Mask = s.Trace->Registered; }
    if (s.Trace && s.Trace->Activity) { s.Trace->Activity->Begin(out.Id, out.Work.Episode); }
    entry->SignalOnSubmit = s.SignalWork(s.Signals.Submit, false, row);
    // Include the notification call in the time under the queue lock.
    // After unlock the caller can only rely on its local ticket.
    entry->ReleaseUs = ObservationPublicationNowUs();
    entry.reset(); // Abandon or expiry must be able to close a ready file even if we stall.
    lock.unlock();
#if defined(KN_PREPARATION_TEST)
    extern void PreparationSubmitReleasedForTest() noexcept;
    PreparationSubmitReleasedForTest();
#endif
    return ticket;
}

void ImageReferencePreparation::Run(size_t worker)
{
    auto& s = *Data;
    // The owner freezes the trace pointer before launching either thread.
    auto* trace = s.Trace.get();
    State::WorkerTrace::Wait window;
    if (trace) { window.RunUs = ObservationPublicationNowUs(); }
#if defined(KN_PREPARATION_TEST)
    extern void PreparationBeforeWaitForTest() noexcept;
    PreparationBeforeWaitForTest();
#endif
    try
    {
    for (;;)
    {
        std::shared_ptr<State::Entry> entry;
        {
            std::unique_lock<std::mutex> lock(s.Mutex);
            const auto available = [&]
            {
                s.ExpireReady(GetTickCount64());
                const bool ready = s.Closing || s.Dispatchable();
                if (trace && !ready) { window.LastFalseUs = ObservationPublicationNowUs(); }
                return ready;
            };
            {
                // A snapshot observing this registration holds Mutex, so
                // the waiter has released the lock inside the condition wait.
                struct Registration
                {
                    size_t& Count;
                    State::WorkerTrace* Trace;
                    size_t Bit;
                    ~Registration()
                    {
                        if (Trace) { Trace->Registered &= ~Bit; }
                        --Count;
                    }
                } registered{s.Waiting, trace, size_t{1} << worker};
                ++s.Waiting;
                if (trace)
                {
                    trace->Registered |= registered.Bit;
                    // A content timeout starts a fresh wait. Save only the
                    // invocation that returned with work under this lock.
                    window.LastFalseUs = 0;
                    window.EnterUs = ObservationPublicationNowUs();
                }
                if (s.Mode == Kind::Content)
                {
                    // Anchor the wait before sampling the lease clock. With no
                    // running jobs, future loads cannot finish before this check.
                    // Keep a finite idle bound even if the other worker takes all
                    // later submissions. Publishing a result doesn't wake a peer.
                    const auto begin = std::chrono::steady_clock::now();
                    const auto now = GetTickCount64();
                    uint64_t delay = s.Running ? BusyCheckMs : ContentReadyLifetimeMs;
                    for (const auto id : s.Ready)
                    {
                        delay = (std::min)(delay, LeaseCheckMs(now, s.Entries.at(id)->Output->Finished));
                    }
#if defined(KN_PREPARATION_TEST)
                    extern void PreparationContentCheckForTest(size_t, size_t, size_t, uint64_t) noexcept;
                    if (!s.Closing && !s.Dispatchable())
                    { PreparationContentCheckForTest(worker, s.Running, s.Ready.size(), delay); }
#endif
                    s.Changed.wait_until(lock, begin + std::chrono::milliseconds(delay), available);
                }
                else { s.Changed.wait(lock, available); }
                if (trace) { window.ReturnUs = ObservationPublicationNowUs(); }
            }
            if (s.Closing) { return; }
            if (!s.Dispatchable()) { continue; }
            if (trace && trace->Activity) { trace->Activity->Returned(); }
            const auto picked = ObservationPublicationNowUs();
            std::optional<ObservationIdentity::Key> oldest;
            uint64_t age = UINT64_MAX;
            if (s.Order.MayBorrow()) for (const auto& subject : s.Order.Keys())
            {
                const auto queued = s.Entries.at(s.Queues.at(subject).front())->Output->Queued;
                if (!oldest || queued < age) { oldest = subject; age = queued; }
            }
            const auto subject = *s.Order.Pick(oldest);
            const auto id = s.Queues.at(subject).front();
            entry = s.Entries.at(id);
            s.RemoveQueued(id, subject);
            entry->Running = true; ++s.Running;
            entry->Output->Started = GetTickCount64();
            entry->Output->Transit.StartedUs = ObservationPublicationNowUs();
            s.Dispatch.Add(*entry, picked);
            if (auto* row = trace ? trace->TicketRow(id) : nullptr)
            {
                const auto& t = entry->Output->Transit;
                row->Episode = t.Episode;
                row->QueuedUs = t.QueuedUs;
                row->ReleaseUs = entry->ReleaseUs;
                row->PickedUs = picked;
                row->StartedUs = t.StartedUs;
                row->Worker = worker;
                row->Window = window;
            }
        }
        auto& result = *entry->Output;
        try
        {
            result.Value = std::make_unique<Prepared>();
            result.Status = s.Load(result.Work, entry->Cancel, *result.Value, result.Error);
            if (result.Status == Outcome::Prepared)
            {
                result.RetainedBytes = RetainedBytes(*result.Value);
                if (result.RetainedBytes > MaximumPreparedBytes) { result.Status = Outcome::StorageLimit; }
            }
        }
        catch (...) { result.Status = Outcome::Fault; }
        if (entry->Cancel.load()) { result.Status = Outcome::Cancelled; }
        if (result.Status != Outcome::Prepared) { result.Value.reset(); result.RetainedBytes = 0; }
        if (result.Error.size() > 512) { result.Error.resize(512); }
        result.Finished = GetTickCount64();
        result.Transit.FinishedUs = ObservationPublicationNowUs();
        {
            std::lock_guard<std::mutex> lock(s.Mutex);
            --s.Running; entry->Running = false;
            if (entry->Cancel.load()) { result.Status = Outcome::Cancelled; result.Value.reset(); result.RetainedBytes = 0; }
            auto& t = s.Timings[s.Closing ? 1 : 0];
            ++t.Attempts;
            if (result.Status == Outcome::Prepared) { ++t.Prepared; }
            else if (result.Status == Outcome::Cancelled) { ++t.Cancelled; }
            else { ++t.Failed; }
            if (result.Status == Outcome::Prepared && s.Mode == Kind::Content && result.Value->Content)
            {
                if (result.Value->Content->HasSnapshot()) { ++t.RetainedSnapshots; } else { ++t.UnretainedLeases; }
            }
            if (result.Queued <= result.Started && result.Started <= result.Finished)
            { t.Queue.Add(result.Started - result.Queued); t.Service.Add(result.Finished - result.Started);
              (result.Status == Outcome::Prepared ? t.PreparedService : result.Status == Outcome::Cancelled ? t.CancelledService : t.FailedService).Add(result.Finished - result.Started);
              if (result.Status == Outcome::Prepared) { t.AdmissionToReady.Add(result.Finished - result.Queued); } }
            else { ++s.InvalidClocks; }
            if (s.Closing || entry->Cancel.load())
            {
                s.Entries.erase(result.Id);
                s.SignalWork(s.Signals.Cancel);
            }
            else
            {
                // Running to ready preserves occupancy. Only the consumer
                // has gained work, and uses its own notification channel.
                entry->Ready = true; s.Ready.push_back(result.Id);
                result.Transit.ReadyUs = ObservationPublicationNowUs();
                if (Idle) { Idle->Notify(s.Mode == Kind::Content); }
            }
        }
    }
    }
    catch (...)
    {
        // Allocation/dispatch failure must not escape a native thread or leave
        // a silent live queue. Stop admission and expose the infrastructure fault.
        std::lock_guard<std::mutex> lock(s.Mutex);
        ++s.WorkerFaults; s.Closing = true;
        for (const auto& item : s.Entries) { item.second->Cancel.store(true); }
        s.Changed.notify_all();
    }
}

std::unique_ptr<ImageReferencePreparation::Result> ImageReferencePreparation::Take(uint64_t requestedId)
{
    auto& s = *Data;
    std::lock_guard<std::mutex> lock(s.Mutex);
    s.ExpireReady(GetTickCount64());
    const auto ready = requestedId == 0 ? s.Ready.begin() : std::find(s.Ready.begin(), s.Ready.end(), requestedId);
    if (ready == s.Ready.end()) { return {}; }
    const auto id = *ready;
    auto output = std::move(s.Entries.at(id)->Output);
    s.Ready.erase(ready); s.Entries.erase(id);
    output->Transit.TakenUs = ObservationPublicationNowUs();
    s.LastTaken = output->Transit;
    (output->Status == Outcome::Prepared ? s.PreparedTaken : s.OtherTaken).Add(output->Transit);
    // One transfer releases one slot. Repeat on every take, including
    // back-to-back takes before either woken worker can acquire Mutex.
    s.SignalWork(s.Signals.Take);
    return output;
}
ImageReferencePreparation::Delivery ImageReferencePreparation::LastDeliveryForTest() const
{
    const auto& s = *Data;
    std::lock_guard<std::mutex> lock(s.Mutex);
    return s.LastTaken;
}
ImageReferencePreparation::Delivery ImageReferencePreparation::InspectDeliveryForTest(uint64_t id) const
{
    const auto& s = *Data;
    std::lock_guard<std::mutex> lock(s.Mutex);
    if (id && s.LastTaken.Id == id) { return s.LastTaken; }
    const auto found = s.Entries.find(id);
    if (found == s.Entries.end()) { return {}; }
    const auto& entry = *found->second;
    const auto& t = entry.Output->Transit;
    if (entry.Ready) { return t; }
    // The worker writes FinishedUs outside Mutex. Only the first four
    // fields are synchronized until Ready publishes the completed result.
    return {t.Id, t.Episode, t.QueuedUs, t.StartedUs};
}
bool ImageReferencePreparation::Contains(uint64_t id)
{
    auto& s = *Data; std::lock_guard<std::mutex> lock(s.Mutex);
    s.ExpireReady(GetTickCount64());
    return s.Entries.count(id) != 0;
}
bool ImageReferencePreparation::IdleForHandoff() const
{
    auto& s = *Data; std::lock_guard<std::mutex> lock(s.Mutex);
    return s.Mode == Kind::Content && !s.Closing && s.Entries.empty();
}
bool ImageReferencePreparation::HasReady()
{
    auto& s = *Data; std::lock_guard<std::mutex> lock(s.Mutex);
    s.ExpireReady(GetTickCount64());
    return !s.Closing && !s.Ready.empty();
}
bool ImageReferencePreparation::IsReady(uint64_t id)
{
    auto& s = *Data; std::lock_guard<std::mutex> lock(s.Mutex);
    s.ExpireReady(GetTickCount64());
    const auto found = s.Entries.find(id);
    return found != s.Entries.end() && found->second->Ready;
}
void ImageReferencePreparation::Disposition(const Result& result, bool applied, uint64_t now)
{
    auto& s = *Data;
    std::lock_guard<std::mutex> lock(s.Mutex);
    if (applied) { ++s.Applied; } else { ++s.Stale; }
    if (now >= result.Finished) { s.ReadyToConsumer.Add(now - result.Finished); } else { ++s.InvalidClocks; }
}
void ImageReferencePreparation::Abandon(uint64_t id)
{
    auto& s = *Data;
    std::lock_guard<std::mutex> lock(s.Mutex);
    const auto it = s.Entries.find(id);
    if (it == s.Entries.end()) { return; }
    ++s.Abandoned;
    const auto& e = it->second;
    e->Cancel.store(true);
    if (e->Running) { return; }
    if (e->Ready)
    { s.Ready.erase(std::remove(s.Ready.begin(), s.Ready.end(), id), s.Ready.end()); ++s.DiscardedReady; }
    else { s.RemoveQueued(id, e->Output->Work.Identity.CanonicalKey()); ++s.CancelledQueued; }
    const bool released = e->Ready;
    s.Entries.erase(it);
    if (released) { s.SignalWork(s.Signals.Abandon); }
}
void ImageReferencePreparation::RequestStop()
{
    auto& s = *Data;
    std::lock_guard<std::mutex> lifecycle(s.Lifecycle);
    std::lock_guard<std::mutex> lock(s.Mutex);
    s.Closing = true;
    for (auto it = s.Entries.begin(); it != s.Entries.end();)
    {
        it->second->Cancel.store(true);
        if (it->second->Running) { ++it; continue; }
        if (it->second->Ready) { ++s.DiscardedReady; } else { ++s.CancelledQueued; }
        it = s.Entries.erase(it);
    }
    s.Queues.clear(); s.Order.ClearMembers(); s.Ready.clear();
    // These dedicated threads cannot start another job after Closing. This is
    // a cancellation request, never a claim that native I/O has completed.
    for (auto& thread : s.Threads) if (thread.joinable())
    { ++s.CancelIoRequests; s.CancelIoAccepted += CancelSynchronousIo(thread.native_handle()) != FALSE; }
    s.Changed.notify_all();
}
void ImageReferencePreparation::Join()
{
    auto& s = *Data;
    std::lock_guard<std::mutex> lifecycle(s.Lifecycle);
    {
        std::lock_guard<std::mutex> lock(s.Mutex);
        if (s.Trace && s.Trace->Activity) { s.Trace->Activity->Close(); }
    }
    for (auto& thread : s.Threads) { if (thread.joinable()) { thread.join(); } }
}
void ImageReferencePreparation::Reset()
{
    RequestStop(); Join();
    auto replacement = std::make_unique<State>();
    replacement->Mode = Data->Mode;
    replacement->Load = Data->Load;
    Data = std::move(replacement); // Owner has stopped all producers/readers.
}

bool ImageReferencePreparation::EnableWorkerDeliveryForTest(bool activity)
{
    auto& s = *Data;
    std::lock_guard<std::mutex> lock(s.Mutex);
    if (s.Started || s.Closing || s.Trace) { return false; }
    auto trace = std::make_unique<State::WorkerTrace>();
    if (activity) { trace->Activity = std::make_unique<WorkerActivity>(); }
    s.Trace = std::move(trace);
    return true;
}

std::wstring ImageReferencePreparation::FinishWorkerActivityForTest()
{
    auto& s = *Data;
    std::lock_guard<std::mutex> lifecycle(s.Lifecycle);
    std::lock_guard<std::mutex> lock(s.Mutex);
    if (!s.Trace || !s.Trace->Activity || s.Closing || !s.Entries.empty() || s.NextId != s.Trace->Rows.size())
    { return {}; }
    s.Trace->Activity->Close();
    return s.Trace->Activity->Json();
}

std::wstring ImageReferencePreparation::WorkerDeliveryForTest() const
{
    const auto& s = *Data;
    std::lock_guard<std::mutex> lock(s.Mutex);
    if (!s.Trace || s.NextId != s.Trace->Rows.size()) { return {}; }
    const auto n = [](uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); };
    std::wstring rows;
    for (size_t i = 0; i < s.Trace->Rows.size(); ++i)
    {
        const auto& r = s.Trace->Rows[i];
        if (!r.StartedUs || !r.NotifyEndUs) { return {}; }
        const auto& w = r.Window;
        if (i) { rows += L","; }
        rows += L"{\"ticket\":" + n(i + 1) + L",\"episode\":" + n(r.Episode) +
            L",\"queued_us\":" + n(r.QueuedUs) + L",\"waiter_mask\":" + n(r.Mask) +
            L",\"notify_begin_us\":" + n(r.NotifyBeginUs) + L",\"notify_end_us\":" + n(r.NotifyEndUs) +
            L",\"release_us\":" + n(r.ReleaseUs) + L",\"worker\":" + n(r.Worker) +
            L",\"run_us\":" + n(w.RunUs) + L",\"wait_enter_us\":" + n(w.EnterUs) +
            L",\"last_false_us\":" + (w.LastFalseUs ? n(w.LastFalseUs) : L"null") +
            L",\"wait_return_us\":" + n(w.ReturnUs) + L",\"picked_us\":" + n(r.PickedUs) +
            L",\"started_us\":" + n(r.StartedUs) + L"}";
    }
    return L"[" + rows + L"]";
}

std::wstring ImageReferencePreparation::Json(uint64_t now) const
{
    const auto& s = *Data;
    std::lock_guard<std::mutex> lock(s.Mutex);
    const auto n = [](uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); };
    const auto h = [&](const KmonLatencyHistogram& histogram)
    { return L"{\"samples\":" + n(histogram.Samples) + L",\"p95_upper_ms\":" + n(histogram.UpperPercentile(95)) +
        L",\"p99_upper_ms\":" + n(histogram.UpperPercentile(99)) + L",\"max_ms\":" + n(histogram.MaximumMs) + L"}"; };
    const auto timing = [&](const State::Timing& t)
    { return L"{\"attempts\":" + n(t.Attempts) + L",\"prepared\":" + n(t.Prepared) + L",\"failed\":" + n(t.Failed) +
        L",\"cancelled\":" + n(t.Cancelled) + L",\"retained_snapshots\":" + n(t.RetainedSnapshots) +
        L",\"unretained_leases\":" + n(t.UnretainedLeases) + L",\"queue_wait\":" + h(t.Queue) + L",\"service\":" + h(t.Service) +
        L",\"prepared_service\":" + h(t.PreparedService) + L",\"failed_service\":" + h(t.FailedService) + L",\"cancelled_service\":" + h(t.CancelledService) +
        L",\"admission_to_ready\":" + h(t.AdmissionToReady) + L"}"; };
    const auto totals = [&](const State::Totals& t)
    {
        return L"{\"samples\":" + n(t.Samples) + L",\"invalid\":" + n(t.Invalid) +
            L",\"queue_us\":" + n(t.Queue) + L",\"worker_us\":" + n(t.Worker) +
            L",\"publish_us\":" + n(t.Publish) + L",\"ready_to_take_us\":" + n(t.ReadyToTake) + L"}";
    };
    const auto& dispatch = s.Dispatch;
    const auto& slow = dispatch.Longest;
    const std::wstring longest = !dispatch.Samples ? L"null" :
        L"{\"ticket\":" + n(slow.Id) + L",\"episode\":" + n(slow.Episode) +
        L",\"queue_to_release_us\":" + n(slow.QueueToRelease) + L",\"release_to_pick_us\":" + n(slow.ReleaseToPick) +
        L",\"pick_to_start_us\":" + n(slow.PickToStart) + L",\"waiters\":" + n(slow.Waiters) +
        L",\"sole_request\":" + (slow.Sole ? L"true" : L"false") + L",\"signalled\":" + (slow.Signalled ? L"true" : L"false") + L"}";
    const std::wstring workerDispatch =
        L"{\"schema\":\"kn.preparation_dispatch.v1\",\"clock_domain\":\"collector_steady_us\",\"samples\":" + n(dispatch.Samples) +
        L",\"invalid\":" + n(dispatch.Invalid) + L",\"sole_requests\":" + n(dispatch.Sole) +
        L",\"signalled\":" + n(dispatch.Signalled) + L",\"with_waiters\":" + n(dispatch.WithWaiters) +
        L",\"queue_to_release_us\":" + n(dispatch.QueueToRelease) + L",\"release_to_pick_us\":" + n(dispatch.ReleaseToPick) +
        L",\"pick_to_start_us\":" + n(dispatch.PickToStart) + L",\"longest\":" + longest + L"}";
    const auto scope = [&](const Request& w)
    { return L"{\"boot_id\":" + mcpjson::Quote(w.Identity.BootId) + L",\"pid\":" + n(w.Identity.ProcessId) +
        L",\"create_time\":" + n(w.Identity.CreateTime) + L",\"base\":" + n(w.Base) + L",\"episode\":" + n(w.Episode) +
        L",\"path\":" + mcpjson::Quote(w.Path) + L",\"first_seen_ms\":" + n(w.FirstSeen); };
    std::wstring rows, deferred;
    size_t count = 0, deferredCount = 0, characters = 0;
    uint64_t retained = 0;
    for (const auto& item : s.Entries)
    {
        const auto& e = *item.second; const auto& r = *e.Output;
        // The worker owns its result while Running. Only immutable request and
        // dispatch fields may be read before it publishes Ready under Mutex.
        if (e.Ready) { retained += r.RetainedBytes; }
        auto row = scope(r.Work) + L",\"id\":" + n(r.Id) + L",\"queued_ms\":" + n(r.Queued) +
            L",\"age_ms\":" + (r.Queued <= now ? n(now - r.Queued) : L"null") + L",\"state\":" +
            mcpjson::Quote(e.Ready ? L"ready" : e.Running ? L"running" : L"queued") + L",\"outcome\":" +
            (e.Ready ? mcpjson::Quote(OutcomeName(r.Status, s.Mode)) : L"null") + L"}";
        const auto needed = row.size() + (rows.empty() ? 0 : 1);
        if (needed > 65536 - characters) { continue; }
        characters += needed; ++count; if (!rows.empty()) { rows += L","; } rows += row;
    }
    for (const auto& d : s.Deferrals)
    {
        auto row = scope(d.Work) + L",\"reason\":" + mcpjson::Quote(AdmissionName(d.Reason)) + L",\"first_deferred_ms\":" +
            n(d.First) + L",\"last_deferred_ms\":" + n(d.Last) + L",\"attempts\":" + n(d.Attempts) + L"}";
        const auto needed = row.size() + (deferred.empty() ? 0 : 1);
        if (needed > 65536 - characters) { continue; }
        characters += needed; ++deferredCount; if (!deferred.empty()) { deferred += L","; } deferred += row;
    }
    return L"{\"schema\":\"kn.image_reference_preparation.v1\",\"phase\":" + mcpjson::Quote(s.Mode == Kind::Content ? L"content" : L"metadata") +
        L",\"success_scope\":" + mcpjson::Quote(s.Mode == Kind::Content ? L"file_lease_prepared_not_live_image_verified" : L"metadata_prepared_not_live_image_verified") + L","
        L"\"clock_domain\":\"GetTickCount64_ms\",\"hard_deadline_enforced\":false,\"native_io_cancellation_guaranteed\":false,"
        L"\"shutdown_in_normal_samples\":false,\"policy\":\"subject_ring_bounded_oldest_loan.v1\",\"workers\":" + n(WorkerCount) +
        L",\"capacity\":" + n(Capacity) + L",\"subject_capacity\":" + n(SubjectCapacity) + L",\"result_slots\":" + n(ResultSlots) +
        L",\"resident\":" + n(s.Entries.size()) + L",\"running\":" + n(s.Running) + L",\"ready\":" + n(s.Ready.size()) +
        L",\"queued\":" + n(s.Entries.size() - s.Running - s.Ready.size()) + L",\"peak\":" + n(s.Peak) +
        L",\"admitted\":" + n(s.Admitted) + L",\"refused\":" + n(s.Refused) + L",\"invalid\":" + n(s.Invalid) +
        L",\"applied\":" + n(s.Applied) + L",\"stale_completions\":" + n(s.Stale) + L",\"cancelled_queued\":" + n(s.CancelledQueued) +
        L",\"discarded_ready\":" + n(s.DiscardedReady) + L",\"abandoned\":" + n(s.Abandoned) +
        L",\"expired_ready\":" + n(s.ExpiredReady) + L",\"ready_lifetime_ms\":" + n(s.Mode == Kind::Content ? ContentReadyLifetimeMs : 0) +
        L",\"ready_retained_estimate_bytes\":" + n(retained) + L",\"per_result_estimate_limit\":" + n(MaximumPreparedBytes) +
        L",\"hard_process_memory_bound\":false,\"invalid_clocks\":" + n(s.InvalidClocks) + L",\"debt_loans\":" + n(s.Order.DebtLoans()) +
        L",\"cancel_io_requests\":" + n(s.CancelIoRequests) + L",\"cancel_io_accepted\":" + n(s.CancelIoAccepted) +
        L",\"worker_waiters\":" + n(s.Waiting) + L",\"worker_dispatch\":" + workerDispatch +
        L",\"worker_signals\":{\"schema\":\"kn.preparation_worker_signals.v1\",\"after_submit\":" + n(s.Signals.Submit) +
        L",\"after_take\":" + n(s.Signals.Take) + L",\"after_abandon\":" + n(s.Signals.Abandon) +
        L",\"after_cancel\":" + n(s.Signals.Cancel) + L",\"after_expiry\":" + n(s.Signals.Expire) + L"}" +
        L",\"worker_faults\":" + n(s.WorkerFaults) + L",\"stopping\":" + (s.Closing ? L"true" : L"false") +
        L",\"normal\":" + timing(s.Timings[0]) + L",\"shutdown\":" + timing(s.Timings[1]) + L",\"ready_to_consumer\":" + h(s.ReadyToConsumer) +
        L",\"preparation_delivery\":{\"schema\":\"kn.preparation_delivery.v1\",\"clock_domain\":\"collector_steady_us\","
        L"\"prepared\":" + totals(s.PreparedTaken) + L",\"other\":" + totals(s.OtherTaken) + L"}" +
        L",\"records_omitted\":" + n(s.Entries.size() - count) + L",\"deferred_evicted\":" + n(s.DeferredEvicted) +
        L",\"deferred_omitted\":" + n(s.Deferrals.size() - deferredCount) + L",\"records\":[" + rows + L"],\"deferred\":[" + deferred + L"]}";
}
