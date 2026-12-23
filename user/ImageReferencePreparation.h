#pragma once

#include "ExecutableImageVerifier.h"
#include "ObservationModel.h"
#include <atomic>
#include <functional>
#include <memory>
#include <optional>

class KmonAnalysisIdle;

// File preparation only. Results never qualify a live process, mapping or byte.
class ImageReferencePreparation
{
public:
    static constexpr size_t Capacity = 64, SubjectCapacity = 8, WorkerCount = 2, ResultSlots = 4;
    static constexpr uint64_t MaximumPreparedBytes = 128ull * 1024 * 1024;
    static constexpr uint64_t ContentReadyLifetimeMs = 5000;
    enum class Kind { Metadata, Content };
    enum class Admission { Queued, GlobalLimit, SubjectLimit, Stopping, Invalid };
    enum class Outcome { Prepared, Unavailable, NoExecutableRanges, StorageLimit, Cancelled, Fault };
    struct Request
    {
        std::wstring Key, Path;
        ObservationIdentity Identity;
        uint64_t Base = 0, Episode = 0, FirstSeen = 0;
    };
    struct Prepared
    {
        executable_image::DiskPeMetadata Reference;
        ExecutableSweep Sweep;
        std::unique_ptr<ExecutableReferenceLease> Content;
    };
    // Internal collector clock, independent of the policy/expiry clock.
    struct Delivery
    {
        uint64_t Id = 0, Episode = 0;
        uint64_t QueuedUs = 0, StartedUs = 0, FinishedUs = 0, ReadyUs = 0, TakenUs = 0;
    };
    // Optional single-consumer probe in the owned idle workload. No
    // reference bytes, paths or pointers survive application.
    struct MetadataApplication
    {
        uint64_t Id = 0, Episode = 0, TakeReturn = 0, Matched = 0;
        uint64_t Disposition = 0, Installed = 0, End = 0;
        std::optional<uint64_t> SlotChecked, HandoffElapsedMs;
        bool SlotOpen = false;
    };
    struct Result
    {
        Delivery Transit;
        Request Work;
        uint64_t Id = 0, Queued = 0, Started = 0, Finished = 0, RetainedBytes = 0;
        Outcome Status = Outcome::Fault;
        std::wstring Error;
        std::unique_ptr<Prepared> Value;
    };
    struct Ticket { Admission Status = Admission::Invalid; uint64_t Id = 0; };
    using Loader = std::function<Outcome(const Request&, const std::atomic<bool>&, Prepared&, std::wstring&)>;

    explicit ImageReferencePreparation(Loader loader = {});
    explicit ImageReferencePreparation(Kind kind, Loader loader = {}, std::shared_ptr<KmonAnalysisIdle> idle = {});
    ~ImageReferencePreparation();
    ImageReferencePreparation(const ImageReferencePreparation&) = delete;
    ImageReferencePreparation& operator=(const ImageReferencePreparation&) = delete;
    void Start();
    Ticket Submit(Request work, uint64_t now = GetTickCount64());
    std::unique_ptr<Result> Take(uint64_t id = 0);
    // Bounded, single-consumer fixture only. No paths or retained content.
    Delivery LastDeliveryForTest() const;
    Delivery InspectDeliveryForTest(uint64_t id) const;
    bool EnableWorkerDeliveryForTest(bool activity = false);
    std::wstring FinishWorkerActivityForTest();
    std::wstring WorkerDeliveryForTest() const;
    bool Contains(uint64_t id);
    bool IsReady(uint64_t id);
    bool HasReady();
    bool IdleForHandoff() const;
    void Disposition(const Result& result, bool applied, uint64_t now = GetTickCount64());
    void Abandon(uint64_t id);
    void RequestStop();
    void Join();
    void Reset();
    std::wstring Json(uint64_t now = GetTickCount64()) const;
    static Outcome LoadNative(const Request&, const std::atomic<bool>&, Prepared&, std::wstring&);
    static Outcome LoadContent(const Request&, const std::atomic<bool>&, Prepared&, std::wstring&);
    static const wchar_t* OutcomeName(Outcome, Kind kind = Kind::Metadata);
    static const wchar_t* AdmissionName(Admission);
private:
    struct State;
    std::unique_ptr<State> Data;
    const std::shared_ptr<KmonAnalysisIdle> Idle;
    void Run(size_t worker);
};
