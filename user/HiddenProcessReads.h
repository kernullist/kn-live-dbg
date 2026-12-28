#pragma once

#include "HiddenProcessPolicy.h"
#include "ObservationSource.h"

#include <array>
#include <cstring>
#include <deque>
#include <tuple>

// Serial, scan-local receipts. Keep the original (at most eight) bytes and
// exact sparse boundaries in memory. Reports never export the payload.
enum class ProcessReadPhase { Discovery, Hint, Before, Comparison, After };

struct ProcessReadOutcome
{
    bool Lookup = false;
    bool Invoked = false;
    bool Accepted = false;
    ObservationReadState State = ObservationReadState::Skipped;
    std::wstring Rejection;
    std::wstring Domain = L"unavailable";
    uint32_t Code = 0;
    std::optional<uint32_t> Transferred;
    std::optional<uint32_t> Transport;
    bool TransportSucceeded = false;
    std::optional<bool> CopyAttempted;
    bool SideEffects = false;
    bool Cancelled = false;
    bool Late = false;
    bool Revalidated = false;
    uint32_t Kind = 0;
    uint32_t Abi = 0;
    uint64_t Epoch = 0;
    std::wstring Contract;
    std::wstring Validation;

    auto Key() const
    {
        return std::tie(Lookup, Invoked, Accepted, State, Rejection, Domain, Code, Transferred,
            Transport, TransportSucceeded, CopyAttempted, SideEffects, Cancelled, Late, Revalidated,
            Kind, Abi, Epoch, Contract, Validation);
    }
    bool operator<(const ProcessReadOutcome& other) const { return Key() < other.Key(); }
};

struct ProcessReadReceipt
{
    ProcessReadPhase Phase{};
    uint32_t Pid = 0;
    uint64_t Address = 0;
    uint64_t Started = 0;
    uint64_t Ended = 0;
    uint32_t Outcome = 0;
    uint8_t Requested = 0;
    uint8_t Spans = 0;
    std::array<uint8_t, 8> Lengths{};
    std::array<ObservationReadState, 8> States{};
    std::array<uint8_t, 8> Bytes{};
};

// Inventory calls share the scan ID but have no scalar address or byte view.
// The two supplementary scanners expose only their outer return contracts.
enum class ProcessInventoryKind { SystemInformation, Toolhelp, HandleOwners, Cid };
enum class ProcessInventoryStep { Module, Procedure, Query, Snapshot, First, Next, Close };

struct ProcessInventoryCall
{
    ProcessInventoryStep Step{};
    uint64_t Start = 0;
    uint64_t End = 0;
    bool Succeeded = false;
    std::optional<uint32_t> Status;
    uint32_t Capacity = 0;
    uint32_t Reported = 0;
};

struct ProcessInventoryReceipt
{
    ProcessInventoryKind Kind{};
    ProcessReadPhase Phase{};
    uint64_t Start = 0;
    uint64_t End = 0;
    std::optional<bool> CollectorSucceeded;
    std::optional<bool> CollectorComplete;
    uint64_t Observed = 0;
    uint64_t Published = 0;
    std::wstring Reason;
    std::wstring Stopped;
    std::vector<ProcessInventoryCall> Calls;

    bool Complete() const
    {
        return CollectorSucceeded.value_or(false) && CollectorComplete.value_or(false) &&
            Reason.empty() && Stopped.empty();
    }
};

struct HiddenProcessReadLog
{
    // Two bounded list walks, 128 paired lifetimes and additional PID lookups.
    static constexpr size_t Limit = 131072;
    struct Group { uint32_t Id = 0; uint32_t Count = 0; };
    ObservationSourceCapabilities Source;
    uint64_t Epoch = 0;
    const bool AllowResidency;
    std::wstring Operation;
    uint64_t Refused = 0;
    std::vector<ProcessInventoryReceipt> Inventories;
    std::deque<ProcessReadReceipt> Rows;
    std::map<ProcessReadOutcome, Group> Outcomes;

    HiddenProcessReadLog(const ObservationSourceCapabilities& caps, uint64_t epoch, bool allowResidency)
        : Source(caps), Epoch(epoch), AllowResidency(allowResidency)
    {
        static std::atomic<uint64_t> ordinal{0};
        Operation = L"hiddenproc:" + Source.SourceId + L":" + std::to_wstring(++ordinal);
    }

    ProcessReadReceipt* Reserve(ProcessReadPhase phase, uint32_t pid)
    {
        if (Rows.size() >= Limit) { ++Refused; return nullptr; }
        Rows.emplace_back();
        auto& row = Rows.back();
        row.Phase = phase;
        row.Pid = pid;
        return &row;
    }

    void Finish(ProcessReadReceipt& row, ProcessReadOutcome outcome)
    {
        const auto id = static_cast<uint32_t>(Outcomes.size() + 1);
        auto& group = Outcomes.try_emplace(std::move(outcome), Group{id, 0}).first->second;
        ++group.Count;
        row.Outcome = group.Id;
    }
};

std::wstring BuildHiddenProcessInventoryFixture();
std::wstring BuildHiddenProcessInventoryJson(const HiddenProcessReadLog& log, bool details);

// Only scalar fields and PID resolution cross this boundary.
class HiddenProcessObservedReader : public HiddenProcessReader
{
public:
    HiddenProcessObservedReader(IObservationSource& source, HiddenProcessReadLog& log,
        const std::atomic<bool>* cancelled) :
        Source(source), Log(log), Cancelled(cancelled) {}

    void Enter(ProcessReadPhase phase, uint32_t pid = 0)
    {
        Phase = phase;
        Pid = pid;
    }

    bool Stopped() const final { return StopReason() != nullptr; }

    bool Read(uint64_t address, uint8_t bytes, uint64_t* value) final
    {
        auto* row = Log.Reserve(Phase, Pid);
        if (!row) { return false; }
        row->Address = address;
        row->Requested = bytes;
        row->Started = Now();
        ProcessReadOutcome out;
        if (const auto* stop = StopReason()) { out.Rejection = stop; }
        else if (!value || !bytes || bytes > 8) { out.Rejection = L"invalid_scalar"; }
        else if (!SameSource())
        {
            out.Rejection = L"source_changed";
        }
        else
        {
            ObservationReadRequest request;
            request.SourceId = Log.Source.SourceId;
            request.Address = address;
            request.Length = bytes;
            request.ByteBudget = bytes;
            request.AllowResidencyChanges = Log.AllowResidency;
            request.Cancellation = Cancelled;
            auto result = Source.Read(request);
            out.Invoked = true;
            out.State = result.State;
            out.Domain = std::move(result.NativeStatusDomain);
            out.Code = result.NativeStatus;
            if (result.TransferredBytesKnown) { out.Transferred = result.TransferredBytes; }
            if (result.TransportAttempted) { out.Transport = result.TransportStatus; }
            out.TransportSucceeded = result.TransportSucceeded;
            if (result.BackendCopyAttemptKnown) { out.CopyAttempted = result.BackendCopyAttempted; }
            out.Cancelled = result.CancellationObserved;
            out.Late = result.OperationDeadlineExceeded;
            out.SideEffects = result.SideEffectsPossible;
            out.Revalidated = result.IdentityRevalidated;
            out.Kind = result.NativeReadKind;
            out.Abi = result.DriverAbi;
            out.Epoch = result.SourceEpoch;
            out.Contract = std::move(result.BackendContract);
            out.Validation = std::move(result.ValidationReason);
            row->Started = result.StartedTick;
            row->Ended = result.EndedTick;
            // A recording scope can still modify a result after source validation.
            // Check its final shape again at the fixed-size storage boundary.
            const bool valid = StoreSpans(*row, result);
            if (const auto* stopped = StopReason()) { out.Rejection = stopped; }
            else if ((out.Epoch && out.Epoch != Log.Epoch) ||
                !SameSource() || result.SourceId != Log.Source.SourceId) { out.Rejection = L"source_changed"; }
            else if (out.Cancelled) { out.Rejection = L"cancelled"; }
            else if (out.Late) { out.Rejection = L"deadline"; }
            else if (out.State != ObservationReadState::Complete) { out.Rejection = L"not_exact"; }
            else if (!valid || (out.Transferred && *out.Transferred != bytes) ||
                (out.Transport && !out.TransportSucceeded) || (out.CopyAttempted && !*out.CopyAttempted) ||
                (out.Domain != L"unavailable" && out.Code) || !out.Validation.empty())
            {
                out.Rejection = L"inconsistent_completion";
            }
            else { out.Accepted = true; }
        }
        if (!out.Invoked) { row->Ended = Now(); }
        out.Cancelled = out.Cancelled || out.Rejection == L"cancelled";
        out.Late = out.Late || out.Rejection == L"deadline";
        const auto accepted = out.Accepted;
        Log.Finish(*row, std::move(out));
        if (accepted)
        {
            *value = 0;
            std::memcpy(value, row->Bytes.data(), bytes);
        }
        return accepted;
    }

    bool Resolve(uint32_t pid, uint64_t* value) final
    {
        auto* row = Log.Reserve(Phase, pid);
        if (!row) { return false; }
        row->Started = Now();
        ProcessReadOutcome out;
        out.Lookup = true;
        uint64_t object = 0;
        if (const auto* stop = StopReason()) { out.Rejection = stop; }
        else if (!value) { out.Rejection = L"invalid_output"; }
        else if (!SameSource()) { out.Rejection = L"source_changed"; }
        else
        {
            Lookup(pid, object, out);
            if (const auto* stopped = StopReason()) { out.Rejection = stopped; }
            else if (!SameSource()) { out.Rejection = L"source_changed"; }
            out.Accepted = out.Rejection.empty() && out.State == ObservationReadState::Complete && object;
        }
        row->Ended = Now();
        out.Cancelled = out.Cancelled || out.Rejection == L"cancelled";
        out.Late = out.Late || out.Rejection == L"deadline";
        const auto accepted = out.Accepted;
        Log.Finish(*row, std::move(out));
        if (accepted) { *value = object; }
        return accepted;
    }

protected:
    virtual const wchar_t* StopReason() const = 0;
    virtual void Lookup(uint32_t pid, uint64_t& object, ProcessReadOutcome& out) = 0;

    static void CompleteLookup(uint32_t pid, bool ok, uint32_t status, uint32_t actualPid,
        uint64_t address, uint64_t& object, ProcessReadOutcome& out)
    {
        out.Invoked = true;
        if (!ok)
        {
            out.State = ObservationReadState::Failed;
            out.Rejection = L"lookup_failed";
            if (status) { out.Domain = L"win32"; out.Code = status; }
        }
        else if (actualPid != pid || !address)
        {
            out.State = ObservationReadState::Conflict;
            out.Rejection = L"lookup_identity";
        }
        else
        {
            out.State = ObservationReadState::Complete;
            object = address;
        }
    }

private:
    bool SameSource() const
    {
        return Log.Epoch && !Log.Source.SourceId.empty() &&
            Log.Source.AddressDomain == ObservationAddressDomain::Virtual &&
            SameObservationSourceContract(Source.Capabilities(), Log.Source);
    }

    static bool StoreSpans(ProcessReadReceipt& row, const ObservationReadResult& result)
    {
        size_t offset = 0;
        for (const auto& span : result.Spans)
        {
            const bool complete = span.State == ObservationReadState::Complete;
            if (!span.RequestedBytes || span.RequestedBytes > row.Requested - offset ||
                span.Address != row.Address + offset || span.Bytes.size() != (complete ? span.RequestedBytes : 0) ||
                (!complete && result.State == ObservationReadState::Complete)) { return false; }
            row.Lengths[row.Spans] = static_cast<uint8_t>(span.RequestedBytes);
            row.States[row.Spans++] = span.State;
            if (complete) { std::memcpy(row.Bytes.data() + offset, span.Bytes.data(), span.Bytes.size()); }
            offset += span.RequestedBytes;
        }
        return offset == row.Requested;
    }

    static uint64_t Now()
    {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }
    IObservationSource& Source;
    HiddenProcessReadLog& Log;
    const std::atomic<bool>* Cancelled;
    ProcessReadPhase Phase = ProcessReadPhase::Discovery;
    uint32_t Pid = 0;
};
