#pragma once

#include "HiddenProcessPolicy.h"
#include "ObservationSource.h"
#include "ProcessCidObservation.h"
#include "ProcessScanBudget.h"
#include "ProcessResolveObservation.h"

#include <array>
#include <cstring>
#include <deque>
#include <tuple>

// Serial, scan-local receipts own validated spans, including the bytes of
// partial reads. Reports never export the payload.
enum class ProcessReadPhase { Discovery, Hint, Before, Comparison, After, HandleOwners, Cid };

struct ProcessReadOutcome
{
    bool Lookup = false;
    ProcessReadPhase Origin = ProcessReadPhase::Discovery;
    bool Invoked = false;
    bool Accepted = false;
    ObservationReadState State = ObservationReadState::Skipped;
    std::wstring Rejection;
    std::wstring Domain = L"unavailable";
    uint32_t Code = 0;
    std::optional<uint32_t> Transferred;
    std::optional<uint32_t> Transport;
    bool TransportSucceeded = false;
    std::optional<uint32_t> LookupReturned;
    std::optional<uint32_t> LookupSize;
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
        return std::tie(Lookup, Origin, Invoked, Accepted, State, Rejection, Domain, Code, Transferred,
            Transport, TransportSucceeded, LookupReturned, LookupSize, CopyAttempted,
            SideEffects, Cancelled, Late, Revalidated,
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
    uint32_t Requested = 0;
    std::vector<ObservationReadSpan> Spans;
};

// Inventory calls share the scan ID but have no scalar address or byte view.
// Handle owners can also retain their native query and parser outcomes.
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

struct ProcessOwnerProjection
{
    std::optional<uint32_t> TrailingBytes;
    uint64_t Examined = 0;
    uint64_t OutOfRange = 0;
    uint64_t Duplicates = 0;
    bool Finished = false;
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
    bool HandleQuery = false;
    std::optional<bool> SnapshotParsed;
    uint64_t SnapshotEntries = 0;
    std::wstring SnapshotReason;
    std::optional<ProcessOwnerProjection> OwnerProjection;
    std::optional<ProcessCidObservation> Cid;

    bool Complete() const
    {
        return CollectorSucceeded.value_or(false) && CollectorComplete.value_or(false) &&
            Reason.empty() && Stopped.empty();
    }
};

struct ProcessReadSeries
{
    static constexpr size_t Limit = 131072;
    struct Group { uint32_t Id = 0; uint32_t Count = 0; };
    uint64_t Refused = 0;
    std::deque<ProcessReadReceipt> Rows;
    std::map<ProcessReadOutcome, Group> Outcomes;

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

// Both supplementary collectors share a single admission ledger. Keep
// space for one terminal refusal, then count later attempts without I/O.
struct ProcessSupplementReads : ProcessReadSeries
{
    static constexpr uint64_t ByteLimit = 16ull * 1024 * 1024;
    static constexpr uint32_t CallLimit = static_cast<uint32_t>(Limit - 1);
    uint64_t ChargedBytes = 0;
    uint32_t ChargedCalls = 0;
    const wchar_t* Stopped = nullptr;

    bool Admit(uint32_t bytes, ProcessScanBudget& scan)
    {
        if (Stopped) { return false; }
        if (ChargedCalls >= CallLimit) { Stopped = L"call_limit"; }
        else if (bytes > ByteLimit - ChargedBytes) { Stopped = L"byte_limit"; }
        else if (!scan.Charge(ProcessScanWork::Supplement, bytes)) { Stopped = scan.Check(); }
        else
        {
            ++ChargedCalls;
            ChargedBytes += bytes;
            return true;
        }
        return false;
    }
};

struct HiddenProcessReadLog : ProcessReadSeries
{
    ObservationSourceCapabilities Source;
    uint64_t Epoch = 0;
    const bool AllowResidency;
    std::wstring Operation;
    std::vector<ProcessInventoryReceipt> Inventories;
    ProcessSupplementReads Supplement;
    ProcessScanBudget Budget;

    HiddenProcessReadLog(const ObservationSourceCapabilities& caps, uint64_t epoch, bool allowResidency)
        : Source(caps), Epoch(epoch), AllowResidency(allowResidency)
    {
        static std::atomic<uint64_t> ordinal{0};
        Operation = L"hiddenproc:" + Source.SourceId + L":" + std::to_wstring(++ordinal);
    }
};

std::wstring BuildProcessBudgetJson(const HiddenProcessReadLog& log);
std::wstring BuildProcessBudgetFixture();
std::wstring BuildProcessLookupFixture();
std::wstring BuildProcessSupplementJson(const HiddenProcessReadLog& log, bool ranges);
std::wstring BuildProcessSupplementFixture();
std::wstring BuildHiddenProcessInventoryFixture();
std::wstring BuildHiddenProcessInventoryJson(const HiddenProcessReadLog& log, bool details);

// Requests share a pinned source. Supplementary reads have separate storage
// so an exhausted inventory cannot take the space reserved for qualification.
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

    const wchar_t* ScanStop() const
    {
        if (const auto* reason = Log.Budget.Check()) { return reason; }
        return StopReason();
    }

    bool Stopped() const final { return ScanStop() != nullptr; }

    bool Read(uint64_t address, uint8_t bytes, uint64_t* value) final
    {
        const auto* row = ReadBlock(address, bytes, value != nullptr, false);
        if (!row) { return false; }
        *value = 0;
        Copy(*row, reinterpret_cast<uint8_t*>(value));
        return true;
    }

    const wchar_t* SupplementStop() const
    {
        if (const auto* reason = ScanStop()) { return reason; }
        return Log.Supplement.Stopped;
    }

    bool ReadMemory(uint64_t address, uint32_t bytes, std::vector<uint8_t>* output, std::wstring* error)
    {
        if (output) { output->clear(); }
        const auto* row = ReadBlock(address, bytes, output != nullptr, true);
        if (!row)
        {
            if (error) { *error = L"inventory read unavailable or incomplete"; }
            return false;
        }
        output->resize(bytes);
        Copy(*row, output->data());
        return true;
    }

private:
    static void Copy(const ProcessReadReceipt& row, uint8_t* output)
    {
        for (const auto& span : row.Spans)
        {
            std::memcpy(output + (span.Address - row.Address), span.Bytes.data(), span.Bytes.size());
        }
    }

    const ProcessReadReceipt* ReadBlock(uint64_t address, uint32_t bytes, bool hasOutput, bool supplement)
    {
        auto& budget = Log.Supplement;
        ProcessReadSeries& series = supplement ? static_cast<ProcessReadSeries&>(budget) :
            static_cast<ProcessReadSeries&>(Log);
        if (supplement && budget.Stopped) { ++budget.Refused; return nullptr; }
        auto* row = series.Reserve(Phase, Pid);
        if (!row)
        {
            if (supplement) { budget.Stopped = L"receipt_limit"; }
            return nullptr;
        }
        row->Address = address;
        row->Requested = bytes;
        row->Started = Now();
        ProcessReadOutcome out;
        if (supplement) { out.Origin = Phase; }
        if (const auto* stop = ScanStop()) { out.Rejection = stop; }
        else if (supplement && Phase != ProcessReadPhase::HandleOwners && Phase != ProcessReadPhase::Cid)
        {
            out.Rejection = L"invalid_collector";
        }
        else if (!hasOutput || !bytes || bytes > (supplement ? 4096u : 8u))
        {
            out.Rejection = supplement ? L"invalid_request" : L"invalid_scalar";
        }
        else if (!SameSource())
        {
            out.Rejection = L"source_changed";
        }
        else if (supplement ? !budget.Admit(bytes, Log.Budget) : !Log.Budget.Charge(ProcessScanWork::Scalar, bytes))
        {
            out.State = ObservationReadState::BudgetDeferred;
            out.Rejection = supplement ? budget.Stopped : Log.Budget.Check();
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
            // Recheck the final shape before exposing any bytes to a parser.
            const bool valid = ValidSpans(*row, result);
            if (valid) { row->Spans = std::move(result.Spans); }
            if (const auto* stopped = ScanStop()) { out.Rejection = stopped; }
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
        if (supplement && !budget.Stopped)
        {
            if (out.Cancelled || out.State == ObservationReadState::Cancelled) { budget.Stopped = L"cancelled"; }
            else if (out.Late) { budget.Stopped = L"deadline"; }
            else if (out.Rejection == L"source_changed" || out.State == ObservationReadState::IdentityChanged)
            {
                budget.Stopped = L"source_changed";
            }
        }
        series.Finish(*row, std::move(out));
        return accepted ? row : nullptr;
    }

public:
    bool Resolve(uint32_t pid, uint64_t* value) final
    {
        auto* row = Log.Reserve(Phase, pid);
        if (!row) { return false; }
        row->Started = Now();
        ProcessReadOutcome out;
        out.Lookup = true;
        uint64_t object = 0;
        if (const auto* stop = ScanStop()) { out.Rejection = stop; }
        else if (!value) { out.Rejection = L"invalid_output"; }
        else if (!SameSource()) { out.Rejection = L"source_changed"; }
        else if (!Log.Budget.Charge(ProcessScanWork::Lookup, sizeof(KNDBG_PROCESS_RESOLVE_RESPONSE)))
        {
            out.State = ObservationReadState::BudgetDeferred;
            out.Rejection = Log.Budget.Check();
        }
        else
        {
            Lookup(pid, object, out);
            if (const auto* stopped = ScanStop()) { out.Rejection = stopped; }
            else if (!SameSource() || (out.Epoch && out.Epoch != Log.Epoch)) { out.Rejection = L"source_changed"; }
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

    static void CompleteLookup(uint32_t pid, bool ok, const ProcessResolveObservation& reply,
        const ProcessAddressContext& context, uint64_t& object, ProcessReadOutcome& out)
    {
        out.Invoked = reply.Attempted;
        out.Epoch = reply.Epoch;
        out.Abi = reply.Abi;
        if (reply.Abi) { out.Contract = L"abi17_resolve_process"; }
        if (reply.Attempted)
        {
            out.Transport = reply.Win32;
            out.TransportSucceeded = reply.Succeeded;
            out.LookupReturned = reply.Returned;
            out.LookupSize = reply.ReportedSize;
        }
        if (reply.Rejection)
        {
            out.Validation = out.Rejection = reply.Rejection;
            if (out.Rejection == L"source_changed") { out.State = ObservationReadState::IdentityChanged; }
            else if (reply.Attempted) { out.State = ObservationReadState::Conflict; }
        }
        else if (!ok || !reply.Attempted || !reply.Succeeded)
        {
            out.State = ObservationReadState::Failed;
            out.Rejection = L"lookup_failed";
            if (reply.Attempted && !reply.Succeeded)
            {
                out.Domain = L"win32";
                out.Code = reply.Win32;
            }
        }
        else if (context.ProcessId != pid || !context.Eprocess)
        {
            out.State = ObservationReadState::Conflict;
            out.Rejection = L"lookup_identity";
        }
        else
        {
            out.State = ObservationReadState::Complete;
            object = context.Eprocess;
        }
    }

private:
    bool SameSource() const
    {
        return Log.Epoch && !Log.Source.SourceId.empty() &&
            Log.Source.AddressDomain == ObservationAddressDomain::Virtual &&
            SameObservationSourceContract(Source.Capabilities(), Log.Source);
    }

    static bool ValidSpans(const ProcessReadReceipt& row, const ObservationReadResult& result)
    {
        size_t offset = 0;
        for (const auto& span : result.Spans)
        {
            const bool complete = span.State == ObservationReadState::Complete;
            if (!span.RequestedBytes || span.RequestedBytes > row.Requested - offset ||
                span.Address != row.Address + offset || span.Bytes.size() != (complete ? span.RequestedBytes : 0) ||
                (!complete && result.State == ObservationReadState::Complete)) { return false; }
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
