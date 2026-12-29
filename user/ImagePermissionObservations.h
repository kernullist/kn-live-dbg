#pragma once

#include "NativeTranslationObservation.h"
#include "ObservationSourceJson.h"
#include <array>
#include <functional>
#include <map>
#include <sstream>

// One qualified image slice. Entries describe the existing single-call
// replies only. Raw roots, object addresses and entry values stay local.
struct ImagePermissionObservations
{
    // The producer supplies the same qualified process lookup and read
    // source for the initial binding and all post-translation observations.
    struct Process
    {
        uint32_t Pid;
        uint64_t Object;
        uint64_t CreationTime;
        uint32_t CreateOffset;
        IObservationSource& Source;
        const std::atomic<bool>* Cancelled;
        std::function<bool(ProcessAddressContext&, ProcessResolveObservation&)> Resolve;
    };

    struct Binding
    {
        std::optional<ProcessResolveObservation> Lookup;
        std::optional<ObservationReadResult> Creation;
        uint64_t Start = 0;
        uint64_t End = 0;
        const wchar_t* Failure = nullptr;
    };

    struct Page
    {
        uint64_t Rva = 0;
        uint64_t Start = 0;
        uint64_t End = 0;
        NativeTranslationObservation Reply;
        std::optional<Binding> Recheck;
        bool Used = false;
        bool Candidate = false;
    };

    static constexpr uint32_t VisitLimit = 4096;
    std::array<Page, 4> Pages{};
    uint64_t Epoch;
    uint64_t InitialCursor;
    uint64_t Cursor;
    bool User;
    uint64_t Started = GetTickCount64();
    std::wstring Operation;
    const wchar_t* Stopped = nullptr;
    uint32_t Visited = 0;
    uint32_t Checked = 0;
    uint32_t Failed = 0;
    uint32_t Candidates = 0;
    bool CycleFinished = false;
    Binding Initial;

    ImagePermissionObservations(uint64_t epoch, uint64_t cursor, bool user)
        : Epoch(epoch), InitialCursor(cursor), Cursor(cursor), User(user)
    {
        static std::atomic<uint64_t> ordinal{0};
        Operation = L"image_permissions:" + std::to_wstring(Epoch) + L":" + std::to_wstring(++ordinal);
    }

private:
    template<class Stop>
    const wchar_t* CheckProcess(const Process& process, Binding& binding, ProcessAddressContext& context,
        const ProcessAddressContext* initial, Stop& stop) const
    {
        if (const auto reason = stop())
        {
            return reason;
        }
        auto& lookup = binding.Lookup.emplace();
        const bool ok = process.Resolve(context, lookup);
        if (const auto reason = stop())
        {
            return reason;
        }
        if (!ok || !lookup.Attempted || !lookup.Succeeded || lookup.Rejection || lookup.Win32 ||
            lookup.Epoch != Epoch || lookup.Abi != KNDBG_ABI_VERSION || lookup.Returned != sizeof(KNDBG_PROCESS_RESOLVE_RESPONSE) ||
            lookup.ReportedSize != sizeof(KNDBG_PROCESS_RESOLVE_RESPONSE))
        {
            return L"lookup_failed";
        }
        const auto& caps = process.Source.Capabilities();
        if (!process.CreationTime || !context.DirectoryTableBase || process.Pid != context.ProcessId ||
            !caps.KernelOnly || !caps.AddressSpace.KernelRange(context.Eprocess, uint64_t{process.CreateOffset} + 8))
        {
            return L"lookup_identity";
        }
        // Some inventories supply a PID and creation time without an object.
        // Still require the second lookup to agree with the first object.
        if (initial && context.Eprocess != initial->Eprocess)
        {
            return L"object_changed";
        }
        if (process.Object && context.Eprocess != process.Object)
        {
            return L"lookup_identity";
        }
        if (initial && context.DirectoryTableBase != initial->DirectoryTableBase)
        {
            return L"root_changed";
        }
        std::vector<uint8_t> bytes;
        auto& read = binding.Creation;
        const bool exact = ReadObservationExactWithReceipt(process.Source, context.Eprocess + process.CreateOffset,
            8, &bytes, &read, true, process.Cancelled);
        if (const auto reason = stop())
        {
            return reason;
        }
        if (!exact || !read || read->SourceEpoch != Epoch || !read->ValidationReason.empty() ||
            !read->TransportAttempted || !read->TransportSucceeded || read->TransportStatus ||
            !read->TransferredBytesKnown || read->TransferredBytes != 8 ||
            (read->BackendCopyAttemptKnown && !read->BackendCopyAttempted) ||
            (read->NativeStatusDomain != L"unavailable" && read->NativeStatus != 0))
        {
            return L"creation_unavailable";
        }
        uint64_t creation = 0;
        std::memcpy(&creation, bytes.data(), sizeof(creation));
        return creation == process.CreationTime ? nullptr : L"creation_mismatch";
    }

public:
    template<class Declared, class Translate, class Queue, class Stop>
    void Scan(uint64_t base, uint64_t size, Declared declared, Translate translate, Queue queue, Stop stop,
        const Process* process = nullptr)
    {
        if (Stopped || CycleFinished || Visited >= VisitLimit || Checked >= Pages.size())
        {
            return;
        }
        if (!Epoch || (User && (!process || !process->Resolve)))
        {
            Stopped = L"source_unavailable";
            return;
        }
        ProcessAddressContext initial{};
        if (User)
        {
            Stopped = CheckProcess(*process, Initial, initial, nullptr, stop);
            if (Stopped)
            {
                return;
            }
        }
        while (Visited < VisitLimit && Checked < Pages.size())
        {
            if ((Stopped = stop()) != nullptr) { break; }
            if (Cursor >= size)
            {
                Cursor = 0;
                CycleFinished = true;
                break;
            }
            const uint64_t rva = Cursor;
            if (base > UINT64_MAX - rva || rva > UINT64_MAX - 4096)
            {
                Stopped = L"range_overflow";
                break;
            }
            ++Visited;
            Cursor += 4096;
            if (declared(rva)) { continue; }
            if ((Stopped = stop()) != nullptr) { Cursor = rva; break; }
            auto& item = Pages[Checked++];
            item.Rva = rva;
            item.Start = GetTickCount64();
            auto& reply = item.Reply;
            const bool ok = translate(initial.DirectoryTableBase, base + rva, reply);
            item.End = GetTickCount64();
            Stopped = stop();
            if (!Stopped && reply.Epoch != Epoch) { Stopped = L"source_changed"; }
            if (Stopped || !ok || !reply.Accepted)
            {
                ++Failed;
                if (Stopped) { Cursor = rva; break; }
                continue;
            }
            if (User)
            {
                auto& check = item.Recheck.emplace();
                check.Start = GetTickCount64();
                ProcessAddressContext current{};
                check.Failure = CheckProcess(*process, check, current, &initial, stop);
                check.End = GetTickCount64();
                Stopped = check.Failure ? check.Failure : stop();
                if (Stopped)
                {
                    ++Failed;
                    Cursor = rva;
                    break;
                }
            }
            item.Used = true;
            // Match the existing hardware-entry predicate, including NX
            // and the requirement for user access through every level.
            item.Candidate = !reply.AnyNx && (!User || reply.AllUser);
            if (item.Candidate)
            {
                queue(base + rva);
                ++Candidates;
            }
        }
    }

    std::wstring Json() const
    {
        const auto flag = [](bool b) { return b ? L"true" : L"false"; };
        const auto number = [](bool known, uint64_t n) { return known ? std::to_wstring(n) : L"null"; };
        std::wostringstream json;
        json.exceptions(std::ios::badbit | std::ios::failbit);
        const auto control = [&](const auto& result)
        {
            json << L"\"source_epoch\":\"" << result.Epoch << L"\",\"driver_abi\":" << number(result.Abi != 0, result.Abi)
                << L",\"attempted\":" << flag(result.Attempted)
                << L",\"transport_succeeded\":" << (result.Attempted ? flag(result.Succeeded) : L"null")
                << L",\"transport_win32\":" << number(result.Attempted, result.Win32)
                << L",\"returned_bytes\":" << number(result.Attempted, result.Returned)
                << L",\"reply_size\":" << number(result.ReportedSize.has_value(), result.ReportedSize.value_or(0))
                << L",\"validation_reason\":" << mcpjson::Quote(result.Rejection ? result.Rejection : L"");
        };
        const auto fields = [&](const Binding& binding)
        {
            if (binding.Lookup)
            {
                json << L"{";
                control(*binding.Lookup);
                json << L"}";
            }
            else
            {
                json << L"null";
            }
            json << L",\"creation_read\":";
            if (binding.Creation)
            {
                const auto& r = *binding.Creation;
                json << L"{\"state\":" << mcpjson::Quote(ObservationReadStateName(r.State))
                    << L",\"source_epoch\":\"" << r.SourceEpoch << L"\",\"contract\":" << mcpjson::Quote(r.BackendContract)
                    << L",\"status_domain\":" << mcpjson::Quote(r.NativeStatusDomain)
                    << L",\"status\":" << number(r.NativeStatusDomain != L"unavailable", r.NativeStatus)
                    << L",\"transport_win32\":" << number(r.TransportAttempted, r.TransportStatus)
                    << L",\"transport_succeeded\":" << (r.TransportAttempted ? flag(r.TransportSucceeded) : L"null")
                    << L",\"requested_bytes\":8,\"transferred_bytes\":" << number(r.TransferredBytesKnown, r.TransferredBytes)
                    << L",\"side_effects_possible\":" << flag(r.SideEffectsPossible)
                    << L",\"validation_reason\":" << mcpjson::Quote(r.ValidationReason) << L"}";
            }
            else
            {
                json << L"null";
            }
        };
        bool requested = false;
        bool allReads = Checked != 0;
        for (uint32_t i = 0; i < Checked; ++i)
        {
            const auto& r = Pages[i].Reply;
            requested = requested || r.ObservationRequested;
            allReads = allReads && r.ObservationRequested && r.WalkStatus.has_value() && r.ReadCount &&
                r.ReadCount <= r.Reads.size();
        }
        json << L"{\"schema\":\"kn.image_permission_queries." << (requested ? L"v3" : User ? L"v2" : L"v1")
            << L"\",\"operation_id\":" << mcpjson::Quote(Operation)
            << L",\"connection_epoch\":\"" << Epoch << L"\",\"clock\":\"windows_tick_count_ms\""
            << L",\"started_ms\":\"" << Started << L"\",\"root_source\":\"" << (User ? L"process" : L"current_per_call")
            << L"\",\"root_revalidated\":" << flag(User && Checked && !Failed && !Stopped)
            << L",\"entry_read_status_available\":" << flag(allReads) << L",\"cpu_access_verified\":false"
            << L",\"initial_cursor_rva\":" << InitialCursor << L",\"cursor_rva\":" << Cursor
            << L",\"cycle_finished\":" << flag(CycleFinished) << L",\"visited\":" << Visited
            << L",\"pages_checked\":" << Checked << L",\"translations_unavailable\":" << Failed
            << L",\"candidates\":" << Candidates << L",\"stopped\":" << mcpjson::Quote(Stopped ? Stopped : L"")
            << L",\"lookup\":";
        fields(Initial);
        json << L",\"pages\":[";
        for (uint32_t i = 0; i < Checked; ++i)
        {
            const auto& item = Pages[i];
            const auto& r = item.Reply;
            if (i) { json << L","; }
            json << L"{\"id\":" << i + 1 << L",\"rva\":" << item.Rva << L",\"requested_bytes\":1"
                << L",\"start_ms\":\"" << item.Start << L"\",\"end_ms\":\"" << item.End << L"\",";
            control(r);
            json << L",\"reply_valid\":" << flag(r.Accepted) << L",\"used\":" << flag(item.Used)
                << L",\"levels\":" << number(r.Accepted, r.Levels) << L",\"entries\":" << number(r.Accepted, r.Entries)
                << L",\"page_size\":" << number(r.Accepted, r.PageSize)
                << L",\"translated_bytes\":" << number(r.Accepted, r.Translated)
                << L",\"all_user\":" << (r.Accepted ? flag(r.AllUser) : L"null")
                << L",\"all_writable\":" << (r.Accepted ? flag(r.AllWritable) : L"null")
                << L",\"any_nx\":" << (r.Accepted ? flag(r.AnyNx) : L"null")
                << L",\"candidate\":" << (item.Used ? flag(item.Candidate) : L"null");
            if (requested)
            {
                json << L",\"walk_receipt_requested\":" << flag(r.ObservationRequested) << L",\"walk_receipt\":";
                if (r.ObservationRequested && r.WalkStatus && r.ReadCount <= r.Reads.size())
                {
                    json << L"{\"status_domain\":\"ntstatus\",\"walk_status\":" << *r.WalkStatus
                        << L",\"paging_levels\":" << r.WalkLevels << L",\"entry_reads\":[";
                    for (uint32_t j = 0; j < r.ReadCount; ++j)
                    {
                        const auto& row = r.Reads[j];
                        json << (j ? L"," : L"") << L"{\"level\":" << row.Level
                            << L",\"copy_attempted\":" << flag(row.CopyAttempted != 0)
                            << L",\"ntstatus\":" << row.RawStatus << L",\"requested_bytes\":8"
                            << L",\"transferred_bytes\":" << row.Transferred << L"}";
                    }
                    json << L"]}";
                }
                else
                {
                    json << L"null";
                }
            }
            if (User)
            {
                json << L",\"process_recheck\":";
                if (item.Recheck)
                {
                    const auto& check = *item.Recheck;
                    json << L"{\"start_ms\":\"" << check.Start << L"\",\"end_ms\":\"" << check.End
                        << L"\",\"result\":" << mcpjson::Quote(check.Failure ? check.Failure : L"matched")
                        << L",\"lookup\":";
                    fields(check);
                    json << L"}";
                }
                else
                {
                    json << L"null";
                }
            }
            json << L"}";
        }
        json << L"]}";
        return json.str();
    }

    void Attach(std::map<std::wstring, std::wstring>& evidence) const
    {
        evidence[L"pages_checked"] = std::to_wstring(Checked);
        evidence[L"translations_unavailable"] = std::to_wstring(Failed);
        evidence[L"candidates"] = std::to_wstring(Candidates);
        evidence[L"cursor_rva"] = std::to_wstring(Cursor);
        evidence[L"cycle_finished"] = CycleFinished ? L"true" : L"false";
        evidence[L"image_permission_queries_json"] = Json();
    }
};
