#pragma once

#include "NativeTranslationObservation.h"
#include "ObservationSourceJson.h"
#include <array>
#include <map>
#include <sstream>

// One qualified image slice. Entries describe the existing single-call
// replies only. Raw roots, object addresses and entry values stay local.
struct ImagePermissionObservations
{
    struct Page
    {
        uint64_t Rva = 0;
        uint64_t Start = 0;
        uint64_t End = 0;
        NativeTranslationObservation Reply;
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
    std::optional<ProcessResolveObservation> Lookup;
    std::optional<ObservationReadResult> Creation;

    ImagePermissionObservations(uint64_t epoch, uint64_t cursor, bool user)
        : Epoch(epoch), InitialCursor(cursor), Cursor(cursor), User(user)
    {
        static std::atomic<uint64_t> ordinal{0};
        Operation = L"image_permissions:" + std::to_wstring(Epoch) + L":" + std::to_wstring(++ordinal);
    }

    // A process root needs both the original epoch-bound lookup and the
    // creation time from the same connection. Do not expose a partial root.
    template<class Resolve, class Stop>
    void BindProcess(uint32_t pid, uint64_t expectedObject, uint64_t expectedCreation, uint32_t createOffset,
        IObservationSource& source, const std::atomic<bool>* cancelled, Resolve resolve, Stop stop)
    {
        if (!User || Lookup || Stopped) { return; }
        if ((Stopped = stop()) != nullptr) { return; }
        ProcessAddressContext context{};
        const bool ok = resolve(context, Lookup.emplace());
        if ((Stopped = stop()) != nullptr) { return; }
        if (!ok || !Lookup->Attempted || !Lookup->Succeeded || Lookup->Rejection || Lookup->Epoch != Epoch)
        {
            Stopped = L"lookup_failed";
            return;
        }
        const auto& caps = source.Capabilities();
        if (!expectedCreation || !context.DirectoryTableBase || pid != context.ProcessId ||
            (expectedObject && context.Eprocess != expectedObject) || !caps.KernelOnly ||
            !caps.AddressSpace.KernelRange(context.Eprocess, uint64_t{createOffset} + 8))
        {
            Stopped = L"lookup_identity";
            return;
        }
        std::vector<uint8_t> bytes;
        const bool exact = ReadObservationExactWithReceipt(source, context.Eprocess + createOffset, 8,
            &bytes, &Creation, true, cancelled);
        if ((Stopped = stop()) != nullptr) { return; }
        if (!exact || !Creation || Creation->SourceEpoch != Epoch || !Creation->ValidationReason.empty() ||
            !Creation->TransportAttempted || !Creation->TransportSucceeded || Creation->TransportStatus ||
            !Creation->TransferredBytesKnown || Creation->TransferredBytes != 8 ||
            (Creation->BackendCopyAttemptKnown && !Creation->BackendCopyAttempted) ||
            (Creation->NativeStatusDomain != L"unavailable" && Creation->NativeStatus != 0))
        {
            Stopped = L"creation_unavailable";
            return;
        }
        uint64_t creation = 0;
        std::memcpy(&creation, bytes.data(), sizeof(creation));
        if (creation != expectedCreation) { Stopped = L"creation_mismatch"; return; }
        Root = context.DirectoryTableBase;
    }

    template<class Declared, class Translate, class Queue, class Stop>
    void Scan(uint64_t base, uint64_t size, Declared declared, Translate translate, Queue queue, Stop stop)
    {
        if (Stopped || CycleFinished) { return; }
        if (!Epoch || (User && !Root)) { Stopped = L"source_unavailable"; return; }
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
            const bool ok = translate(Root, base + rva, reply);
            item.End = GetTickCount64();
            Stopped = stop();
            if (!Stopped && reply.Epoch != Epoch) { Stopped = L"source_changed"; }
            if (Stopped || !ok || !reply.Accepted)
            {
                ++Failed;
                if (Stopped) { Cursor = rva; break; }
                continue;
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
        json << L"{\"schema\":\"kn.image_permission_queries.v1\",\"operation_id\":" << mcpjson::Quote(Operation)
            << L",\"connection_epoch\":\"" << Epoch << L"\",\"clock\":\"windows_tick_count_ms\""
            << L",\"started_ms\":\"" << Started << L"\",\"root_source\":\"" << (User ? L"process" : L"current_per_call")
            << L"\",\"root_revalidated\":false,\"entry_read_status_available\":false,\"cpu_access_verified\":false"
            << L",\"initial_cursor_rva\":" << InitialCursor << L",\"cursor_rva\":" << Cursor
            << L",\"cycle_finished\":" << flag(CycleFinished) << L",\"visited\":" << Visited
            << L",\"pages_checked\":" << Checked << L",\"translations_unavailable\":" << Failed
            << L",\"candidates\":" << Candidates << L",\"stopped\":" << mcpjson::Quote(Stopped ? Stopped : L"")
            << L",\"lookup\":";
        if (Lookup) { json << L"{"; control(*Lookup); json << L"}"; }
        else { json << L"null"; }
        json << L",\"creation_read\":";
        if (Creation)
        {
            const auto& r = *Creation;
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
        else { json << L"null"; }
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
                << L",\"candidate\":" << (item.Used ? flag(item.Candidate) : L"null") << L"}";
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

private:
    uint64_t Root = 0;
};
