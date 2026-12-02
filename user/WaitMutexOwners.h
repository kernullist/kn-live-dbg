#pragma once

#include "WaitEvidencePin.h"
#include "WaitMutexObservation.h"
#include <processsnapshot.h>
#include <set>
#include <utility>

namespace wait_owners
{
    using wait_mutex::Counter;
    using wait_mutex::WriteTick;
    using Tick = std::optional<ULONGLONG>;
    using Error = std::optional<DWORD>;

    struct Selection
    {
        std::optional<size_t> nameSlot;
        HANDLE inherited = nullptr;
    };

    struct Selected
    {
        std::optional<size_t> nameSlot;
        const char* input = "ready";
        Error inputError, openError, compareError, closeError;
        std::optional<bool> same;
        wait_mutex::Handle held;

        Selected(const Selection& selection, const wait_mutex::Capture* named) : nameSlot(selection.nameSlot)
        {
            HANDLE original = selection.inherited;
            if (nameSlot)
            {
                const auto& source = named->objects[*nameSlot];
                original = source.held.get();
                if (!original) { input = "name_unavailable"; return; }
                held.reset(OpenMutexW(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, source.requested.c_str()));
                openError = held ? ERROR_SUCCESS : GetLastError();
            }
            else
            {
                if (original == GetStdHandle(STD_INPUT_HANDLE) || original == GetStdHandle(STD_OUTPUT_HANDLE) ||
                    original == GetStdHandle(STD_ERROR_HANDLE)) { input = "standard_handle"; return; }
                DWORD flags = 0;
                if (!GetHandleInformation(original, &flags))
                { inputError = GetLastError(); input = "input_query_failed"; return; }
                inputError = ERROR_SUCCESS;
                if (!(flags & HANDLE_FLAG_INHERIT)) { input = "not_inheritable"; return; }
                HANDLE copy = nullptr;
                const BOOL ok = DuplicateHandle(GetCurrentProcess(), original, GetCurrentProcess(), &copy,
                    0, FALSE, DUPLICATE_SAME_ACCESS);
                openError = ok ? ERROR_SUCCESS : GetLastError();
                if (ok) { held.reset(copy); }
            }
            if (held) { same = wait_mutex::CompareHandles(original, held.get(), compareError); }
        }
    };

    struct Entry
    {
        DWORD flags, type;
        ULONGLONG filetime;
        DWORD pid = 0, tid = 0;
        bool abandoned = false;

        bool Specific() const
        {
            return type == PSS_OBJECT_TYPE_MUTANT && (flags & PSS_HANDLE_HAVE_TYPE) &&
                (flags & PSS_HANDLE_HAVE_TYPE_SPECIFIC_INFORMATION);
        }
    };

    struct Snapshot
    {
        Tick begin, end;
        ULONGLONG startMs = 0, endMs = 0;
        DWORD captureError = ERROR_PROC_NOT_FOUND;
        Error markerError, walkError, markerFree, snapshotFree;
        std::vector<std::optional<Entry>> entries;
    };

    struct PssApi
    {
        HMODULE module = GetModuleHandleW(L"kernel32.dll");
        decltype(&PssCaptureSnapshot) capture = reinterpret_cast<decltype(capture)>(GetProcAddress(module, "PssCaptureSnapshot"));
        decltype(&PssWalkMarkerCreate) marker = reinterpret_cast<decltype(marker)>(GetProcAddress(module, "PssWalkMarkerCreate"));
        decltype(&PssWalkSnapshot) walk = reinterpret_cast<decltype(walk)>(GetProcAddress(module, "PssWalkSnapshot"));
        decltype(&PssWalkMarkerFree) freeMarker = reinterpret_cast<decltype(freeMarker)>(GetProcAddress(module, "PssWalkMarkerFree"));
        decltype(&PssFreeSnapshot) freeSnapshot = reinterpret_cast<decltype(freeSnapshot)>(GetProcAddress(module, "PssFreeSnapshot"));
    };

    inline Snapshot Read(const std::vector<Selected>& objects)
    {
        static const PssApi api;
        Snapshot out;
        out.entries.resize(objects.size());
        out.startMs = GetTickCount64();
        out.begin = Counter();
        HPSS snapshot = nullptr;
        if (api.capture && api.marker && api.walk && api.freeMarker && api.freeSnapshot)
        {
            out.captureError = api.capture(GetCurrentProcess(), PSS_CAPTURE_HANDLES | PSS_CAPTURE_HANDLE_TYPE_SPECIFIC_INFORMATION,
                0, &snapshot);
        }
        if (out.captureError == ERROR_SUCCESS)
        {
            HPSSWALK marker = nullptr;
            out.markerError = api.marker(nullptr, &marker);
            if (*out.markerError == ERROR_SUCCESS)
            {
                // Only the collector's selected handles leave this walk. Cap the work even for a large inherited handle table.
                for (unsigned i = 0; i < 4096; ++i)
                {
                    PSS_HANDLE_ENTRY item{};
                    out.walkError = api.walk(snapshot, PSS_WALK_HANDLES, marker, &item, sizeof(item));
                    if (*out.walkError != ERROR_SUCCESS) { break; }
                    for (size_t j = 0; j < objects.size(); ++j)
                    {
                        if (objects[j].same != true || item.Handle != objects[j].held.get()) { continue; }
                        Entry entry{static_cast<DWORD>(item.Flags), static_cast<DWORD>(item.ObjectType),
                            (static_cast<ULONGLONG>(item.CaptureTime.dwHighDateTime) << 32) | item.CaptureTime.dwLowDateTime};
                        if (entry.Specific())
                        {
                            const auto& mutant = item.TypeSpecificInformation.Mutant;
                            entry.pid = mutant.OwnerProcessId;
                            entry.tid = mutant.OwnerThreadId;
                            entry.abandoned = mutant.Abandoned != FALSE;
                        }
                        out.entries[j] = entry;
                    }
                }
                // ERROR_SUCCESS in walkError means the walk ended at the cap.
                out.markerFree = api.freeMarker(marker);
            }
            out.snapshotFree = api.freeSnapshot(GetCurrentProcess(), snapshot);
        }
        out.end = Counter();
        out.endMs = GetTickCount64();
        return out;
    }

    struct Actor { wait_source::Pin process, thread; };
    struct Sample { Snapshot discovery, observation; std::vector<Actor> actors; };
    struct Round { Sample before, after; Tick wctBegin, wctEnd; };

    inline Sample Observe(const std::vector<Selected>& objects)
    {
        Sample out;
        out.discovery = Read(objects);
        std::set<std::pair<DWORD, DWORD>> seen;
        for (const auto& e : out.discovery.entries)
        {
            if (e && e->Specific() && e->pid && e->tid && seen.emplace(e->pid, e->tid).second)
            { out.actors.push_back({wait_source::OpenPin(e->pid, false), wait_source::OpenPin(e->tid, true)}); }
        }
        for (auto& a : out.actors)
        {
            a.process.before = wait_source::Sample(a.process);
            a.thread.before = wait_source::Sample(a.thread);
        }
        out.observation = Read(objects);
        for (auto& a : out.actors)
        {
            a.process.after = wait_source::Sample(a.process);
            a.thread.after = wait_source::Sample(a.thread);
            a.thread.handle.reset();
            a.process.handle.reset();
        }
        return out;
    }

    inline void Number(Error value)
    {
        if (value) { std::cout << *value; }
        else { std::cout << "null"; }
    }

    inline void WriteSnapshot(const Snapshot& snap)
    {
        std::cout << "{\"begin_qpc\":"; WriteTick(snap.begin);
        std::cout << ",\"end_qpc\":"; WriteTick(snap.end);
        std::cout << ",\"start_ms\":" << snap.startMs << ",\"end_ms\":" << snap.endMs;
        std::cout << ",\"capture_win32\":" << snap.captureError << ",\"marker_win32\":"; Number(snap.markerError);
        std::cout << ",\"walk_win32\":"; Number(snap.walkError);
        std::cout << ",\"marker_free_win32\":"; Number(snap.markerFree);
        std::cout << ",\"snapshot_free_win32\":"; Number(snap.snapshotFree);
        std::cout << ",\"entries\":[";
        for (size_t i = 0; i < snap.entries.size(); ++i)
        {
            if (i) { std::cout << ','; }
            const auto& entry = snap.entries[i];
            if (!entry) { std::cout << "null"; continue; }
            std::cout << "{\"pss_flags\":" << entry->flags << ",\"pss_type\":" << entry->type
                      << ",\"capture_filetime\":\"" << entry->filetime << "\",\"mutant\":";
            if (entry->Specific())
            {
                std::cout << "{\"owner_pid\":" << entry->pid << ",\"owner_tid\":" << entry->tid
                          << ",\"abandoned\":" << (entry->abandoned ? "true" : "false") << '}';
            }
            else { std::cout << "null"; }
            std::cout << '}';
        }
        std::cout << "]}";
    }

    inline void WriteSample(const Sample& sample)
    {
        std::cout << "{\"discovery\":"; WriteSnapshot(sample.discovery);
        std::cout << ",\"actors\":[";
        for (size_t i = 0; i < sample.actors.size(); ++i)
        {
            if (i) { std::cout << ','; }
            std::cout << "{\"process\":"; wait_source::WritePin(sample.actors[i].process);
            std::cout << ",\"thread\":"; wait_source::WritePin(sample.actors[i].thread); std::cout << '}';
        }
        std::cout << "],\"observation\":"; WriteSnapshot(sample.observation); std::cout << '}';
    }

    struct History
    {
        const wait_mutex::Collector& collector;
        std::vector<Selected> objects;
        std::vector<Round> rounds;
        Tick from;

        History(const wait_mutex::Collector& source, const std::vector<Selection>& selections, const wait_mutex::Capture* named)
            : collector(source)
        {
            objects.reserve(selections.size());
            for (const auto& selection : selections) { objects.emplace_back(selection, named); }
            from = Counter();
        }

        void Before() { rounds.emplace_back().before = Observe(objects); }
        void After(Tick begin, Tick end)
        {
            auto& round = rounds.back();
            round.wctBegin = begin;
            round.wctEnd = end;
            round.after = Observe(objects);
        }

        void WriteAndClose()
        {
            const auto through = Counter();
            for (auto& obj : objects)
            {
                if (!obj.held) { continue; }
                obj.closeError = CloseHandle(obj.held.get()) ? ERROR_SUCCESS : GetLastError();
                if (*obj.closeError == ERROR_SUCCESS) { obj.held.release(); }
            }
            std::cout << ",\"owner_observation\":{\"boot_id\":"; collector.WriteBoot();
            std::cout << ",\"collector_pid\":" << collector.pid << ",\"collector_created\":"; WriteTick(collector.created);
            std::cout << ",\"qpc_hz\":"; WriteTick(collector.frequency);
            std::cout << ",\"held_from_qpc\":"; WriteTick(from);
            std::cout << ",\"held_through_qpc\":"; WriteTick(through);
            std::cout << ",\"selections\":[";
            for (size_t i = 0; i < objects.size(); ++i)
            {
                if (i) { std::cout << ','; }
                const auto& obj = objects[i];
                std::cout << "{\"source\":\"" << (obj.nameSlot ? "win32_name" : "inherited") << "\",\"name_slot\":";
                if (obj.nameSlot) { std::cout << *obj.nameSlot; } else { std::cout << "null"; }
                std::cout << ",\"input\":\"" << obj.input << "\",\"input_win32\":"; Number(obj.inputError);
                std::cout << ",\"open_win32\":"; Number(obj.openError);
                std::cout << ",\"compare_win32\":"; Number(obj.compareError);
                std::cout << ",\"same_object\":" << (obj.same ? (*obj.same ? "true" : "false") : "null") << ",\"close_win32\":";
                Number(obj.closeError); std::cout << '}';
            }
            std::cout << "],\"rounds\":[";
            for (size_t i = 0; i < rounds.size(); ++i)
            {
                if (i) { std::cout << ','; }
                const auto& r = rounds[i];
                std::cout << "{\"before\":"; WriteSample(r.before);
                std::cout << ",\"wct_begin_qpc\":"; WriteTick(r.wctBegin);
                std::cout << ",\"wct_end_qpc\":"; WriteTick(r.wctEnd);
                std::cout << ",\"after\":"; WriteSample(r.after); std::cout << '}';
            }
            std::cout << "]}";
        }
    };
}
