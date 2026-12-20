#pragma once

#include "McpJson.h"
#include "ObservationPublicationClock.h"
#include <Windows.h>
#include <array>
#include <string>

// Bound only on the owned mixed-load writer. The fixture allocates before
// launch and serializes after join. No handles, worker or allocation per call.
class KmonWriterRuntime
{
public:
    enum class Phase { Flush, Image, Bundle, Manifest };

private:
    struct Reading
    {
        uint64_t Start = 0, End = 0, Kernel = 0, User = 0, Cycles = 0;
        DWORD TimesError = 0, CyclesError = 0;

        void Sample() noexcept
        {
            const auto saved = GetLastError();
            const auto error = [] { const DWORD e = GetLastError(); return e ? e : ERROR_GEN_FAILURE; };
            const auto ticks = [](FILETIME t) { return (uint64_t{ t.dwHighDateTime } << 32) | t.dwLowDateTime; };
            FILETIME created{}, exited{}, kernel{}, user{};
            Start = ObservationPublicationNowUs();
            if (GetThreadTimes(GetCurrentThread(), &created, &exited, &kernel, &user))
            {
                Kernel = ticks(kernel);
                User = ticks(user);
            }
            else { TimesError = error(); }
            if (!QueryThreadCycleTime(GetCurrentThread(), &Cycles)) { CyclesError = error(); }
            End = ObservationPublicationNowUs();
            SetLastError(saved);
        }
    };

    struct Span
    {
        Phase Kind{};
        Reading Before, After;
    };
    static inline thread_local KmonWriterRuntime* Active = nullptr;
    std::array<Span, 1024 + 4 * 3> Spans{};
    size_t Used = 0;
    bool Overflow = false;

public:
    template<class F>
    void Run(F writer)
    {
        struct Reset
        {
            KmonWriterRuntime* Previous;
            ~Reset() { Active = Previous; }
        } reset{ Active };
        Active = this;
        writer();
    }

    static Span* Begin(Phase kind) noexcept
    {
        auto* trace = Active;
        if (!trace) { return nullptr; }
        if (trace->Used == trace->Spans.size()) { trace->Overflow = true; return nullptr; }
        auto& entry = trace->Spans[trace->Used++];
        entry.Kind = kind;
        entry.Before.Sample();
        return &entry;
    }

    static void End(Span* entry) noexcept
    {
        if (entry) { entry->After.Sample(); }
    }

    bool Complete() const noexcept { return !Overflow && Used == Spans.size(); }

    std::wstring Json() const
    {
        const auto n = [](uint64_t v) { return mcpjson::Quote(std::to_wstring(v)); };
        const auto reading = [&](const Reading& r)
        {
            return L"{\"start_us\":" + n(r.Start) + L",\"end_us\":" + n(r.End) +
                L",\"times_win32\":" + n(r.TimesError) + L",\"cycles_win32\":" + n(r.CyclesError) +
                L",\"kernel_100ns\":" + (r.TimesError ? L"null" : n(r.Kernel)) +
                L",\"user_100ns\":" + (r.TimesError ? L"null" : n(r.User)) +
                L",\"cycles\":" + (r.CyclesError ? L"null" : n(r.Cycles)) + L"}";
        };
        constexpr const wchar_t* names[] = { L"flush", L"image_reads", L"evidence_bundle", L"manifest" };
        std::wstring result = L"{\"schema\":\"kn.writer_runtime.v1\",\"spans\":[";
        for (size_t i = 0; i < Used; ++i)
        {
            const auto& s = Spans[i];
            if (i) { result += L","; }
            result += L"{\"phase\":" + mcpjson::Quote(names[static_cast<size_t>(s.Kind)]) +
                L",\"before\":" + reading(s.Before) + L",\"after\":" + reading(s.After) + L"}";
        }
        return result + L"]}";
    }
};
