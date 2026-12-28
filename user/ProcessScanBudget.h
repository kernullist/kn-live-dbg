#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>

// Serial, scan-owned counters. Charge requested capacity before admission,
// even if a call fails, transfers a prefix or retries the same range.
enum class ProcessScanWork : size_t { Scalar, Lookup, Supplement, System, Toolhelp, Handles, Count };

struct ProcessScanBudget
{
    static constexpr uint64_t MaxAgeMs = 10000;
    static constexpr uint64_t MaxParseMs = 1000;
    static constexpr uint64_t MaxBytes = 256ull * 1024 * 1024;
    static constexpr uint64_t MaxCalls = 262144;

    struct Cost { uint64_t Calls = 0; uint64_t Bytes = 0; };
    std::array<Cost, static_cast<size_t>(ProcessScanWork::Count)> ByWork{};
    Cost Total;
    uint64_t Due = 0;
    uint64_t Dispatched = 0;
    uint64_t Started = 0;
    uint64_t Last = 0;
    uint64_t ParseMs = 0;
    uint64_t CleanupCalls = 0;
    bool Enabled = false;
    bool Scheduled = false;
    bool Finished = false;
    bool ClockValid = true;
    const wchar_t* Reason = nullptr;

    void Begin(std::function<uint64_t()> clock, const std::atomic<bool>* cancel,
        std::optional<uint64_t> due = {}, std::optional<uint64_t> dispatched = {})
    {
        if (Enabled) { return; }
        Clock = std::move(clock);
        Cancel = cancel;
        Enabled = true;
        Scheduled = due.has_value();
        Started = Last = Clock();
        Dispatched = dispatched.value_or(Started);
        Due = due.value_or(Started);
        ClockValid = due.has_value() == dispatched.has_value() && Due <= Dispatched && Dispatched <= Started;
        Check();
    }

    const wchar_t* Check()
    {
        if (Finished) { return Reason ? Reason : L"finished"; }
        if (!Enabled) { return nullptr; }
        const auto now = Clock();
        if (now < Last) { ClockValid = false; }
        Last = now;
        if (!Reason)
        {
            if (!ClockValid) { Reason = L"clock_conflict"; }
            else if (Cancel && Cancel->load()) { Reason = L"cancelled"; }
            else if (Last - Due >= MaxAgeMs) { Reason = L"deadline"; }
            else if (ParseMs >= MaxParseMs) { Reason = L"parse_limit"; }
        }
        return Reason;
    }

    bool Charge(ProcessScanWork work, uint64_t bytes)
    {
        if (!Enabled) { return true; }
        if (Finished || Check()) { return false; }
        if (Total.Calls >= MaxCalls) { Reason = L"call_limit"; return false; }
        if (bytes > MaxBytes - Total.Bytes) { Reason = L"byte_limit"; return false; }
        auto& cost = ByWork[static_cast<size_t>(work)];
        ++cost.Calls;
        cost.Bytes += bytes;
        ++Total.Calls;
        Total.Bytes += bytes;
        return true;
    }

    template<class Parse>
    bool ParseSnapshot(Parse parse)
    {
        if (!Enabled) { return parse(); }
        if (Finished || Check()) { return false; }
        const uint64_t start = Last;
        const bool ok = parse();
        Check();
        if (ClockValid) { ParseMs += Last - start; }
        if (!Reason && ParseMs >= MaxParseMs) { Reason = L"parse_limit"; }
        return ok;
    }

    uint64_t QualificationMs()
    {
        if (!Enabled) { return 5000; }
        if (Finished || Check()) { return 0; }
        const auto remaining = MaxAgeMs - (Last - Due);
        return remaining < 5000 ? remaining : 5000;
    }

    void Finish()
    {
        if (!Enabled || Finished) { return; }
        Check();
        Finished = true;
        Clock = {};
        Cancel = nullptr;
    }

private:
    std::function<uint64_t()> Clock;
    const std::atomic<bool>* Cancel = nullptr;
};
