#pragma once

#include "KernelMonitor.h"

struct KmonCandidateLogTest
{
    // Open only a fresh, inactive test monitor. Keep the production file
    // writer and stop path without starting a background collector.
    static std::wstring Open(KernelMonitor& run, const std::wstring& directory, bool encrypt)
    {
        if (run.IsActive() || !InitializeEvidencePrivateStore(directory, encrypt).Initialized)
        {
            return {};
        }
        run.Options.LogDirectory = directory;
        run.Options.PrivateLogRequired = true;
        run.NextPipelineStatusMs = UINT64_MAX;
        std::lock_guard<std::mutex> guard(run.LogMutex);
        if (!run.EnsureLogOpenLocked() || run.LogCurrentBytes)
        {
            return {};
        }
        return run.LogActivePath;
    }

    static HiddenProcessScheduler& Scheduler(KernelMonitor& run)
    {
        return run.HiddenScheduler;
    }

    static KmonDiscoveryScheduling& Discovery(KernelMonitor& run)
    {
        return run.DiscoveryScheduling;
    }

    // Keep the first row in slot zero and the normal five-slot retention.
    // Only the byte threshold changes on this inactive test instance.
    static bool RotateFollowingEvents(KernelMonitor& run)
    {
        std::lock_guard<std::mutex> guard(run.LogMutex);
        if (run.IsActive() || run.LogHandle == INVALID_HANDLE_VALUE || !run.Options.PrivateLogRequired ||
            !run.LogCurrentBytes || run.EventsLogged.load() != 1 || run.LogRotations.load() || run.LogRotateCount != 5)
        {
            return false;
        }
        run.LogRotateBytes = 1;
        return true;
    }

    // Test-only, fixed producers. Never change the production rotation
    // threshold, retention count or the monitor's current watch state.
    static bool WriteRotationSample(KernelMonitor& run, unsigned producer, unsigned ordinal,
        uint64_t& begin, KmonRecordCost& cost)
    {
        if (producer >= 2 || ordinal >= 160 || !run.IsActive() || run.StopRequested.load())
        {
            return false;
        }
        // Check the current store before timing the recording path.
        if (!run.CurrentOptions().PrivateLogRequired)
        {
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(run.LogMutex);
            if (!run.LogPrivacy || run.LogRotateBytes != 100ull * 1024 * 1024 ||
                run.LogRotateCount != 5 || run.LogHandle == INVALID_HANDLE_VALUE)
            {
                return false;
            }
        }
        KmonEvent sample;
        sample.Kind = L"coverage.rotation_fixture";
        sample.Task = L"synthetic_log_pressure";
        sample.Observation.Source = L"owned_fixture";
        sample.Evidence[L"producer"] = std::to_wstring(producer);
        sample.Evidence[L"ordinal"] = std::to_wstring(ordinal);
        sample.Evidence[L"payload"] = std::wstring(352 * 1024, producer == 0 ? L'a' : L'b');
        cost = {};
        begin = ObservationPublicationNowUs();
        run.RecordEventImpl(sample, {}, &cost);
        cost.Mark(KmonRecordCost::Return);
        return cost.Ordered(begin, *cost.End[KmonRecordCost::Return]) && cost.Outcome == KmonRecordCost::Written &&
            (!cost.End[KmonRecordCost::Flush] || cost.FlushOk);
    }

    static void Publish(KernelMonitor& run, const HiddenProcessScanResult& result)
    {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        const uint64_t timestamp = (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        run.RecordProcessCoverage(result, timestamp);
    }
};
