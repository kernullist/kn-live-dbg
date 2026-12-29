#pragma once

#include "KernelMonitor.h"

// Only a fresh, inactive test monitor. Keep the production file writer
// and stop path, without starting a background collector or watch actions.
struct KmonCandidateLogTest
{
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

    static void Publish(KernelMonitor& run, const HiddenProcessScanResult& result)
    {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        const uint64_t timestamp = (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        run.RecordProcessCoverage(result, timestamp);
    }
};
