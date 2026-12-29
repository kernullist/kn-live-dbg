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

    static void Publish(KernelMonitor& run, const HiddenProcessScanResult& result)
    {
        FILETIME now{};
        GetSystemTimeAsFileTime(&now);
        const uint64_t timestamp = (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
        run.RecordProcessCoverage(result, timestamp);
    }
};
