#pragma once

#include <Windows.h>
#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

struct ParserWorkerRequest
{
    static constexpr size_t MaxInputBytes = 8192;
    std::wstring Executable;
    std::vector<std::wstring> Arguments;
    // At most three approved regular files. The runner reopens each read-only,
    // inherits only those copies, and appends their decimal handles to argv.
    // Caller retains the source leases until this synchronous call returns.
    std::vector<HANDLE> ReadOnlyFiles;
    // An approved DIA provider is copied into the immutable code runtime and
    // substituted at this position. Other files remain handle-only inputs.
    size_t ProviderFileIndex = SIZE_MAX;
    uint64_t TimeoutMs = 60000;
    // Schema requests retain the 2 MiB default. Full symbol indexes explicitly
    // opt into a larger bounded frame, never more than 32 MiB.
    size_t OutputLimit = 2 * 1024 * 1024;
    const std::atomic<bool>* Cancellation = nullptr;
    // Pin the standalone runtime before copying it into the code cache. In
    // this mode no adjacent DLL is admitted. Empty input preserves NUL stdin.
    std::wstring ExpectedExecutableSha256;
    std::string_view StandardInput;
    // Opt in only when the caller requires a witnessed process lifetime.
    bool WitnessProcess = false;
};

struct ParserWorkerResult
{
    std::wstring Status = L"unavailable";
    std::string Output;
    DWORD Error = ERROR_SUCCESS;
    DWORD ExitCode = STILL_ACTIVE;
    DWORD ProcessId = 0;
    uint64_t Created100ns = 0;
    uint64_t Exited100ns = 0;
    uint64_t Kernel100ns = 0;
    uint64_t User100ns = 0;
    uint64_t ElapsedMs = 0;
    bool SandboxVerified = false;
    HRESULT ProfileError = S_OK;
    size_t RecoveredProfileReceipts = 0;
};

// Unique zero-capability AppContainer, parent-verified before execution.
// No fallback if runtime, token, policy or profile cleanup cannot be verified.
ParserWorkerResult RunParserWorker(const ParserWorkerRequest& request);
bool IsRestrictedParserWorker();
