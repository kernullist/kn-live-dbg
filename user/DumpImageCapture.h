#pragma once

#include <atomic>
#include <cstdint>
#include <string>

// The caller validates numeric syntax and supplies the original file names.
int RunDumpImageCaptureCommand(const std::wstring& reference, const std::wstring& dump,
    uint64_t base, uint32_t rva, uint32_t length, const std::wstring& caseDirectory,
    const std::atomic<bool>* cancellation, bool receipts, bool directJsonOutput);
