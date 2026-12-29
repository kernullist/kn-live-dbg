#pragma once

#include <string>

// Verifies an explicitly pinned report and a local published image case.
// No name embedded in the report is used to acquire the original dump.
bool ReplayDumpImageSource(const std::wstring& reportPath, const std::wstring& reportSha256,
    const std::wstring& caseDirectory, std::wstring& output);
