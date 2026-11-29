#pragma once
#include <string>
#include <vector>

int RunMinidumpIatCommand(const std::vector<std::wstring>& args, bool directJsonOutput,
    std::wstring* transcriptError = nullptr);
