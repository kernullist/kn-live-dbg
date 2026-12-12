#pragma once

#include <string>
#include <vector>

int RunOfflineModelCommand(const std::vector<std::wstring>& args);
// The caller must admit only direct local operator requests. Never consume the command stream.
int RunConsoleClaimCommand(const std::vector<std::wstring>& args);
