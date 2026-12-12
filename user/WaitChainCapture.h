#pragma once

#include <string>
#include <vector>

int RunWaitChainCapture(const std::vector<std::wstring>& args);
int RunWaitObjectCapture(const std::vector<std::wstring>& args);
int RunCollectedWaitObjectCapture(const std::vector<std::wstring>& args, const wchar_t*& reason);
