#pragma once

#include <string>
#include <vector>

int RunWaitChainCapture(const std::vector<std::wstring>& args);
int RunWaitObjectCapture(const std::vector<std::wstring>& args);
enum class WaitObjectAuthority { Collect, Lab };
int RunRestrictedWaitObjectCapture(const std::vector<std::wstring>& args, WaitObjectAuthority authority, const wchar_t*& reason);
