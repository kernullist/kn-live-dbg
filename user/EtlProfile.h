#pragma once

#include <string>
#include <vector>

int RunEtlCapabilityProbe(const std::vector<std::wstring>& args, const std::wstring& binaryVersion);
int RunEtlProfile(const std::vector<std::wstring>& args);
int RunEtlCanary(const std::vector<std::wstring>& args);
int RunEtlCanaryReplay(const std::vector<std::wstring>& args);
bool EtlCanaryReceiptSelfTest();
int RunEtlImageLifetime(const std::vector<std::wstring>& args);
int RunEtlRotationSet(const std::vector<std::wstring>& args);
int RunEtlDiskIo(const std::vector<std::wstring>& args);
int RunEtlFileLifetime(const std::vector<std::wstring>& args);
int RunEtlHardFaults(const std::vector<std::wstring>& args);
int RunEtlSwitches(const std::vector<std::wstring>& args);
