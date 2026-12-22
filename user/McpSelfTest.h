#pragma once
#include <cstdint>
#include "McpObserveGrant.h"
#include "McpOAuth.h"
#include "McpServer.h"

int RunMcpDebuggerTimelineFixture(uint16_t port, const McpEngineDispatchFn& read);
int RunMcpOAuthFixture(const McpServerConfig& config);
int RunMcpToolCatalogSelfTest();
int RunMcpTransportSelfTest(bool observe = false, bool emitSamples = false);
int RunMcpJournalTransportFixture(const std::wstring& directory);
int RunMcpJournalFixture(const wchar_t* directory, uint16_t port, const std::vector<McpObserveGrant>& grants, uint32_t targetSessionSeconds, bool tls, const McpOAuthConfig& oauth);
