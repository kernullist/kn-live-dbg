// Compiled only in the disposable export used by test-mcp-journal-publication.py.
#include "ContentHash.h"

namespace
{
    std::wstring RequestedPoint;
    bool Armed = false;
    bool Reached = false;

    void WaitFor(const wchar_t* expected)
    {
        std::wstring line;
        Require(std::getline(std::wcin, line) && line == expected);
    }
}

DWORD McpTestChunk(DWORD remaining)
{
    return Armed && RequestedPoint == L"partial" && remaining > 64 ? 64 : remaining;
}

void McpTestPublication(const wchar_t* point, const std::string& bytes, size_t written)
{
    if (!Armed || RequestedPoint != point) { return; }
    Require(!Reached && (RequestedPoint == L"partial" ? written == 64 && written < bytes.size() : written == bytes.size()));
    ContentHash digest;
    Require(digest.Add(reinterpret_cast<const uint8_t*>(bytes.data()), written));
    Print(RequestedPoint + L" " + std::to_wstring(written) + L" " + std::to_wstring(bytes.size()) + L" " + digest.Finish());
    WaitFor(L"continue");
    Reached = true;
    Armed = false;
}

int PublishOperation(McpOperationJournal& journal, McpOperationLedger& ledger, McpObserveGrant grant)
{
    std::wstring phase;
    Require(std::getline(std::wcin, phase) && std::getline(std::wcin, RequestedPoint));
    Require(phase == L"admit" || phase == L"dispatch" || phase == L"cancel" ||
        phase == L"success" || phase == L"failure" || phase == L"unknown");
    Require(RequestedPoint == L"partial" || RequestedPoint == L"flushed" || RequestedPoint == L"installed");
    if (!grant.Fingerprint.empty()) { grant.Access = McpObserveAccess::Evidence; }
    const auto id = Id(7);
    const McpEngineRequest request{McpRequestKind::ToolCall, L"timeline.query", L"{\"limit\":\"2\"}", grant};
    const auto identity = journal.Identify(request);
    Require(identity.has_value());
    ledger.Reset([&](const McpOperationSnapshot& row)
    {
        Print(McpOperationJson(row));
        if (Armed)
        {
            std::cout << "before" << std::endl;
            WaitFor(L"write");
        }
        return journal.Persist(row);
    });
    Armed = phase == L"admit";
    Require(ledger.Begin(id, request.Name, 70, 2, identity, grant.Fingerprint));
    if (phase == L"cancel")
    {
        Armed = true;
        Require(ledger.CancelQueued(id, 71));
    }
    else if (phase != L"admit")
    {
        Armed = phase == L"dispatch";
        Require(ledger.Start(id, 71));
        if (phase != L"dispatch")
        {
            Armed = true;
            McpObserveSettlement charge;
            charge.ExaminedEvents = 2;
            charge.PayloadBytes = 17;
            Require(ledger.Complete(id, phase == L"failure", phase == L"unknown", 72, charge));
        }
    }
    Require(Reached && !Armed && journal.Healthy());
    std::cout << "saved" << std::endl;
    return 0;
}
