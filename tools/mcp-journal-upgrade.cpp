// Exercise the actual operation ledger and private journal without a listener.
#include "McpServer.h"
#include "McpOperationJournal.h"
#include <iostream>
#include <stdexcept>

namespace
{
    void Require(bool ok)
    {
        if (!ok) { throw std::runtime_error("journal fixture failed"); }
    }

    McpObserveGrant Grant(const std::wstring& scope)
    {
        McpObserveGrant grant;
        if (scope != L"shared")
        {
            grant.Fingerprint.assign(64, L'a');
            grant.Source = L"alpha";
            if (scope == L"target")
            {
                grant.Source = L"ti";
                grant.Target.emplace();
                grant.Target->BootId.assign(32, L'b');
                grant.Target->ProcessId = 73;
                grant.Target->CreateTime = 100;
            }
            Require(ValidMcpObserveGrants({grant}));
        }
        return grant;
    }

    std::wstring Id(unsigned number)
    {
        return std::wstring(31, L'0') + std::to_wstring(number);
    }

    void Print(const std::wstring& text)
    {
        std::cout << mcpjson::WideToUtf8(text) << std::endl;
        Require(std::cout.good());
    }

    // Exercise actual persistence at the entry to each phase. The fixed ticks
    // make the expected records independent of wall-clock scheduling.
    void Record(McpOperationJournal& journal, McpOperationLedger& ledger, McpObserveGrant grant,
        unsigned number, bool denyPublication)
    {
#ifndef KN_PRIOR_ACCESS
        if (!grant.Fingerprint.empty() && number == 7) { grant.Access = McpObserveAccess::Evidence; }
#endif
        const auto id = Id(number);
        const McpEngineRequest request{McpRequestKind::ToolCall, L"timeline.query", L"{\"limit\":\"2\"}", grant};
        const auto identity = journal.Identify(request);
        Require(identity.has_value());
        const uint64_t tick = 10ULL * number;
        const bool admitted = ledger.Begin(id, request.Name, tick, 2, identity, grant.Fingerprint);
        McpOperationSnapshot snapshot;
        if (denyPublication)
        {
            Require(!admitted && !journal.Healthy() && !ledger.Get(id, &snapshot));
            return;
        }
        Require(admitted);
        if (number == 3) { Require(ledger.CancelQueued(id, tick + 1)); }
        else if (number != 6)
        {
            Require(ledger.Start(id, tick + 1));
            if (number != 5)
            {
                McpObserveSettlement charge;
                charge.ExaminedEvents = 2;
                charge.PayloadBytes = 17;
                Require(ledger.Complete(id, number == 2, number == 4, tick + 2, charge));
            }
        }
        Require(journal.Healthy() && ledger.Get(id, &snapshot));
        Print(McpOperationJson(snapshot));
    }

    void Read(const McpOperationJournal& journal, McpObserveGrant grant, unsigned number)
    {
        std::wstring receipt;
        const auto id = Id(number);
#ifndef KN_PRIOR_ACCESS
        if (!grant.Fingerprint.empty())
        {
            auto denied = grant;
            denied.Access = McpObserveAccess::Evidence;
            Require(!journal.Lookup(id, denied, &receipt));
            denied = grant;
            denied.Fingerprint.assign(64, L'c');
            Require(!journal.Lookup(id, denied, &receipt));
            denied = grant;
            if (denied.Target) { ++denied.Target->CreateTime; }
            else { denied.Source = L"beta"; }
            Require(!journal.Lookup(id, denied, &receipt));
            grant.Access = McpObserveAccess::Operations;
            const McpEngineRequest query{McpRequestKind::ToolCall, L"timeline.query", L"{}", grant};
            Require(!journal.Identify(query));
        }
#endif
        Require(receipt.empty() && journal.Lookup(id, grant, &receipt));
        Print(receipt);
    }
}

#ifdef KN_MCP_PUBLICATION_TEST
#include "mcp-journal-publication.inl"
#endif

int wmain(int argc, wchar_t** argv)
{
    try
    {
        Require(argc == 5);
        const std::wstring root = argv[1], transport = argv[2], scope = argv[3], action = argv[4];
        Require(scope == L"source" || scope == L"target" || scope == L"shared");
        Require(transport == L"loopback" || (transport == L"https" && scope != L"shared"));
        std::wstring unlock;
        Require(std::getline(std::wcin, unlock) && unlock.size() == 64);
        const auto grant = Grant(scope);
        const bool scoped = scope != L"shared";
#ifdef KN_PRIOR_ACCESS
        Require(transport == L"loopback" && action == L"seed");
        const bool mode = scoped;
#else
        const auto mode = !scoped ? McpJournalMode::SharedLoopback :
            transport == L"https" ? McpJournalMode::ScopedHttps : McpJournalMode::ScopedLoopback;
#endif
        Require((GetFileAttributesW(root.c_str()) == INVALID_FILE_ATTRIBUTES) == (action == L"seed"));
        McpOperationJournal journal;
        const bool opened = journal.Open(root, unlock, nullptr, mode);
        SecureZeroMemory(unlock.data(), unlock.size() * sizeof(wchar_t));
        if (action == L"reject")
        {
            Require(!opened && !journal.Healthy());
            std::cout << "rejected" << std::endl;
            return 0;
        }
        Require(opened && journal.Healthy());
        McpOperationLedger ledger;
        ledger.Reset([&](const auto& row) { return journal.Persist(row); });
#ifdef KN_MCP_PUBLICATION_TEST
        if (action == L"publish") { return PublishOperation(journal, ledger, grant); }
        if (action == L"extend")
        {
            Record(journal, ledger, grant, 8, false);
            return 0;
        }
        if (action == L"absent" || action == L"extended" || action == L"extended-gap")
        {
            for (unsigned n = 1; n <= 6; ++n) { Read(journal, grant, n); }
            if (action == L"extended") { Read(journal, grant, 7); }
            else
            {
                std::wstring value;
                Require(!journal.Lookup(Id(7), grant, &value) && value.empty());
            }
            if (action != L"absent") { Read(journal, grant, 8); }
            Require(journal.Healthy());
            return 0;
        }
#endif
        if (action == L"seed")
        {
            for (unsigned n = 1; n <= 6; ++n) { Record(journal, ledger, grant, n, false); }
            // The parent waits for this barrier before terminating the old writer.
            std::cout << "held" << std::endl;
            std::wstring ignored;
            std::getline(std::wcin, ignored);
            return 3;
        }
        if (action == L"append" || action == L"deny")
        {
            Record(journal, ledger, grant, 7, action == L"deny");
            if (action == L"deny") { std::cout << "not_admitted" << std::endl; }
            return 0;
        }
        Require(action == L"recover" || action == L"reopen");
        for (unsigned n = 1; n <= (action == L"recover" ? 6u : 7u); ++n) { Read(journal, grant, n); }
        Require(journal.Healthy());
        return 0;
    }
    catch (...)
    {
        std::cerr << "journal fixture failed" << std::endl;
        return 2;
    }
}
