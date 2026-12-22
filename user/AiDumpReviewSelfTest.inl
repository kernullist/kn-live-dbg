// Force a mismatch between a range read and one approved block, without
// racing the filesystem or changing the caller's file.
struct ReviewedDumpInputTestAccess
{
    static bool RejectMismatchedBlock(ReviewedDumpInput& input)
    {
        if (input.Blocks.size() != 2 || input.Cached != 0) { return false; }
        input.Blocks[1][0] ^= 1;
        std::vector<uint8_t> bytes;
        return !input.Read(1024 * 1024 - 1, 2, bytes) && bytes.empty() && !input.Intact() &&
            !input.Read(0, 1, bytes);
    }
};

// The loopback provider may only propose a missing input for cancellation.
// Every confirmed pathname below is generated here, never taken from a reply.
static int TestAiDumpReview(DebuggerState& state, AiPlanState& session, DeviceClient& device, SymbolEngine& symbols,
    const std::function<CommandExecutionResult(const std::wstring&)>& run)
{
    const auto nonce = NewDisclosureId();
    if (nonce.empty()) { return 74; }
    const auto root = std::filesystem::current_path();
    const auto name = L"kn-reviewed-" + nonce + L".dmp";
    const auto path = (root / name).wstring();
    symbol_artifacts::Directories parents;
    symbol_artifacts::TemporaryFile fixture;
    if (!parents.Pin(root, false)) { return 75; }
    constexpr size_t boundary = 1024 * 1024;
    std::vector<uint8_t> data(boundary + 17);
    std::memcpy(data.data(), "PAGEDU64", 8);
    data[boundary - 1] = 3;
    data[boundary] = 7;
    const auto originalHash = ContentHash::Bytes(data);
    const auto write = [&]()
    {
        if (!fixture.Owned)
        {
            if (!fixture.Create(path)) { return false; }
        }
        else
        {
            fixture.File = CreateFileW(path.c_str(), GENERIC_WRITE | FILE_READ_ATTRIBUTES, 0, nullptr,
                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (fixture.File == INVALID_HANDLE_VALUE || !fixture.Same(fixture.File)) { return false; }
        }
        DWORD written = 0;
        const bool ok = WriteFile(fixture.File, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
            written == data.size() && SetEndOfFile(fixture.File);
        fixture.Close();
        return ok;
    };
    const auto snapshotName = L"kn-reviewed-" + nonce + L".json";
    symbol_artifacts::TemporaryFile snapshot;
    SnapshotDocument document{};
    document.Label = L"must-not-run";
    document.TimestampUtc = L"2026-01-01T00:00:00Z";
    document.BootId = L"selftest-boot";
    const auto json = mcpjson::WideToUtf8(BuildSnapshotJson(document));
    DWORD written = 0;
    if (!snapshot.Create((root / snapshotName).wstring()) ||
        !WriteFile(snapshot.File, json.data(), static_cast<DWORD>(json.size()), &written, nullptr) ||
        written != json.size()) { return 87; }
    snapshot.Close();
    const auto prior = session.LastEvidenceOutput;
    const auto priorDump = session.LastDumpPath;
    AiCapabilityPlan plan{};
    plan.Source = AiCapabilitySource::Model;
    const AiCapabilityStep dump{L"dump.analyze", L"{\"file\":" + mcpjson::Quote(name) + L"}"};
    const AiCapabilityStep status{L"timeline.status", L"{}"};
    plan.Steps = {{L"snapshot.show", L"{\"path\":" + mcpjson::Quote(snapshotName) + L"}"}, dump};
    const auto stage = [&]()
    {
        return StageAiToolReview(session, state, device, symbols, plan, L"fixed dump input", false) == AiCapabilityQueryResult::Deferred &&
            session.PendingTools && session.PendingTools->NeedsFileRead() && session.PendingTools->Dumps.size() == 1 &&
            session.PendingTools->Dumps.count(name) && session.PendingTools->Dumps.at(name).AbsolutePath == path && session.LastEvidenceOutput == prior;
    };
    const auto go = [&]() { return L"ai go " + session.PendingTools->Id + L" confirm"; };
    if (originalHash.size() != 64 || !stage()) { return 76; }
    const auto missing = go();
    if (run(missing).Error.find(L"File review failed") == std::wstring::npos ||
        session.PendingTools || !write() || run(missing).Error.empty() || !stage()) { return 77; }
    const auto first = go();
    const auto preview = run(first);
    if (!preview.Error.empty() || !session.PendingTools || session.PendingTools->NeedsFileRead() ||
        !session.PendingTools->Snapshots.Prepared || go() == first ||
        preview.Output.find(originalHash) == std::wstring::npos ||
        preview.Output.find(L"tool>") != std::wstring::npos || run(first).Error.empty() ||
        !session.PendingTools || session.LastEvidenceOutput != prior) { return 78; }
    const auto execute = go();
    const auto receipt = session.PendingTools->Dumps.at(name);
    {
        ReviewedDumpInput input;
        std::vector<uint8_t> bytes;
        auto wrong = receipt;
        wrong.Identity.FileId.Identifier[0] ^= 1;
        ReviewedDumpInput other, expiredInput;
        if (other.Acquire(wrong, GetTickCount64()) || other.Intact() ||
            expiredInput.Acquire(receipt, GetTickCount64() - 30000) || expiredInput.Intact() ||
            !input.Acquire(receipt, GetTickCount64()) || !input.Read(boundary - 1, 2, bytes) ||
            bytes != std::vector<uint8_t>({3, 7}) || !input.Read(0, 8, bytes) || bytes.size() != 8 ||
            !std::equal(bytes.begin(), bytes.end(), data.begin()) ||
            input.Read(UINT64_MAX, 2, bytes) || input.Read(data.size() - 1, 2, bytes) ||
            !ReviewedDumpInputTestAccess::RejectMismatchedBlock(input)) { return 79; }
    }
    // Same name and size, different last byte outside the analyzer's header.
    data.back() = 1;
    if (!write()) { return 80; }
    const auto expired = run(execute);
    if (expired.Error.find(L"Reviewed dump changed") == std::wstring::npos ||
        expired.Output.find(L"tool>") != std::wstring::npos || expired.Output.find(L"must-not-run") != std::wstring::npos ||
        session.PendingTools ||
        session.LastEvidenceOutput != prior || run(execute).Error.empty()) { return 81; }

    // A readable but malformed file gets a digest, never a successful tool result.
    plan.Steps = {dump, status};
    data[0] = 0;
    if (!write() || !stage() || !run(go()).Error.empty() || !session.PendingTools) { return 82; }
    const auto invalid = run(go());
    if (invalid.Error.find(L"dump analysis failed") == std::wstring::npos || session.PendingTools ||
        invalid.Output.find(L"tool> !timeline status") != std::wstring::npos ||
        session.LastEvidenceOutput != prior) { return 83; }

    data[0] = 'P';
    data.back() = 0;
    plan.Steps = {{L"dump.analyze", L"{\"path\":" + mcpjson::Quote(name) + L"}"}};
    if (!write() || !stage() || !run(go()).Error.empty() || !session.PendingTools) { return 84; }
    const auto cancel = go();
    if (!run(L"ai no").Error.empty() || session.PendingTools || run(cancel).Error.empty() ||
        !stage() || !run(go()).Error.empty() || !session.PendingTools) { return 85; }
    const auto finalId = go();
    const auto pending = run(L"ai show pending");
    if (pending.Output.find(originalHash) == std::wstring::npos ||
        pending.Output.find(finalId) == std::wstring::npos) { return 86; }
    const auto result = run(finalId);
    // No symbols are loaded in this fixture. The ordinary analyzer reports
    // that fact on stderr even when the header was successfully parsed.
    const auto fallback = L"| " + ai_display::Diagnostic(
        L"dump-analyze warning: _KLDR_DATA_TABLE_ENTRY.DllBase used fallback offset 0x30\n");
    if (!result.Error.empty() && TrimWhitespace(result.Error) != fallback) { return 88; }
    if (result.Output.find(L"AI tool plan completed locally.") == std::wstring::npos ||
        session.PendingTools || session.LastDumpPath != priorDump ||
        session.LastEvidenceOutput.find(L"[dump-analyze] sig=PAGE/DU64") == std::wstring::npos) { return 89; }
    if (run(finalId).Error.find(L"no pending") == std::wstring::npos || !write()) { return 90; }
    std::wcout << L"[ai.dump.review] missing=1 changed=1 malformed=1 cancelled=1 executed=1 block=1\n";
    const auto saved = session.LastEvidenceOutput;
    if (StageAiToolReview(session, state, device, symbols, plan, L"dump symbols", false) != AiCapabilityQueryResult::Deferred ||
        !session.PendingTools) { return 91; }
    const auto firstView = session.PendingTools->ReviewedSymbols;
    if (!run(go()).Error.empty() || !session.PendingTools ||
        session.PendingTools->ReviewedSymbols != firstView || session.PendingTools->NeedsFileRead()) { return 91; }
    const auto stale = go();
    symbols.SetSymbolPath(symbols.SymbolPath());
    const auto denied = run(stale);
    if (denied.Error.find(L"reviewed symbol metadata expired") == std::wstring::npos ||
        denied.Output.find(L"[dump-analyze]") != std::wstring::npos || session.PendingTools ||
        session.LastEvidenceOutput != saved || run(stale).Error.find(L"no pending") == std::wstring::npos)
        { return 92; }
    std::wcout << L"[ai.symbol.review] dump_refresh=1\n";
    if (StageAiToolReview(session, state, device, symbols, plan, L"dump session", false) != AiCapabilityQueryResult::Deferred ||
        !session.PendingTools) { return 121; }
    const auto closed = session.PendingTools->Session.Connection;
    if (!closed || *closed || !run(go()).Error.empty() || !session.PendingTools ||
        session.PendingTools->Session.Connection != closed || session.PendingTools->NeedsFileRead()) { return 122; }
    const auto expiredSession = go();
    if (device.Open(L"", nullptr) || device.IsOpen()) { return 123; }
    const auto stopped = run(expiredSession);
    if (stopped.Error.find(L"reviewed device session or process context expired") == std::wstring::npos ||
        stopped.Output.find(L"tool>") != std::wstring::npos || session.PendingTools ||
        session.LastEvidenceOutput != saved || run(expiredSession).Error.find(L"no pending") == std::wstring::npos)
        { return 124; }
    std::wcout << L"[ai.session.review] dump_reopen_failed=1\n";
    return 0;
}
