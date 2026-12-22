// Fixed local plans only. Use exclusively created files in the private test
// directory and check their identities before changing or deleting them.
static int TestAiSnapshotReview(DebuggerState& state, AiPlanState& session, DeviceClient& device, SymbolEngine& symbols,
    const std::function<CommandExecutionResult(const std::wstring&)>& run)
{
    const auto nonce = NewDisclosureId();
    if (nonce.empty()) { return 60; }
    const auto first = L"kn-first-" + nonce + L".json";
    const auto second = L"kn-second-" + nonce + L".json";
    const auto root = std::filesystem::current_path();
    symbol_artifacts::Directories parents;
    if (!parents.Pin(root, false)) { return 61; }
    symbol_artifacts::TemporaryFile one, two;
    const auto write = [&](symbol_artifacts::TemporaryFile& file, const std::wstring& name,
                           const std::wstring& content)
    {
        const auto path = (root / name).wstring();
        if (!file.Owned)
        {
            if (!file.Create(path)) { return false; }
        }
        else
        {
            file.File = CreateFileW(path.c_str(), GENERIC_WRITE | FILE_READ_ATTRIBUTES, 0, nullptr,
                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (file.File == INVALID_HANDLE_VALUE || !file.Same(file.File)) { return false; }
        }
        const auto bytes = mcpjson::WideToUtf8(content);
        DWORD written = 0;
        const bool ok = !bytes.empty() && WriteFile(file.File, bytes.data(), static_cast<DWORD>(bytes.size()),
            &written, nullptr) && written == bytes.size() && SetEndOfFile(file.File);
        file.Close();
        return ok;
    };
    const auto document = [](const wchar_t* label)
    {
        SnapshotDocument doc{};
        doc.Label = label;
        doc.TimestampUtc = L"2026-01-01T00:00:00Z";
        doc.BootId = L"selftest-boot";
        return BuildSnapshotJson(doc);
    };
    const auto original = document(L"reviewed-first");
    const auto current = document(L"reviewed-second");
    const auto firstHash = DisclosureTextSha256(original);
    const auto secondHash = DisclosureTextSha256(current);
    if (firstHash.size() != 64 || secondHash.size() != 64 || firstHash == secondHash) { return 62; }
    AiCapabilityPlan plan{};
    plan.Source = AiCapabilitySource::Model;
    plan.Steps = {
        {L"snapshot.show", L"{\"source\":" + mcpjson::Quote(first) + L"}"},
        {L"timeline.reconcile", L"{\"snapshot\":" + mcpjson::Quote(second) + L"}"},
        {L"snapshot.diff", L"{\"old\":" + mcpjson::Quote(first) + L",\"new\":" + mcpjson::Quote(second) + L"}"}
    };
    const auto prior = session.LastEvidenceOutput;
    const auto stage = [&]()
    {
        return StageAiToolReview(session, state, device, symbols, plan, L"snapshot fixture", false) == AiCapabilityQueryResult::Deferred &&
            session.PendingTools && session.PendingTools->Snapshots.NeedsRead() &&
            session.PendingTools->Snapshots.Files.size() == 2 && session.LastEvidenceOutput == prior;
    };
    const auto go = [&]() { return L"ai go " + session.PendingTools->Id + L" confirm"; };

    // Neither file exists at the initial preview. A malformed second file
    // must prevent the first display, and the spent read ID cannot be retried.
    if (!stage() || !write(one, first, original) || !write(two, second, L"{")) { return 63; }
    const auto invalid = go();
    const auto failed = run(invalid);
    if (failed.Error.find(L"Snapshot review failed") == std::wstring::npos ||
        failed.Output.find(L"tool>") != std::wstring::npos || session.PendingTools ||
        session.LastEvidenceOutput != prior || run(invalid).Error.find(L"no pending") == std::wstring::npos) { return 64; }

    if (!write(two, second, current) || !stage()) { return 65; }
    const auto prepared = run(go());
    if (!prepared.Error.empty() || !session.PendingTools || !session.PendingTools->Snapshots.Prepared ||
        prepared.Output.find(L"tool>") != std::wstring::npos || session.LastEvidenceOutput != prior) { return 66; }
    const auto cancelled = go();
    if (!run(L"ai no").Error.empty() || session.PendingTools || run(cancelled).Error.empty() || !stage()) { return 67; }

    const auto inspect = go();
    const auto sealed = run(inspect);
    if (!sealed.Error.empty() || !session.PendingTools || !session.PendingTools->Snapshots.Prepared ||
        inspect == go() || sealed.Output.find(L"tool>") != std::wstring::npos ||
        sealed.Output.find(firstHash) == std::wstring::npos || sealed.Output.find(secondHash) == std::wstring::npos ||
        session.LastEvidenceOutput != prior || run(inspect).Error.empty() || !session.PendingTools) { return 68; }
    const auto execute = go();
    if (!write(one, first, document(L"excluded-first")) ||
        !write(two, second, document(L"excluded-second"))) { return 69; }
    SnapshotDocument live{};
    if (!ReadSnapshotJsonFile(first, &live, nullptr) || live.Label != L"excluded-first" ||
        !ReadSnapshotJsonFile(second, &live, nullptr) || live.Label != L"excluded-second" ||
        AiSnapshotReview::Read(&session.PendingTools->Snapshots, one.Path, &live, nullptr)) { return 70; }
    const auto replay = run(L"ai show pending");
    if (replay.Output.find(firstHash) == std::wstring::npos || replay.Output.find(secondHash) == std::wstring::npos ||
        replay.Output.find(execute) == std::wstring::npos) { return 71; }
    const auto result = run(execute);
    const auto& output = session.LastEvidenceOutput;
    if (!result.Error.empty() || session.PendingTools || output.find(L"excluded-") != std::wstring::npos ||
        output.find(L"[snapshot] label=reviewed-first") == std::wstring::npos ||
        output.find(L"[timeline.reconcile] snapshot=reviewed-second") == std::wstring::npos ||
        output.find(L"[diff] baseline=reviewed-first current=reviewed-second") == std::wstring::npos ||
        run(execute).Error.find(L"no pending") == std::wstring::npos ||
        run(L"ai show evidence").Output.find(ai_display::Block(output)) == std::wstring::npos) { return 72; }
    std::wcout << L"[ai.snapshot.review] files=2 changed=2 reads=3 invalid=1 cancel=1 baseline=1\n";
    return 0;
}
