// Synthetic metadata only. Do not resolve symbols or open images from the
// test host. Load the existing bounded caches through their normal validators.
struct SymbolEngineTestAccess
{
    static bool Seed(SymbolEngine& engine, bool later)
    {
        constexpr uint64_t base = 0x400000;
        std::lock_guard<std::recursive_mutex> lock(engine.symbolMutex_);
        if (engine.reviewOnly_) { return false; }
        if (!later)
        {
            if (!engine.Initialize(L"private-symbol-path", nullptr)) { return false; }
            std::lock_guard<std::mutex> modulesLock(engine.modulesMutex_);
            engine.modules_.push_back({base, 4096, L"private-symbol-image", L"fixture.sys"});
        }
        SymbolIndex index;
        index.ImageSha256.assign(64, L'a');
        index.PdbSha256.assign(64, L'b');
        index.ProviderSha256.assign(64, L'c');
        index.PdbGuid.assign(32, L'd');
        index.PdbAge = 1;
        index.ImageSize = 4096;
        index.Machine = IMAGE_FILE_MACHINE_AMD64;
        const std::wstring name = later ? L"ExcludedLaterName" : L"RetainedFixtureName";
        index.Symbols.push_back({0, 5, 0, false, name, name});
        std::string encoded;
        SymbolIndex decoded;
        if (!EncodeSymbolIndex(index, &encoded) || !DecodeSymbolIndex(encoded, &decoded) ||
            !engine.symbolIndexes_->Insert(base, std::move(decoded))) { return false; }
        engine.indexedModules_.insert(base);

        TypeSchemaPackage schema;
        schema.ImageSha256 = index.ImageSha256;
        schema.PdbSha256 = index.PdbSha256;
        schema.PdbGuid = index.PdbGuid;
        schema.PdbAge = index.PdbAge;
        schema.Machine = index.Machine;
        schema.ImageSize = index.ImageSize;
        schema.ProviderSha256 = index.ProviderSha256;
        schema.ProviderVersion = L"fixture";
        schema.TypeName = L"Record";
        schema.TypeBytes = 8;
        schema.ParserIsolated = true;
        schema.Fields.push_back({{L"Value"}, L"unsigned", TypeSchemaExpansion(16, 1),
            16, 7, later ? 4ull : 0ull, 4});
        TypeLayoutInfo layout;
        return engine.typeLayouts_->Insert(base, L"fixture!Record", schema, &layout, nullptr);
    }

    static bool NoAcquisitions(SymbolEngine& view)
    {
        std::lock_guard<std::recursive_mutex> lock(view.symbolMutex_);
        return view.reviewOnly_ && view.symbolPath_.empty() && view.admittedModules_.empty() &&
            view.indexFailures_.empty();
    }
};

static int TestAiSymbolReview(DebuggerState& state, AiPlanState& session, DeviceClient& device, SymbolEngine& symbols,
    const std::function<CommandExecutionResult(const std::wstring&)>& run)
{
    AiCapabilityPlan plan{};
    plan.Source = AiCapabilitySource::Model;
    plan.Steps = {{L"symbol.search", LR"({"mask":"fixture!*"})"}};
    const auto stage = [&]()
    {
        return StageAiToolReview(session, state, device, symbols, plan, L"fixed metadata", false) ==
            AiCapabilityQueryResult::Deferred && session.PendingTools && session.PendingTools->ReviewedSymbols;
    };
    const auto go = [&]() { return L"ai go " + session.PendingTools->Id + L" confirm"; };
    auto empty = symbols.CaptureReview();
    if (!empty || empty->LoadKernelModules(nullptr) || empty->Initialize(L"other", nullptr) ||
        !empty->CopyModules().empty() || !SymbolEngineTestAccess::NoAcquisitions(*empty)) { return 93; }
    if (!SymbolEngineTestAccess::Seed(symbols, false) || !empty->ReviewExpired() || !stage()) { return 94; }
    const auto frozen = session.PendingTools->ReviewedSymbols;
    const auto summary = frozen->ReviewSummary();
    if (summary.find(L"modules=1 indexes=1 layouts=1 sha256=") != 0 ||
        !SymbolEngineTestAccess::Seed(symbols, true) || !symbols.RetainsReview(*frozen)) { return 95; }
    TypeFieldInfo before, after;
    if (!frozen->FindField(L"fixture!Record", L"Value", &before, nullptr) || before.Offset != 0 ||
        !symbols.FindField(L"fixture!Record", L"Value", &after, nullptr) || after.Offset != 4 ||
        before.SchemaPackageSha256.empty() || before.SchemaPackageSha256 == after.SchemaPackageSha256)
        { return 96; }
    std::vector<SymbolMatchInfo> current;
    if (!symbols.EnumerateSymbols(L"fixture!*", 4, &current, nullptr) || current.size() != 1 ||
        current.front().Name != L"ExcludedLaterName") { return 97; }
    const auto pending = run(L"ai show pending");
    if (pending.Output.find(summary) == std::wstring::npos || !session.PendingTools) { return 98; }
    const auto execute = go();
    const auto result = run(execute);
    if (!result.Error.empty() || session.PendingTools ||
        session.LastEvidenceOutput.find(L"RetainedFixtureName") == std::wstring::npos ||
        session.LastEvidenceOutput.find(L"ExcludedLaterName") != std::wstring::npos ||
        run(execute).Error.find(L"no pending") == std::wstring::npos ||
        !SymbolEngineTestAccess::NoAcquisitions(*frozen)) { return 99; }
    const auto prior = session.LastEvidenceOutput;
    if (!stage() || session.PendingTools->ReviewedSymbols->ReviewSummary() == summary) { return 100; }
    const auto expired = go();
    symbols.SetSymbolPath(symbols.SymbolPath());
    const auto refused = run(expired);
    if (!frozen->ReviewExpired() || !frozen->CopyModules().empty() ||
        refused.Error.find(L"reviewed symbol metadata expired") == std::wstring::npos ||
        refused.Output.find(L"tool>") != std::wstring::npos || session.PendingTools ||
        session.LastEvidenceOutput != prior || run(expired).Error.find(L"no pending") == std::wstring::npos)
        { return 101; }

    plan.Steps.push_back({L"timeline.status", L"{}"});
    if (!stage()) { return 102; }
    const auto cold = session.PendingTools->ReviewedSymbols;
    TypeLayoutInfo missing;
    std::wstring error;
    if (cold->GetTypeLayout(L"fixture!Record", &missing, &error) ||
        error != L"type layout was not cached at review") { return 103; }
    const auto miss = run(go());
    if (session.PendingTools || miss.Error.find(L"unavailable modules=1") == std::wstring::npos ||
        miss.Output.find(L"tool>") != std::wstring::npos || session.LastEvidenceOutput != prior ||
        !SymbolEngineTestAccess::NoAcquisitions(*cold)) { return 104; }
    std::wcout << L"[ai.symbol.review] retained=1 changed=1 cold=1 refreshed=1 acquired=0\n";
    return 0;
}
