// Ordinary DeviceClient lifetime on the inert NUL handle. The only
// successful plan reads an in-memory snapshot, never the test handle.
static int TestAiSessionReview(DebuggerState& state, AiPlanState& session, DeviceClient& device,
    SymbolEngine& symbols, const std::function<CommandExecutionResult(const std::wstring&)>& run)
{
    if (device.IsOpen() || state.HasProcessContext || state.HasKernelProcessContext) { return 105; }
    SnapshotDocument baseline{};
    baseline.Label = L"session-control";
    state.SnapshotBaseline = std::make_shared<const SnapshotDocument>(baseline);
    AiCapabilityPlan plan{};
    plan.Source = AiCapabilitySource::Model;
    plan.Steps = {{L"snapshot.show", L"{}"}};
    const auto stage = [&]()
    {
        return StageAiToolReview(session, state, device, symbols, plan, L"session fixture", false) ==
            AiCapabilityQueryResult::Deferred && session.PendingTools && !session.PendingTools->NeedsFileRead() &&
            session.PendingTools->Session.Available(device, state);
    };
    const auto go = [&]() { return L"ai go " + session.PendingTools->Id + L" confirm"; };
    const auto refused = [&]()
    {
        const auto prior = session.LastEvidenceOutput;
        const auto id = go();
        const auto result = run(id);
        return !session.PendingTools && session.LastEvidenceOutput == prior &&
            result.Error.find(L"reviewed device session or process context expired. No tools ran.") != std::wstring::npos &&
            result.Output.find(L"tool>") == std::wstring::npos &&
            run(id).Error.find(L"no pending") != std::wstring::npos;
    };

    if (!stage() || !device.Open(L"NUL", nullptr) || !refused()) { return 106; }
    if (!stage()) { return 107; }
    const auto& pending = *session.PendingTools;
    if (!device.Open(L"NUL", nullptr) || *pending.Session.Connection == device.ObservationEpoch()) { return 108; }
    // Simulate replacement after the initial gate and before dispatch.
    std::wstring output, diagnostic, error;
    if (ExecuteAiCapabilityPlanWithCapture(plan, state, device, *pending.ReviewedSymbols,
            &output, &diagnostic, &error, nullptr, nullptr, &pending.Snapshots, nullptr, &pending.Session) ||
        error != L"reviewed device session or process context expired" || !output.empty() ||
        !diagnostic.empty() || !refused()) { return 109; }

    if (!stage()) { return 110; }
    const auto& control = *session.PendingTools;
    if (ExecuteAiCapabilityPlanWithCapture(plan, state, device, *control.ReviewedSymbols,
            &output, &diagnostic, &error, nullptr, nullptr, &control.Snapshots) ||
        error != L"missing reviewed device session" || !output.empty() || !diagnostic.empty()) { return 111; }
    const auto accepted = go();
    const auto result = run(accepted);
    if (!result.Error.empty() || session.PendingTools || !device.IsOpen() ||
        session.LastEvidenceOutput.find(L"[snapshot] label=session-control") == std::wstring::npos ||
        run(accepted).Error.find(L"no pending") == std::wstring::npos) { return 112; }
    DWORD closeError = ERROR_SUCCESS;
    if (!stage() || !device.Close(closeError) || closeError || !refused()) { return 113; }

    state.HasProcessContext = true;
    state.ProcessContext = {1, 42, 0xabcde123, 0x34567000, 0x56789000};
    if (!stage()) { return 114; }
    ++state.ProcessContext.Eprocess;
    if (!refused()) { return 115; }
    state.HasKernelProcessContext = true;
    state.KernelProcessContext = {1, KNDBG_SYSTEM_PROCESS_ID, 0xabcdefab, 0x6789a000, 0x789ab000};
    if (!stage()) { return 116; }
    ++state.KernelProcessContext.UserDirectoryTableBase;
    if (!refused()) { return 117; }

    state.HasKernelProcessContext = false;
    const auto selected = AiSessionReview::Capture(device, state);
    const auto original = state.ProcessContext;
    for (unsigned field = 0; field != 6; ++field)
    {
        switch (field)
        {
        case 0: ++state.ProcessContext.Flags; break;
        case 1: ++state.ProcessContext.ProcessId; break;
        case 2: ++state.ProcessContext.Eprocess; break;
        case 3: ++state.ProcessContext.DirectoryTableBase; break;
        case 4: ++state.ProcessContext.UserDirectoryTableBase; break;
        case 5: state.HasProcessContext = false; break;
        }
        if (selected.Matches(state)) { return 118; }
        state.ProcessContext = original;
        state.HasProcessContext = true;
    }
    auto executing = selected;
    state.HasKernelProcessContext = true;
    if (selected.Matches(state) || !executing.AfterStep(state)) { return 119; }
    ++state.KernelProcessContext.DirectoryTableBase;
    if (executing.AfterStep(state)) { return 120; }
    state.HasKernelProcessContext = state.HasProcessContext = false;
    state.KernelProcessContext = state.ProcessContext = {};
    std::wcout << L"[ai.session.review] opened=1 reopened=1 closed=1 changed=2 dispatch=2 accepted=1\n";
    return 0;
}
