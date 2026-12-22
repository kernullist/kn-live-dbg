#include "../user/AiProvider.h"
#include "../user/EvidenceDisclosure.h"
#include "../user/EvidencePrivacy.h"
#include "../user/ImageVerificationRecipe.h"
#include "../user/PendingIrpEvidence.h"
#include "../user/AnalystSnapshot.h"
#include "../user/McpJson.h"
#include <Windows.h>
#include <filesystem>
#include <iostream>
#include <string>

namespace fs = std::filesystem;
static void Print(const std::wstring& value) { std::cout << mcpjson::WideToUtf8(value) << std::endl; }
static std::wstring B(bool value) { return value ? L"true" : L"false"; }
static std::wstring ReadText(const wchar_t* path)
{
    std::wstring text;
    if (!ReadAnalystSnapshot(path, &text, nullptr)) { return L""; }
    return text;
}

// Test only the provider runtime. The caller supplies a disposable config and owned transports.
static int RunPolicyTest(const wchar_t* settings, int count, wchar_t** commands)
{
    AiProviderRuntime ai;
    ai.LoadDotEnvFiles({settings}, nullptr, nullptr);
    for (int i = 0; i < count; ++i)
    {
        const std::wstring action = commands[i];
        std::wstring error;
        bool ok = false;
        // The caller changes its own fixture only after receiving the previous
        // result, then explicitly releases this same provider instance.
        if (action == L"wait-image")
        {
            std::string resume;
            if (!std::getline(std::cin, resume) || resume != "continue") { return 2; }
            continue;
        }
        if (action == L"load") { ok = ai.LoadDotEnvFiles({settings}, nullptr, &error); }
        else if (action == L"save") { ok = ai.SaveToDotEnv(nullptr, &error); }
        else if (action == L"refresh") { ok = ai.RefreshCloudModels(&error); }
        else if (action == L"inspect-url")
        {
            Print(L"{\"status\":" + mcpjson::Quote(ai.StatusText()) + L",\"preview\":" +
                  mcpjson::Quote(ai.PreviewText({})) + L"}");
            continue;
        }
        else if (action == L"send" || action == L"send-long" || action == L"send-invalid")
        {
            AiCompletionRequest request;
            request.Origin = AiRequestOrigin::OperatorText;
            request.Prompt = L"synthetic-operator-only";
            if (action == L"send-long")
            {
                request.Prompt = L"owned input \"start\"\r\n" + std::wstring(256 * 1024, L'\uac00') + L"\nend";
            }
            if (action == L"send-invalid") { request.Prompt.assign(1, static_cast<wchar_t>(0xd800)); }
            AiCompletionResponse response{};
            ok = ai.Complete(request, &response, &error);
        }
        else if (action == L"policy" && i+1 < count) { ok = ai.SetRemotePolicy(commands[++i], &error); }
        else if (action == L"provider" && i+1 < count) { ok = ai.SetProvider(commands[++i], &error); }
        else if (action == L"use" && i+1 < count) { ok = ai.ApplyUse(commands[++i], L"", &error); }
        else if (action == L"catalog") { ok = !ai.ModelsText(L"").empty(); }
        else { return 2; }
        Print(L"{\"ok\":" + B(ok) + L",\"policy\":" + mcpjson::Quote(ai.RemotePolicyName()) +
              L",\"provider\":" + mcpjson::Quote(ai.ProviderName()) + L",\"source\":" + mcpjson::Quote(ai.Settings().RemotePolicySource) +
              L",\"has_key\":" + B(!ai.Settings().ApiKey.empty()) + L",\"health\":" + mcpjson::Quote(ai.HealthText()) +
              L",\"error\":" + mcpjson::Quote(error) + L"}");
    }
    return 0;
}

// Keep the final settings identical so a comparison of the two endpoints
// alone cannot observe the intervening change.
static bool RestoreReviewSettings(AiProviderRuntime& ai, const std::wstring& field)
{
    const auto model = ai.Settings().Model;
    const auto url = ai.Settings().BaseUrl;
    const auto effort = ai.Settings().ReasoningEffort;
    std::wstring error;
    if (field == L"offline" || field == L"local-only")
    {
        if (!ai.SetRemotePolicy(field, &error) || ai.Settings().RemotePolicy == AiRemotePolicy::AllowRemote ||
            !ai.SetRemotePolicy(L"allow-remote", &error)) { return false; }
    }
    else if (field == L"model") { ai.SetModel(L"another-model"); ai.SetModel(model); }
    else if (field == L"url") { ai.SetBaseUrl(L"http://127.0.0.1:1"); ai.SetBaseUrl(url); }
    else if (field == L"effort") { ai.SetReasoningEffort(L"another-effort"); ai.SetReasoningEffort(effort); }
    else if (field == L"provider")
    {
        if (!ai.SetProvider(L"off", &error) || !ai.SetProvider(L"openrouter", &error)) { return false; }
        ai.SetModel(model); ai.SetBaseUrl(url);
    }
    else if (field == L"reload")
    {
        if (!SetEnvironmentVariableW(L"KNLIVEDBG_AI_MODEL", L"another-model")) { return false; }
        ai.ReloadFromEnvironment();
        if (ai.Settings().Model == model || !SetEnvironmentVariableW(L"KNLIVEDBG_AI_MODEL", model.c_str())) { return false; }
        ai.ReloadFromEnvironment();
    }
    else if (field == L"reload-same") { ai.ReloadFromEnvironment(); }
    else if (field == L"refresh")
    {
        if (ai.Settings().ApiKey != L"sk-replace-me" ||
            !SetEnvironmentVariableW(L"KNLIVEDBG_OPENROUTER_API_KEY", L"changed-synthetic-key") ||
            !ai.SetProvider(L"openrouter", &error) || ai.Settings().ApiKey != L"changed-synthetic-key" ||
            !SetEnvironmentVariableW(L"KNLIVEDBG_OPENROUTER_API_KEY", L"sk-replace-me") ||
            !ai.SetProvider(L"openrouter", &error) || ai.Settings().ApiKey != L"sk-replace-me") { return false; }
    }
    else if (field == L"same")
    {
        if (!ai.SetRemotePolicy(L"allow-remote", &error) || !ai.SetProvider(L"openrouter", &error)) { return false; }
        ai.SetModel(model); ai.SetReasoningEffort(effort); ai.SetBaseUrl(url);
    }
    else { return false; }
    return ai.Settings().Provider == AiProviderKind::OpenRouter &&
        ai.Settings().RemotePolicy == AiRemotePolicy::AllowRemote && ai.Settings().Model == model &&
        ai.Settings().BaseUrl == url && ai.Settings().ReasoningEffort == effort;
}

int wmain(int argc, wchar_t** argv)
{
    if (argc < 3) { return 2; }
    const std::wstring action = argv[1];
    // A copy of this test program doubles as the approved CLI image.
    if (action == L"exec" && argc == 3 && std::wstring(argv[2]) == L"-")
    {
        char input[1024]{};
        std::cin.read(input, sizeof(input));
        const std::string request(input, static_cast<size_t>(std::cin.gcount()));
        if (!std::cin.eof() || request.find("## Operator request\n\nsynthetic-operator-only\n") == std::string::npos)
            { return 2; }
        Print(L"owned reply");
        return 0;
    }
    if (action == L"--create-private-settings" && argc == 4)
    {
        const std::wstring mode = argv[3];
        if (mode != L"efs" && mode != L"acl") { return 2; }
        const auto file = CreatePrivateSettingsFile(argv[2], mode == L"efs");
        return file != INVALID_HANDLE_VALUE && CloseHandle(file) ? 0 : 1;
    }
    if (action == L"--policy" && argc >= 4) { return RunPolicyTest(argv[2], argc-3, argv+3); }
    if ((action == L"--prepare" || action == L"--prepare-irp") && (argc == 5 || argc == 6))
    {
        const auto prepare = action == L"--prepare-irp" ? PrepareIrpDisclosure : PrepareImageDisclosure;
        const auto package = prepare(argv[2], argv[3], std::wstring(argv[4]) == L"efs", [&](const wchar_t* phase) {
            if (argc == 6 && std::wstring(argv[5]) == phase)
            {
                Print(L"{\"observed\":" + mcpjson::Quote(phase) + L"}");
                std::string resume; std::getline(std::cin, resume);
            }
        });
        Print(EvidenceDisclosurePackageJson(package)); return package.Status == L"ready" ? 0 : 1;
    }
    if (action == L"--inspect" && argc == 3)
    {
        const auto package = LoadEvidenceDisclosure(argv[2]); Print(EvidenceDisclosurePackageJson(package));
        return package.Status == L"ready" ? 0 : 1;
    }
    if (action == L"--replay" && argc == 3)
    {
        const auto replay = ReplayImageRecipe(argv[2], false, nullptr); Print(ImageRecipeReplayJson(replay));
        return replay.Status == L"replayed" ? 0 : 1;
    }
    if (action == L"--facts" && argc == 3)
    {
        DisclosureFactsIdentity facts;
        const bool valid = ParseDisclosureFacts(ReadText(argv[2]), &facts);
        Print(L"{\"valid\":" + B(valid) + L"}"); return valid ? 0 : 1;
    }
    if (action == L"--replay-irp" && argc == 3)
    {
        const auto replay = ReplayPendingIrpCapture(argv[2]);
        Print(PendingIrpReplayJson(replay)); return replay.Status == L"replayed" ? 0 : 1;
    }
    if (action != L"--ai" || argc != 4) { return 2; }
    const std::wstring mode = argv[3];
    AiProviderRuntime ai;
    AiCompletionRequest request;
    AiCompletionResponse response{};
    std::wstring error;
    if (mode == L"raw" || mode == L"unknown" || mode == L"operator" || mode == L"forged")
    {
        request.System = L"synthetic operator instruction"; request.Prompt = L"synthetic-operator-only";
        if (mode == L"unknown") { request.Origin = static_cast<AiRequestOrigin>(99); }
        if (mode == L"operator") { request.Origin = AiRequestOrigin::OperatorText; }
        if (mode == L"forged") { request.Origin = AiRequestOrigin::ReviewedEvidence; }
        const bool completed = ai.Complete(request, &response, &error);
        Print(L"{\"completed\":" + B(completed) + L",\"error\":" + mcpjson::Quote(error) + L"}"); return 0;
    }
    auto package = LoadEvidenceDisclosure(argv[2]);
    if (mode == L"forged_package") { package.Facts += L" "; }
    AiEvidenceReview review;
    const bool prepared = ai.PrepareEvidenceReview(package, &review, &error);
    if (!prepared)
    {
        Print(L"{\"prepared\":false,\"error\":" + mcpjson::Quote(error) + L"}"); return 0;
    }
    Print(L"{\"prepared\":true,\"id\":" + mcpjson::Quote(review.Id) + L",\"destination\":" + review.Destination +
        L",\"system\":" + mcpjson::Quote(review.System) + L",\"facts\":" + review.Facts + L"}");
    if (mode == L"preview") { return 0; }
    if (mode == L"hold") { std::string resume; std::getline(std::cin, resume); }
    auto copy = review;
    if (mode == L"cancel") { AiProviderRuntime::RevokeEvidenceReview(&review); review = copy; }
    if (mode == L"facts_changed") { review.Facts += L" "; }
    if (mode == L"system_changed") { review.System += L"changed"; }
    if (mode == L"destination_changed") { review.Destination += L" "; }
    if (mode == L"model_before") { ai.SetModel(L"changed-model"); }
    if (mode == L"offline_before") { ai.SetRemotePolicy(L"offline", &error); }
    if (mode == L"key_before")
    {
        SetEnvironmentVariableW(L"KNLIVEDBG_OPENROUTER_API_KEY", L"changed-synthetic-key"); ai.ReloadFromEnvironment();
    }
    if (mode == L"intent_collision")
    {
        if (!SaveObservationJson((fs::path(package.Root) / (L"transfer-" + review.Id + L".knsend")).wstring(), L"{}", nullptr)) { return 4; }
    }
    const auto change = [&](const std::wstring& prefix) {
        return mode.compare(0, prefix.size(), prefix) != 0 || RestoreReviewSettings(ai, mode.substr(prefix.size()));
    };
    if (!change(L"before_restore_")) { return 7; }
    AiProviderRuntime other;
    auto& approver = mode == L"other_before" ? other : ai;
    const bool approved = approver.ApproveEvidenceReview(review, mode == L"wrong_id" ? L"wrong" : review.Id, &request, &error);
    bool completed = false, second = false;
    if (approved)
    {
        if (mode == L"intent_hold")
        {
            Print(L"{\"observed\":\"intent_committed_before_dispatch\",\"id\":" + mcpjson::Quote(review.Id) + L"}");
            std::string resume; std::getline(std::cin, resume);
        }
        if (mode == L"model_after") { ai.SetModel(L"changed-model"); }
        if (mode == L"offline_after") { ai.SetRemotePolicy(L"offline", &error); }
        if (mode == L"key_after")
        {
            SetEnvironmentVariableW(L"KNLIVEDBG_OPENROUTER_API_KEY", L"changed-synthetic-key"); ai.ReloadFromEnvironment();
        }
        if (mode == L"payload_after") { request.Prompt += L"injected-source-text"; }
        if (mode == L"result_collision")
        {
            if (!SaveObservationJson((fs::path(package.Root) / (L"transfer-" + review.Id + L".knsendresult")).wstring(), L"{}", nullptr)) { return 4; }
        }
        if (!change(L"after_restore_")) { return 7; }
        auto& sender = mode == L"other_after" ? other : ai;
        completed = sender.Complete(request, &response, &error);
        AiCompletionResponse repeated{}; std::wstring secondError;
        second = ai.Complete(request, &repeated, &secondError);
        AiCompletionRequest repeatedApproval;
        if (ai.ApproveEvidenceReview(copy, copy.Id, &repeatedApproval, &secondError)) { return 5; }
    }
    Print(L"{\"approved\":" + B(approved) + L",\"completed\":" + B(completed) + L",\"reused\":" + B(second) +
        L",\"outcome\":" + mcpjson::Quote(response.DisclosureOutcome) + L",\"audit\":" + B(response.DisclosureAuditRecorded) +
        L",\"error\":" + mcpjson::Quote(error) + L"}");
    return second ? 6 : 0;
}
