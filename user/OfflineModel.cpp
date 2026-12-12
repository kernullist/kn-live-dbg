#include "OfflineModel.h"
#include "OfflineModelProtocol.h"
#include "EvidenceDisclosure.h"
#include "PendingIrpBinding.h"
#include "ParserWorkerProcess.h"
#include "ReferenceArtifact.h"
#include "RuntimeCapabilities.h"
#include "SymbolArtifactCache.h"
#include <array>
#include <cstdio>
#include <shlobj.h>

namespace
{
    using namespace offline_model;
    static_assert(MaxInputBytes <= ParserWorkerRequest::MaxInputBytes);

    int Fail(const wchar_t* reason, int code = 1)
    {
        // A redirected diagnostic might alias an input that failed admission.
        const auto sink = GetStdHandle(STD_ERROR_HANDLE);
        DWORD mode = 0;
        if (GetConsoleMode(sink, &mode) || (GetFileType(sink) == FILE_TYPE_PIPE && IsLocalFileDevice(sink)))
        { fwprintf(stderr, L"offline inference: %ls\n", reason); }
        return code;
    }

    bool NormalizeDigest(std::wstring& digest)
    {
        if (digest.size() != 64) { return false; }
        for (auto& c : digest)
        {
            if (c >= L'A' && c <= L'F') { c += L'a' - L'A'; }
            if (!(c >= L'0' && c <= L'9') && !(c >= L'a' && c <= L'f')) { return false; }
        }
        return true;
    }

    using ReadLease = std::unique_ptr<void, decltype(&CloseHandle)>;

    ReadLease OpenLocalInput(const std::wstring& name, symbol_artifacts::Directories& parents)
    {
        ReadLease lease(nullptr, CloseHandle);
        std::filesystem::path path;
        if (!symbol_artifacts::LocalRoot(name, &path) || !parents.Pin(path.parent_path(), false)) { return lease; }
        const auto raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr);
        if (raw != INVALID_HANDLE_VALUE) { lease.reset(raw); }
        return lease;
    }

    struct ApprovedArtifact
    {
        symbol_artifacts::Directories Parents;
        SchemaArtifact File;

        bool Open(const std::wstring& name, const std::wstring& digest, uint64_t limit)
        {
            const auto lease = OpenLocalInput(name, Parents);
            return lease && IsResidentLocalReadFile(lease.get()) && File.OpenHandle(lease.get(), limit) && File.Sha256 == digest;
        }
    };

    bool PinLocalProfile(symbol_artifacts::Directories& pins)
    {
        PWSTR value = nullptr;
        if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &value))) { return false; }
        std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> folder(value, CoTaskMemFree);
        return pins.Pin(std::filesystem::path(value), false);
    }

    std::wstring QuoteModelText(const std::wstring& value)
    {
        std::wstring out;
        for (const auto c : mcpjson::Quote(value))
        {
            if ((c >= 0x7f && c <= 0x9f) || c == 0x061c || c == 0x200e || c == 0x200f ||
                (c >= 0x2028 && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069))
            {
                wchar_t escaped[8]{};
                swprintf_s(escaped, L"\\u%04x", static_cast<unsigned>(c));
                out += escaped;
            }
            else { out += c; }
        }
        return out;
    }

    bool ReadOperatorInput(HANDLE input, std::string& prompt)
    {
        DWORD mode = 0;
        if (GetConsoleMode(input, &mode))
        {
            std::array<wchar_t, MaxInputBytes + 2> line{};
            DWORD length = 0;
            if (!ReadConsoleW(input, line.data(), static_cast<DWORD>(line.size()), &length, nullptr) ||
                length == 0 || line[length - 1] != L'\n') { return false; }
            while (length && (line[length - 1] == L'\n' || line[length - 1] == L'\r')) { --length; }
            const std::wstring value(line.data(), length);
            if (mcpjson::SanitizeUtf16(value) != value) { return false; }
            prompt = mcpjson::WideToUtf8(value);
        }
        else if (GetFileType(input) == FILE_TYPE_DISK)
        {
            ReferenceArtifact file;
            if (!file.OpenResidentLocalHandle(input, nullptr, MaxInputBytes)) { return false; }
            prompt.assign(file.Bytes().begin(), file.Bytes().end());
        }
        else
        {
            if (GetFileType(input) != FILE_TYPE_PIPE || !IsLocalFileDevice(input)) { return false; }
            char chunk[2048];
            for (;;)
            {
                DWORD count = 0;
                if (!ReadFile(input, chunk, sizeof(chunk), &count, nullptr))
                {
                    if (GetLastError() != ERROR_BROKEN_PIPE) { return false; }
                    break;
                }
                if (!count) { break; }
                if (prompt.size() + count > MaxInputBytes) { return false; }
                prompt.append(chunk, count);
            }
        }
        return !prompt.empty() && prompt.size() <= MaxInputBytes && prompt.find('\0') == std::string::npos &&
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, prompt.data(), static_cast<int>(prompt.size()), nullptr, 0) > 0;
    }

    bool AcceptLocalOutput(HANDLE input, HANDLE output)
    {
        DWORD mode = 0;
        if (GetConsoleMode(output, &mode)) { return true; }
        if (GetFileType(output) == FILE_TYPE_PIPE) { return IsLocalFileDevice(output); }
        return GetFileType(output) == FILE_TYPE_DISK && IsLocalFileDevice(output) &&
            (GetFileType(input) != FILE_TYPE_DISK || DistinctLocalFileHandles(input, output));
    }

    std::wstring VolumePath(HANDLE file)
    {
        std::wstring path(32768, L'\0');
        const DWORD length = GetFinalPathNameByHandleW(file, path.data(), static_cast<DWORD>(path.size()), VOLUME_NAME_GUID);
        if (!length || length >= path.size()) { return {}; }
        path.resize(length);
        return path;
    }

    bool AcceptEvidenceOutput(HANDLE output, const std::wstring& root)
    {
        if (GetFileType(output) != FILE_TYPE_DISK) { return true; } // Already qualified by AcceptLocalOutput.
        BY_HANDLE_FILE_INFORMATION info{};
        constexpr DWORD excluded = FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS |
            FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
        if (!GetFileInformationByHandle(output, &info) || info.nNumberOfLinks != 1 || info.nFileSizeHigh || info.nFileSizeLow ||
            (info.dwFileAttributes & excluded))
            { return false; }
        const auto directory = CreateFileW((L"\\\\?\\" + root).c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr);
        if (directory == INVALID_HANDLE_VALUE) { return false; }
        std::unique_ptr<void, decltype(&CloseHandle)> lease(directory, CloseHandle);
        auto prefix = VolumePath(directory);
        const auto sink = VolumePath(output);
        if (prefix.empty() || sink.empty() || sink.find(L':') != std::wstring::npos) { return false; }
        prefix += L'\\';
        if (sink.size() < prefix.size()) { return true; }
        const int length = static_cast<int>(prefix.size());
        const int order = CompareStringOrdinal(prefix.data(), length, sink.data(), length, TRUE);
        return order == CSTR_LESS_THAN || order == CSTR_GREATER_THAN;
    }

    int OpenDisclosure(const std::wstring& name, EvidenceDisclosurePackage& package)
    {
        std::filesystem::path localRoot;
        if (!symbol_artifacts::LocalRoot(name, &localRoot)) { return Fail(L"expected a fixed local evidence package"); }
        package = LoadEvidenceDisclosure(localRoot.wstring(), true);
        if (package.Status != L"ready" || !package.Lease)
            { return Fail(L"expected a resident, private and manifest-bound disclosure package"); }
        return 0;
    }

    int RunInvestigation(const std::wstring& root, bool check, const std::wstring* proposalFile = nullptr)
    {
        symbol_artifacts::Directories parents;
        ReadLease source(nullptr, CloseHandle);
        if (proposalFile)
        {
            source = OpenLocalInput(*proposalFile, parents);
            if (!source || !IsResidentLocalReadFile(source.get())) { return Fail(L"expected a resident local proposal file", 2); }
        }
        const auto input = source ? source.get() : GetStdHandle(STD_INPUT_HANDLE);
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!AcceptLocalOutput(input, output)) { return Fail(L"output must be local and distinct from inputs"); }
        std::wstring proposal;
        if (check)
        {
            std::string bytes;
            if (!ReadOperatorInput(input, bytes)) { return Fail(L"expected a 1 to 8192 byte UTF-8 proposal", 2); }
            proposal = mcpjson::Utf8ToWide(bytes);
        }
        EvidenceDisclosurePackage package;
        if (const auto error = OpenDisclosure(root, package)) { return error; }
        bool verified = false;
        const auto report = InvestigateDisclosure(package, check ? &proposal : nullptr, &verified);
        if (report.empty()) { return Fail(L"invalid disclosure investigation or mismatched claim proposal", 2); }
        if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"select an empty output file outside the evidence package"); }
        if (!WriteCapabilityJson(report)) { return 3; }
        return check && !verified ? 1 : 0;
    }

    struct FollowupFile
    {
        symbol_artifacts::Directories Parents;
        SchemaArtifact File;

        bool Open(const std::wstring& name, size_t limit)
        {
            const auto lease = OpenLocalInput(name, Parents);
            return lease && IsResidentLocalReadFile(lease.get()) &&
                File.OpenHandle(lease.get(), limit, approved_file::Access::Duplicate);
        }

        bool Intact() { return IsResidentLocalReadFile(File.Handle()) && File.Unchanged(); }
    };

    bool ReadFollowupText(const std::wstring& name, std::wstring& text)
    {
        symbol_artifacts::Directories parents;
        const auto lease = OpenLocalInput(name, parents);
        std::string bytes;
        if (!lease || !IsResidentLocalReadFile(lease.get()) || !ReadOperatorInput(lease.get(), bytes)) { return false; }
        text = mcpjson::Utf8ToWide(bytes);
        return !text.empty() && mcpjson::WideToUtf8(text) == bytes;
    }

    int RunIrpFollowup(const std::vector<std::wstring>& args)
    {
        const bool preview = args.size() >= 3 && _wcsicmp(args[2].c_str(), L"preview") == 0;
        const bool run = args.size() >= 3 && _wcsicmp(args[2].c_str(), L"run") == 0;
        const bool verify = args.size() >= 3 && _wcsicmp(args[2].c_str(), L"verify") == 0;
        const size_t required = preview ? 6 : run ? 7 : 8;
        const bool proposed = args.size() == required + 2 && _wcsicmp(args[required].c_str(), L"/proposal") == 0;
        if ((!preview && !run && !verify) || (args.size() != required && !proposed))
            { return Fail(L"usage: ai follow-irp preview|run|verify <package> <publication.knirp> <reference.knblob|none> [<review-sha256> [<receipt.json>]] [/proposal <file>]", 2); }
        std::wstring approval, proposal, receipt;
        if (!preview)
        {
            approval = args[6];
            if (!NormalizeDigest(approval)) { return Fail(L"expected the follow-up review SHA-256", 2); }
        }
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        EvidenceDisclosurePackage package;
        if (!AcceptLocalOutput(GetStdHandle(STD_INPUT_HANDLE), output)) { return Fail(L"expected local output"); }
        if (const auto error = OpenDisclosure(args[3], package)) { return error; }
        if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"expected empty output outside the package"); }
        if (proposed && !ReadFollowupText(args.back(), proposal)) { return Fail(L"invalid local proposal", 2); }
        if (verify)
        {
            if (!ReadFollowupText(args[7], receipt)) { return Fail(L"invalid local receipt", 2); }
            // Accept the line ending written by the native CLI or a Windows text pipe.
            if (receipt.back() == L'\n')
            {
                receipt.pop_back();
                if (!receipt.empty() && receipt.back() == L'\r') { receipt.pop_back(); }
            }
        }
        FollowupFile publication, reference;
        const bool hasReference = _wcsicmp(args[5].c_str(), L"none") != 0;
        if (!publication.Open(args[4], PendingIrpEvidenceMaximumBytes) ||
            (hasReference && !reference.Open(args[5], ReferenceArtifactMaxBytes)))
            { return Fail(L"expected bounded resident publication and reference inputs"); }
        auto record = FollowIrpDisclosure(package, proposed ? &proposal : nullptr, publication.File,
            hasReference ? &reference.File : nullptr, preview ? nullptr : &approval);
        if (record.empty() || !publication.Intact() || (hasReference && !reference.Intact()))
            { return Fail(L"no matching IRP follow-up or original report could not be reproduced"); }
        if (verify)
        {
            if (receipt != record) { return Fail(L"receipt does not match the approved replay"); }
            const auto hash = DisclosureTextSha256(record);
            if (hash.empty()) { return Fail(L"receipt digest unavailable"); }
            record = L"{\"schema\":\"kn.irp_followup_verification.v1\",\"verified\":true,\"review_sha256\":" +
                mcpjson::Quote(approval) + L",\"receipt_sha256\":" + mcpjson::Quote(hash) + L"}";
        }
        if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"expected empty output outside the package"); }
        return WriteCapabilityJson(record) ? 0 : 3;
    }
}

int RunConsoleClaimCommand(const std::vector<std::wstring>& args)
{
    if (args.size() >= 2 && _wcsicmp(args[1].c_str(), L"follow-irp") == 0) { return RunIrpFollowup(args); }
    if (args.size() == 3 && _wcsicmp(args[1].c_str(), L"investigate") == 0)
        { return RunInvestigation(args[2], false); }
    if (args.size() == 4 && _wcsicmp(args[1].c_str(), L"check-claims") == 0)
        { return RunInvestigation(args[2], true, &args[3]); }
    return Fail(L"usage: ai investigate <private-package> or ai check-claims <private-package> <proposal.json>", 2);
}

int RunOfflineModelCommand(const std::vector<std::wstring>& args)
{
    using namespace offline_model;
    if (args.size() >= 2 && _wcsicmp(args[1].c_str(), L"follow-irp") == 0) { return RunIrpFollowup(args); }
    if (args.size() == 3 && _wcsicmp(args[1].c_str(), L"investigate") == 0) { return RunInvestigation(args[2], false); }
    if (args.size() == 3 && _wcsicmp(args[1].c_str(), L"check-claims") == 0) { return RunInvestigation(args[2], true); }
    const bool infer = args.size() == 5 && _wcsicmp(args[1].c_str(), L"infer") == 0;
    const bool preview = args.size() == 6 && _wcsicmp(args[1].c_str(), L"preview") == 0;
    const bool explain = args.size() == 7 && _wcsicmp(args[1].c_str(), L"explain") == 0;
    if (!infer && !preview && !explain)
    { return Fail(L"usage: --offline ai investigate|check-claims <private-package> or infer|preview|explain <model.gguf> <model-sha256> <worker-sha256> [<private-package> [<review-sha256>]]", 2); }
    std::wstring modelHash = args[3], workerHash = args[4];
    if (!NormalizeDigest(modelHash) || !NormalizeDigest(workerHash)) { return Fail(L"expected two SHA-256 digests", 2); }
    std::wstring confirmation = explain ? args[6] : L"";
    if (explain && !NormalizeDigest(confirmation)) { return Fail(L"expected a review SHA-256", 2); }
    ApprovedArtifact model, worker;
    wchar_t controller[32768]{};
    const DWORD length = GetModuleFileNameW(nullptr, controller, static_cast<DWORD>(std::size(controller)));
    if (!length || length >= std::size(controller) ||
        !worker.Open(std::filesystem::path(controller).replace_filename(L"KnOfflineModel.exe").wstring(), workerHash, 64ull * 1024 * 1024))
    { return Fail(L"worker unavailable or SHA-256 mismatch"); }
    if (!model.Open(args[2], modelHash, 512ull * 1024 * 1024)) { return Fail(L"model unavailable or SHA-256 mismatch"); }
    symbol_artifacts::Directories profile;
    if (!preview && !PinLocalProfile(profile)) { return Fail(L"worker profile must reside on a fixed local volume"); }
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!AcceptLocalOutput(input, output) || (GetFileType(output) == FILE_TYPE_DISK &&
        (!DistinctLocalFileHandles(model.File.Handle(), output) || !DistinctLocalFileHandles(worker.File.Handle(), output))))
        { return Fail(L"output must be local and distinct from inputs"); }
    std::string prompt;
    EvidenceDisclosurePackage package;
    std::wstring reviewHash;
    if (infer)
    {
        if (!ReadOperatorInput(input, prompt)) { return Fail(L"expected 1 to 8192 bytes of local UTF-8 input", 2); }
    }
    else
    {
        if (const auto error = OpenDisclosure(args[5], package)) { return error; }
        DisclosureFactsIdentity identity;
        if (!ParseDisclosureFacts(package.Facts, &identity))
            { return Fail(L"expected a resident, private and manifest-bound disclosure package"); }
        if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"select an empty output file outside the evidence package"); }
        const std::wstring inputText = std::wstring(DisclosureExplanationInstructions(identity.Family)) + L"\n\n" + package.Facts;
        prompt = mcpjson::WideToUtf8(inputText);
        if (prompt.empty() || prompt.size() > MaxInputBytes) { return Fail(L"evidence exceeds the worker input limit"); }
        const auto reviewed = L"{\"schema\":\"kn.offline_evidence_request.v1\",\"worker_sha256\":" + mcpjson::Quote(workerHash) +
            L",\"model_sha256\":" + mcpjson::Quote(modelHash) + L",\"manifest_sha256\":" + mcpjson::Quote(package.ManifestSha256) +
            L",\"facts_sha256\":" + mcpjson::Quote(package.FactsSha256) + L",\"prompt\":" + mcpjson::Quote(inputText) + L"}";
        reviewHash = DisclosureTextSha256(reviewed);
        if (reviewHash.empty()) { return Fail(L"could not bind evidence review"); }
        if (preview)
        {
            return WriteCapabilityJson(L"{\"schema\":\"kn.offline_evidence_review.v1\",\"review_sha256\":" +
                mcpjson::Quote(reviewHash) + L",\"request\":" + reviewed + L"}") ? 0 : 3;
        }
        if (confirmation != reviewHash) { return Fail(L"review SHA-256 does not match this evidence request"); }
    }
    ParserWorkerRequest request;
    request.Executable = worker.File.Path;
    request.ExpectedExecutableSha256 = workerHash;
    request.Arguments = {L"--infer-v1"};
    request.ReadOnlyFiles = {model.File.Handle()};
    request.StandardInput = prompt;
    request.OutputLimit = sizeof(Reply) + MaxTextBytes;
    const auto result = RunParserWorker(request);
    SecureZeroMemory(prompt.data(), prompt.size());
    if (!result.SandboxVerified || result.Status != L"exited") { return Fail(result.Status.c_str()); }
    Reply reply;
    if (result.Output.size() < sizeof(reply)) { return Fail(L"incomplete worker reply"); }
    std::memcpy(&reply, result.Output.data(), sizeof(reply));
    if (reply.Magic != Reply{}.Magic || reply.PromptTokens == 0 || reply.PromptTokens > MaxContextTokens - MaxGeneratedTokens ||
        reply.GeneratedTokens > MaxGeneratedTokens || reply.ReachedTokenLimit != (reply.GeneratedTokens == MaxGeneratedTokens ? 1u : 0u) ||
        reply.TextBytes != result.Output.size() - sizeof(reply) || (reply.GeneratedTokens == 0 && reply.TextBytes != 0))
    { return Fail(L"invalid worker reply"); }
    const auto bytes = result.Output.substr(sizeof(reply));
    const auto text = mcpjson::Utf8ToWide(bytes);
    if (mcpjson::WideToUtf8(text) != bytes) { return Fail(L"invalid UTF-8 from worker"); }
    const auto json = L"{\"schema\":\"kn.offline_inference.v1\",\"worker_sha256\":" + mcpjson::Quote(workerHash) +
        L",\"model_sha256\":" + mcpjson::Quote(modelHash) + L",\"prompt_tokens\":" + std::to_wstring(reply.PromptTokens) +
        L",\"generated_tokens\":" + std::to_wstring(reply.GeneratedTokens) + L",\"stop\":\"" +
        (reply.ReachedTokenLimit ? L"token_limit" : L"end_of_generation") + L"\",\"text\":" + QuoteModelText(text) + L"}";
    if (infer) { return WriteCapabilityJson(json) ? 0 : 3; }
    // Another writer can change the caller's output file while the worker is running.
    if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"select an empty output file outside the evidence package"); }
    return WriteCapabilityJson(L"{\"schema\":\"kn.offline_evidence_explanation.v1\",\"review_sha256\":" + mcpjson::Quote(reviewHash) +
        L",\"manifest_sha256\":" + mcpjson::Quote(package.ManifestSha256) + L",\"facts_sha256\":" + mcpjson::Quote(package.FactsSha256) +
        L",\"facts\":" + package.Facts + L",\"model_claims_verified\":false,\"inference\":" + json + L"}") ? 0 : 3;
}
