#include "OfflineModel.h"
#include "OfflineModelProtocol.h"
#include "OfflineClaimReceipt.h"
#include "EvidenceDisclosure.h"
#include "PendingIrpBinding.h"
#include "ParserWorkerProcess.h"
#include "ReferenceArtifact.h"
#include "RuntimeCapabilities.h"
#include "DisclosureInput.h"
#include "ContentHash.h"
#include <array>
#include <cstdio>
#include <shlobj.h>

namespace
{
    using namespace offline_model;
    using namespace disclosure_input;
    static_assert(MaxInputBytes <= ParserWorkerRequest::MaxInputBytes);

    int Fail(const wchar_t* reason, int code = 1)
    {
        // A redirected diagnostic might alias an input that failed admission.
        if (IsLocalConsoleOrPipe(GetStdHandle(STD_ERROR_HANDLE)))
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

    bool ReadOperatorInput(HANDLE input, std::string& prompt, bool timedPipe = false)
    {
        if (!IsLocalFileDevice(input)) { return false; }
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
            if (GetFileType(input) != FILE_TYPE_PIPE) { return false; }
            char chunk[2048];
            const auto started = GetTickCount64();
            for (;;)
            {
                DWORD count = 0;
                if (timedPipe)
                {
                    if (GetTickCount64() - started >= 5000) { return false; }
                    DWORD available = 0;
                    if (!PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr))
                    {
                        if (GetLastError() == ERROR_BROKEN_PIPE) { break; }
                        return false;
                    }
                    if (!available) { Sleep(5); continue; }
                }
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

    std::wstring VolumePath(HANDLE file)
    {
        std::wstring path(32768, L'\0');
        const DWORD length = GetFinalPathNameByHandleW(file, path.data(), static_cast<DWORD>(path.size()), VOLUME_NAME_GUID);
        if (!length || length >= path.size()) { return {}; }
        path.resize(length);
        return path;
    }

    bool AcceptInferenceOutput(HANDLE output)
    {
        if (!IsLocalReportOutput(output, nullptr)) { return false; }
        if (GetFileType(output) != FILE_TYPE_DISK) { return true; }
        BY_HANDLE_FILE_INFORMATION info{};
        LARGE_INTEGER zero{}, offset{};
        return GetFileInformationByHandle(output, &info) &&
            info.nNumberOfLinks == 1 && !info.nFileSizeHigh && !info.nFileSizeLow &&
            SetFilePointerEx(output, zero, &offset, FILE_CURRENT) && offset.QuadPart == 0;
    }

    bool AcceptEvidenceOutput(HANDLE output, const std::wstring& root)
    {
        if (!AcceptInferenceOutput(output)) { return false; }
        if (GetFileType(output) != FILE_TYPE_DISK) { return true; }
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
        if (!IsLocalReportOutput(output, input)) { return Fail(L"output must be local and distinct from inputs"); }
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

    bool ReadFollowupText(const std::wstring& name, std::wstring& text)
    {
        symbol_artifacts::Directories parents;
        const auto lease = OpenLocalInput(name, parents);
        std::string bytes;
        if (!lease || !IsResidentLocalReadFile(lease.get()) || !ReadOperatorInput(lease.get(), bytes)) { return false; }
        text = mcpjson::Utf8ToWide(bytes);
        return !text.empty() && mcpjson::WideToUtf8(text) == bytes;
    }

    int RunFollowup(const std::vector<std::wstring>& args, bool image)
    {
        const bool preview = args.size() >= 3 && _wcsicmp(args[2].c_str(), L"preview") == 0;
        const bool run = args.size() >= 3 && _wcsicmp(args[2].c_str(), L"run") == 0;
        const bool verify = args.size() >= 3 && _wcsicmp(args[2].c_str(), L"verify") == 0;
        const bool resolve = args.size() >= 3 && _wcsicmp(args[2].c_str(), L"resolve") == 0;
        const size_t approvalIndex = image ? 7 : 6;
        const size_t required = approvalIndex + (preview ? 0 : run ? 1 : 2);
        const bool proposed = args.size() >= required + 2 && _wcsicmp(args[required].c_str(), L"/proposal") == 0;
        const size_t next = required + (proposed ? 2 : 0);
        const bool checking = resolve && args.size() == next + 2 && _wcsicmp(args[next].c_str(), L"/check-claims") == 0;
        if ((!preview && !run && !verify && !resolve) || (args.size() != next && !checking))
            { return Fail(image ?
                L"usage: ai follow-image preview|run|verify|resolve <package> <original.knsweep> <restored.knsweep> <artifact-root> [<review-sha256> [<receipt.json>]] [/proposal <file>] [/check-claims <file> (resolve only)]" :
                L"usage: ai follow-irp preview|run|verify|resolve <package> <publication.knirp> <reference.knblob|none> [<review-sha256> [<receipt.json>]] [/proposal <file>] [/check-claims <file> (resolve only)]", 2); }
        std::wstring approval, proposal, receipt;
        if (!preview)
        {
            approval = args[approvalIndex];
            if (!NormalizeDigest(approval)) { return Fail(L"expected the follow-up review SHA-256", 2); }
        }
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        EvidenceDisclosurePackage package;
        if (!IsLocalReportOutput(output, GetStdHandle(STD_INPUT_HANDLE))) { return Fail(L"expected local output"); }
        if (const auto error = OpenDisclosure(args[3], package)) { return error; }
        if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"expected empty output outside the package"); }
        if (proposed && !ReadFollowupText(args[required + 1], proposal)) { return Fail(L"invalid local proposal", 2); }
        if (verify || resolve)
        {
            if (!ReadFollowupText(args[approvalIndex + 1], receipt)) { return Fail(L"invalid local receipt", 2); }
            // Accept the line ending written by the native CLI or a Windows text pipe.
            if (receipt.back() == L'\n')
            {
                receipt.pop_back();
                if (!receipt.empty() && receipt.back() == L'\r') { receipt.pop_back(); }
            }
        }
        std::wstring record;
        bool allVerified = false;
        DisclosureFollowup followup;
        auto* updates = resolve ? &followup : nullptr;
        FollowupFile publication, reference;
        const auto* selection = proposed ? &proposal : nullptr;
        const auto* approved = preview ? nullptr : &approval;
        if (image)
        {
            record = FollowImageDisclosure(package, selection, args[4], args[5], args[6], approved, updates);
            if (record.empty()) { return Fail(L"no matching image follow-up or sweep evidence could not be reproduced"); }
        }
        else
        {
            const bool hasReference = _wcsicmp(args[5].c_str(), L"none") != 0;
            if (!publication.Open(args[4], PendingIrpEvidenceMaximumBytes) ||
                (hasReference && !reference.Open(args[5], ReferenceArtifactMaxBytes)))
                { return Fail(L"expected bounded resident publication and reference inputs"); }
            record = FollowIrpDisclosure(package, selection, publication.File,
                hasReference ? &reference.File : nullptr, approved, updates);
            if (record.empty() || !publication.Intact() || (hasReference && !reference.Intact()))
                { return Fail(L"no matching IRP follow-up or original report could not be reproduced"); }
        }
        if (verify || resolve)
        {
            if (receipt != record) { return Fail(L"receipt does not match the approved replay"); }
            const auto hash = DisclosureTextSha256(record);
            if (hash.empty()) { return Fail(L"receipt digest unavailable"); }
            if (resolve)
            {
                std::wstring revision;
                if (checking && !ReadFollowupText(args[next + 1], revision)) { return Fail(L"invalid local revision", 2); }
                record = ResolveDisclosureFollowup(followup, approval, hash, checking ? &revision : nullptr, allVerified);
                if (record.empty())
                    { return checking ? Fail(L"invalid follow-up claim proposal", 2) : Fail(L"could not resolve follow-up"); }
            }
            else
            {
                record = std::wstring(image ? L"{\"schema\":\"kn.image_followup_verification.v1\"" :
                    L"{\"schema\":\"kn.irp_followup_verification.v1\"") + L",\"verified\":true,\"review_sha256\":" +
                    mcpjson::Quote(approval) + L",\"receipt_sha256\":" + mcpjson::Quote(hash) + L"}";
            }
        }
        if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"expected empty output outside the package"); }
        if (!WriteCapabilityJson(record)) { return 3; }
        return checking && !allVerified ? 1 : 0;
    }

    struct ClaimWitness
    {
        const std::wstring& Admission;
        const std::wstring& Model;
        std::wstring Json;
    };

    bool WitnessChoice(const ParserWorkerResult& worker, HANDLE model, ClaimWitness& witness, ClaimReply& reply)
    {
        using mcpjson::Quote;
        ClaimReceipt record;
        LARGE_INTEGER size{};
        if (worker.Output.size() != sizeof(record) || !GetFileSizeEx(model, &size) || size.QuadPart <= 0) { return false; }
        std::memcpy(&record, worker.Output.data(), sizeof(record));
        if (record.Magic != ClaimReceipt{}.Magic || worker.ProcessId <= 4 ||
            record.ProcessId != worker.ProcessId || record.Created100ns != worker.Created100ns ||
            !worker.Created100ns || worker.Exited100ns < worker.Created100ns ||
            record.ModelBytes != static_cast<uint64_t>(size.QuadPart) ||
            (record.Kind != ReceiptKind::CpuDecode && record.Kind != ReceiptKind::TestProbe) ||
            !std::equal(witness.Admission.begin(), witness.Admission.end(), std::begin(record.AdmissionSha256),
                std::end(record.AdmissionSha256)) ||
            !std::equal(witness.Model.begin(), witness.Model.end(), std::begin(record.ModelSha256),
                std::end(record.ModelSha256)) || !ConsistentChoice(record)) { return false; }
        std::wstring frame;
        for (const auto item : worker.Output)
        {
            const auto byte = static_cast<uint8_t>(item);
            frame += L"0123456789abcdef"[byte >> 4];
            frame += L"0123456789abcdef"[byte & 15];
        }
        witness.Json = L"\"broker_pid\":" + std::to_wstring(GetCurrentProcessId()) +
            L",\"worker\":{\"pid\":" + std::to_wstring(worker.ProcessId) +
            L",\"created_100ns\":" + Quote(std::to_wstring(worker.Created100ns)) +
            L",\"exited_100ns\":" + Quote(std::to_wstring(worker.Exited100ns)) +
            L",\"kernel_100ns\":" + Quote(std::to_wstring(worker.Kernel100ns)) +
            L",\"user_100ns\":" + Quote(std::to_wstring(worker.User100ns)) +
            L",\"exit_code\":" + std::to_wstring(worker.ExitCode) +
            L",\"image_matched\":true,\"sandbox_verified\":true},\"frame_hex\":" + Quote(frame);
        reply = record.Reply;
        return true;
    }

    int ReadClaimChoice(ParserWorkerRequest& request, std::string& prompt, const std::wstring& promptHash,
        ClaimReply& reply, ClaimWitness* witness = nullptr)
    {
        if (witness) { request.Arguments = {L"--claim-receipt-v1", witness->Admission}; }
        else { request.Arguments = {L"--claim-v1"}; }
        request.StandardInput = prompt;
        request.WitnessProcess = witness != nullptr;
        request.OutputLimit = witness ? sizeof(ClaimReceipt) : sizeof(ClaimReply);
        const auto worker = RunParserWorker(request);
        request.StandardInput = {};
        SecureZeroMemory(prompt.data(), prompt.size());
        if (!worker.SandboxVerified || worker.Status != L"exited") { return Fail(worker.Status.c_str()); }
        if (witness)
        {
            if (!WitnessChoice(worker, request.ReadOnlyFiles.at(0), *witness, reply)) { return Fail(L"invalid worker receipt"); }
        }
        else
        {
            if (worker.Output.size() != sizeof(reply)) { return Fail(L"incomplete claim reply"); }
            std::memcpy(&reply, worker.Output.data(), sizeof(reply));
        }
        if (reply.Magic != ClaimReply{}.Magic || !reply.PromptTokens ||
            reply.PromptTokens > MaxContextTokens - MaxGeneratedTokens ||
            promptHash.size() != sizeof(reply.PromptSha256) ||
            !std::equal(promptHash.begin(), promptHash.end(), reply.PromptSha256))
            { return Fail(L"invalid claim reply"); }
        if (reply.Choice != ClaimChoice::Support && reply.Choice != ClaimChoice::Refute && reply.Choice != ClaimChoice::Abstain)
            { return Fail(L"invalid claim choice"); }
        return 0;
    }

    // A local evidence checker owns the question, citations and verdict. This
    // pipe endpoint returns one unverified selection for the pinned input.
    int ChooseFromPipe(HANDLE input, HANDLE output, const std::wstring& workerHash, const std::wstring& modelHash,
        const std::wstring& promptHash, const std::wstring& admission, ParserWorkerRequest& request)
    {
        using mcpjson::Quote;
        std::string prompt;
        if (!IsLocalConsoleOrPipe(input) || GetFileType(input) != FILE_TYPE_PIPE ||
            !IsLocalConsoleOrPipe(output) || GetFileType(output) != FILE_TYPE_PIPE ||
            !ReadOperatorInput(input, prompt, true))
            { return Fail(L"expected local pipes and a bounded UTF-8 prompt", 2); }
        ContentHash hash;
        if (!hash.Add(reinterpret_cast<const uint8_t*>(prompt.data()), prompt.size()) || hash.Finish() != promptHash)
            { return Fail(L"prompt SHA-256 mismatch"); }
        ClaimReply reply;
        ClaimWitness witness{admission, modelHash, {}};
        if (const auto error = ReadClaimChoice(request, prompt, promptHash, reply, admission.empty() ? nullptr : &witness))
        { return error; }
        const auto record = L"{\"schema\":\"kn.offline_choice.v1\",\"worker_sha256\":" + Quote(workerHash) +
            L",\"model_sha256\":" + Quote(modelHash) + L",\"prompt_sha256\":" + Quote(promptHash) +
            L",\"prompt_tokens\":" + std::to_wstring(reply.PromptTokens) +
            L",\"choice\":" + Quote(std::wstring(1, static_cast<wchar_t>(reply.Choice))) +
            L",\"model_claims_verified\":false}";
        if (admission.empty()) { return WriteCapabilityJson(record) ? 0 : 3; }
        return WriteCapabilityJson(L"{\"schema\":\"kn.offline_choice_receipt.v1\"," + witness.Json +
            L",\"response\":" + record + L"}") ? 0 : 3;
    }

    int ProposeClaim(const EvidenceDisclosurePackage& package, const std::wstring& name, const std::wstring& workerHash,
        const std::wstring& modelHash, const std::wstring& approval, ParserWorkerRequest& request, HANDLE output)
    {
        using mcpjson::Quote;
        DisclosureClaimOptions options;
        if (!BuildDisclosureClaimOptions(package, name, options)) { return Fail(L"expected a claim from this package", 2); }
        const auto promptHash = DisclosureTextSha256(options.Prompt);
        auto prompt = mcpjson::WideToUtf8(options.Prompt);
        if (promptHash.size() != 64 || prompt.empty() || prompt.size() > MaxInputBytes)
            { return Fail(L"invalid claim prompt"); }
        const auto reviewed = L"{\"schema\":\"kn.offline_claim_request.v1\",\"worker_sha256\":" + Quote(workerHash) +
            L",\"model_sha256\":" + Quote(modelHash) + L",\"manifest_sha256\":" + Quote(package.ManifestSha256) +
            L",\"facts_sha256\":" + Quote(package.FactsSha256) + L",\"claim\":" + Quote(name) +
            L",\"prompt\":" + Quote(options.Prompt) + L",\"evidence\":" + options.Evidence +
            L",\"choices\":{\"A\":" + options.Support + L",\"B\":" + options.Refute +
            L",\"C\":null},\"max_model_calls\":1,\"live_reads\":false,\"transfer_authorized\":false}";
        const auto reviewHash = DisclosureTextSha256(reviewed);
        if (reviewHash.empty()) { return Fail(L"could not bind claim review"); }
        if (approval.empty())
        {
            if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"select an empty output file outside the evidence package"); }
            return WriteCapabilityJson(L"{\"schema\":\"kn.offline_claim_review.v1\",\"review_sha256\":" +
                Quote(reviewHash) + L",\"request\":" + reviewed + L"}") ? 0 : 3;
        }
        if (approval != reviewHash) { return Fail(L"review SHA-256 does not match this claim request"); }

        ClaimReply reply;
        if (const auto error = ReadClaimChoice(request, prompt, promptHash, reply)) { return error; }

        const std::wstring* proposal = nullptr;
        switch (reply.Choice)
        {
        case ClaimChoice::Support: proposal = &options.Support; break;
        case ClaimChoice::Refute: proposal = &options.Refute; break;
        case ClaimChoice::Abstain: break;
        default: return Fail(L"invalid claim choice");
        }
        bool verified = false;
        const auto investigation = proposal ? InvestigateDisclosure(package, proposal, &verified) : L"null";
        if (investigation.empty()) { return Fail(L"could not check claim"); }
        const auto record = L"{\"schema\":\"kn.offline_claim_assessment.v1\",\"review_sha256\":" + Quote(reviewHash) +
            L",\"worker_sha256\":" + Quote(workerHash) + L",\"model_sha256\":" + Quote(modelHash) +
            L",\"manifest_sha256\":" + Quote(package.ManifestSha256) + L",\"facts_sha256\":" + Quote(package.FactsSha256) +
            L",\"claim\":" + Quote(name) + L",\"prompt_sha256\":" + Quote(promptHash) +
            L",\"prompt_tokens\":" + std::to_wstring(reply.PromptTokens) +
            L",\"choice\":" + Quote(std::wstring(1, static_cast<wchar_t>(reply.Choice))) +
            L",\"outcome\":" + Quote(!proposal ? L"abstained" : verified ? L"verified" : L"not_verified") +
            L",\"model_claims_verified\":" + (verified ? L"true" : L"false") +
            L",\"proposal\":" + (proposal ? *proposal : L"null") + L",\"investigation\":" + investigation + L"}";
        if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"select an empty output file outside the evidence package"); }
        if (!WriteCapabilityJson(record)) { return 3; }
        return verified ? 0 : 1;
    }
}

int RunConsoleClaimCommand(const std::vector<std::wstring>& args)
{
    if (args.size() >= 2 && _wcsicmp(args[1].c_str(), L"propose") == 0)
    {
        if (args.size() >= 3 && (_wcsicmp(args[2].c_str(), L"choice") == 0 ||
            _wcsicmp(args[2].c_str(), L"choice-receipt") == 0))
            { return Fail(L"claim choice requires the offline pipe interface", 2); }
        return RunOfflineModelCommand(args);
    }
    if (args.size() >= 2 && _wcsicmp(args[1].c_str(), L"follow-irp") == 0) { return RunFollowup(args, false); }
    if (args.size() >= 2 && _wcsicmp(args[1].c_str(), L"follow-image") == 0) { return RunFollowup(args, true); }
    if (args.size() == 3 && _wcsicmp(args[1].c_str(), L"investigate") == 0)
        { return RunInvestigation(args[2], false); }
    if (args.size() == 4 && _wcsicmp(args[1].c_str(), L"check-claims") == 0)
        { return RunInvestigation(args[2], true, &args[3]); }
    return Fail(L"usage: ai investigate <private-package> or ai check-claims <private-package> <proposal.json>", 2);
}

int RunOfflineModelCommand(const std::vector<std::wstring>& args)
{
    using namespace offline_model;
    if (args.size() >= 2 && _wcsicmp(args[1].c_str(), L"follow-irp") == 0) { return RunFollowup(args, false); }
    if (args.size() >= 2 && _wcsicmp(args[1].c_str(), L"follow-image") == 0) { return RunFollowup(args, true); }
    if (args.size() == 3 && _wcsicmp(args[1].c_str(), L"investigate") == 0) { return RunInvestigation(args[2], false); }
    if (args.size() == 3 && _wcsicmp(args[1].c_str(), L"check-claims") == 0) { return RunInvestigation(args[2], true); }
    const bool propose = args.size() >= 2 && _wcsicmp(args[1].c_str(), L"propose") == 0;
    const bool reviewClaim = propose && args.size() == 8 && _wcsicmp(args[2].c_str(), L"preview") == 0;
    const bool runClaim = propose && args.size() == 9 && _wcsicmp(args[2].c_str(), L"run") == 0;
    const bool witnessed = propose && args.size() >= 3 && _wcsicmp(args[2].c_str(), L"choice-receipt") == 0;
    const bool choose = witnessed || (propose && args.size() >= 3 && _wcsicmp(args[2].c_str(), L"choice") == 0);
    if (witnessed && args.size() != 8)
        { return Fail(L"expected choice inputs and a signed admission SHA-256", 2); }
    if (choose && !witnessed && args.size() != 7)
        { return Fail(L"usage: --offline ai propose choice <model.gguf> <model-sha256> <worker-sha256> <prompt-sha256>", 2); }
    if (propose && !reviewClaim && !runClaim && !choose)
        { return Fail(L"usage: ai propose preview|run <model.gguf> <model-sha256> <worker-sha256> <private-package> <claim> [<review-sha256>]", 2); }
    const bool infer = args.size() == 5 && _wcsicmp(args[1].c_str(), L"infer") == 0;
    const bool preview = reviewClaim || (args.size() == 6 && _wcsicmp(args[1].c_str(), L"preview") == 0);
    const bool explain = args.size() == 7 && _wcsicmp(args[1].c_str(), L"explain") == 0;
    if (!infer && !choose && !preview && !explain && !runClaim)
    { return Fail(L"usage: --offline ai investigate|check-claims <private-package> or infer|preview|explain <model.gguf> <model-sha256> <worker-sha256> [<private-package> [<review-sha256>]]", 2); }
    const size_t modelIndex = propose ? 3 : 2;
    std::wstring modelHash = args[modelIndex + 1], workerHash = args[modelIndex + 2];
    if (!NormalizeDigest(modelHash) || !NormalizeDigest(workerHash)) { return Fail(L"expected two SHA-256 digests", 2); }
    std::wstring admission = witnessed ? args.back() : L"";
    if (witnessed && !NormalizeDigest(admission)) { return Fail(L"expected an admission SHA-256", 2); }
    std::wstring confirmation = choose ? args[6] : (explain || runClaim ? args.back() : L"");
    if (choose && !NormalizeDigest(confirmation)) { return Fail(L"expected a prompt SHA-256", 2); }
    if ((explain || runClaim) && !NormalizeDigest(confirmation)) { return Fail(L"expected a review SHA-256", 2); }
    ApprovedArtifact model, worker;
    wchar_t controller[32768]{};
    const DWORD length = GetModuleFileNameW(nullptr, controller, static_cast<DWORD>(std::size(controller)));
    if (!length || length >= std::size(controller) ||
        !worker.Open(std::filesystem::path(controller).replace_filename(L"KnOfflineModel.exe").wstring(), workerHash, 64ull * 1024 * 1024))
    { return Fail(L"worker unavailable or SHA-256 mismatch"); }
    if (!model.Open(args[modelIndex], modelHash, 512ull * 1024 * 1024)) { return Fail(L"model unavailable or SHA-256 mismatch"); }
    symbol_artifacts::Directories profile;
    if (!preview && !PinLocalProfile(profile)) { return Fail(L"worker profile must reside on a fixed local volume"); }
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!IsLocalReportOutput(output, input) || (GetFileType(output) == FILE_TYPE_DISK &&
        (!DistinctLocalFileHandles(model.File.Handle(), output) || !DistinctLocalFileHandles(worker.File.Handle(), output))))
    {
        return Fail(infer ? L"output must be local and distinct from inputs" :
            L"select an empty output file outside the evidence package on a fixed local volume");
    }
    ParserWorkerRequest request;
    request.Executable = worker.File.Path;
    request.ExpectedExecutableSha256 = workerHash;
    request.ReadOnlyFiles = {model.File.Handle()};
    if (choose) { return ChooseFromPipe(input, output, workerHash, modelHash, confirmation, admission, request); }
    std::string prompt;
    EvidenceDisclosurePackage package;
    std::wstring reviewHash;
    if (infer)
    {
        if (!AcceptInferenceOutput(output)) { return Fail(L"select an empty local output file for inference"); }
        if (!ReadOperatorInput(input, prompt)) { return Fail(L"expected 1 to 8192 bytes of local UTF-8 input", 2); }
    }
    else
    {
        if (const auto error = OpenDisclosure(args[modelIndex + 3], package)) { return error; }
        DisclosureFactsIdentity identity;
        if (!ParseDisclosureFacts(package.Facts, &identity))
            { return Fail(L"expected a resident, private and manifest-bound disclosure package"); }
        if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"select an empty output file outside the evidence package"); }
        if (propose) { return ProposeClaim(package, args[7], workerHash, modelHash, confirmation, request, output); }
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
            if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"select an empty output file outside the evidence package"); }
            return WriteCapabilityJson(L"{\"schema\":\"kn.offline_evidence_review.v1\",\"review_sha256\":" +
                mcpjson::Quote(reviewHash) + L",\"request\":" + reviewed + L"}") ? 0 : 3;
        }
        if (confirmation != reviewHash) { return Fail(L"review SHA-256 does not match this evidence request"); }
    }
    request.Arguments = {L"--infer-v1"};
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
    // Another writer can change the caller's output file while the worker is running.
    if (infer)
    {
        if (!AcceptInferenceOutput(output)) { return Fail(L"select an empty local output file for inference"); }
        return WriteCapabilityJson(json) ? 0 : 3;
    }
    if (!AcceptEvidenceOutput(output, package.Root)) { return Fail(L"select an empty output file outside the evidence package"); }
    return WriteCapabilityJson(L"{\"schema\":\"kn.offline_evidence_explanation.v1\",\"review_sha256\":" + mcpjson::Quote(reviewHash) +
        L",\"manifest_sha256\":" + mcpjson::Quote(package.ManifestSha256) + L",\"facts_sha256\":" + mcpjson::Quote(package.FactsSha256) +
        L",\"facts\":" + package.Facts + L",\"model_claims_verified\":false,\"inference\":" + json + L"}") ? 0 : 3;
}
