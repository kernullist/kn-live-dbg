#include "OfflineModel.h"
#include "OfflineModelProtocol.h"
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

    struct ApprovedArtifact
    {
        symbol_artifacts::Directories Parents;
        SchemaArtifact File;

        bool Open(const std::wstring& name, const std::wstring& digest, uint64_t limit)
        {
            std::filesystem::path path;
            if (!symbol_artifacts::LocalRoot(name, &path) || !Parents.Pin(path.parent_path(), false)) { return false; }
            const auto raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr);
            if (raw == INVALID_HANDLE_VALUE) { return false; }
            std::unique_ptr<void, decltype(&CloseHandle)> lease(raw, CloseHandle);
            return IsResidentLocalReadFile(raw) && File.OpenHandle(raw, limit) && File.Sha256 == digest;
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

    bool AcceptOutput(HANDLE input, HANDLE output, const ApprovedArtifact& model, const ApprovedArtifact& worker)
    {
        DWORD mode = 0;
        if (GetConsoleMode(output, &mode)) { return true; }
        if (GetFileType(output) == FILE_TYPE_PIPE) { return IsLocalFileDevice(output); }
        return GetFileType(output) == FILE_TYPE_DISK && DistinctLocalFileHandles(model.File.Handle(), output) &&
            DistinctLocalFileHandles(worker.File.Handle(), output) &&
            (GetFileType(input) != FILE_TYPE_DISK || DistinctLocalFileHandles(input, output));
    }
}

int RunOfflineModelCommand(const std::vector<std::wstring>& args)
{
    using namespace offline_model;
    if (args.size() != 5 || _wcsicmp(args[1].c_str(), L"infer") != 0)
    { return Fail(L"usage: --offline ai infer <model.gguf> <model-sha256> <worker-sha256> (prompt on stdin)", 2); }
    std::wstring modelHash = args[3], workerHash = args[4];
    if (!NormalizeDigest(modelHash) || !NormalizeDigest(workerHash)) { return Fail(L"expected two SHA-256 digests", 2); }
    ApprovedArtifact model, worker;
    wchar_t controller[32768]{};
    const DWORD length = GetModuleFileNameW(nullptr, controller, static_cast<DWORD>(std::size(controller)));
    if (!length || length >= std::size(controller) ||
        !worker.Open(std::filesystem::path(controller).replace_filename(L"KnOfflineModel.exe").wstring(), workerHash, 64ull * 1024 * 1024))
    { return Fail(L"worker unavailable or SHA-256 mismatch"); }
    if (!model.Open(args[2], modelHash, 512ull * 1024 * 1024)) { return Fail(L"model unavailable or SHA-256 mismatch"); }
    symbol_artifacts::Directories profile;
    if (!PinLocalProfile(profile)) { return Fail(L"worker profile must reside on a fixed local volume"); }
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    if (!AcceptOutput(input, GetStdHandle(STD_OUTPUT_HANDLE), model, worker)) { return Fail(L"output must be local and distinct from inputs"); }
    std::string prompt;
    if (!ReadOperatorInput(input, prompt)) { return Fail(L"expected 1 to 8192 bytes of local UTF-8 input", 2); }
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
    return WriteCapabilityJson(json) ? 0 : 3;
}
