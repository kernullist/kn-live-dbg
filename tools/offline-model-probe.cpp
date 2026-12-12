// Test-only peer for the local inference broker. Built separately from the model runtime.
#include "../user/OfflineModelProtocol.h"
#include "../user/ParserWorkerProcess.h"
#include "../user/ContentHash.h"
#include <charconv>
#include <filesystem>
#include <string_view>

namespace
{
    bool Write(const void* buffer, DWORD length)
    {
        DWORD written = 0;
        return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), buffer, length, &written, nullptr) && written == length;
    }
}

int main(int argc, char** argv)
{
    if (argc != 3 || (std::string_view(argv[1]) != "--infer-v1" && std::string_view(argv[1]) != "--claim-v1") ||
        !IsRestrictedParserWorker() ||
        GetFileType(GetStdHandle(STD_INPUT_HANDLE)) != FILE_TYPE_PIPE ||
        wcsstr(GetCommandLineW(), L"private-stream-witness") != nullptr) { return 2; }
    wchar_t key[2]{};
    if (GetEnvironmentVariableW(L"KNLIVEDBG_OPENROUTER_API_KEY", key, 2) || GetLastError() != ERROR_ENVVAR_NOT_FOUND) { return 2; }
    uintptr_t model = 0;
    const std::string_view value(argv[2]);
    auto parsed = std::from_chars(value.data(), value.data() + value.size(), model);
    char magic[4]{};
    DWORD length = 0;
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() ||
        !ReadFile(reinterpret_cast<HANDLE>(model), magic, sizeof(magic), &length, nullptr) ||
        std::string_view(magic, length) != "GGUF") { return 2; }
    wchar_t image[32768]{};
    if (!GetModuleFileNameW(nullptr, image, 32768)) { return 2; }
    const auto sibling = std::filesystem::path(image).parent_path() / L"clang_rt.asan_dynamic-x86_64.dll";
    if (GetFileAttributesW(sibling.c_str()) != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_FILE_NOT_FOUND) { return 2; }
    std::string input;
    char piece[2000];
    for (;;)
    {
        if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), piece, sizeof(piece), &length, nullptr))
        {
            if (GetLastError() != ERROR_BROKEN_PIPE) { return 2; }
            break;
        }
        if (!length) { break; }
        input.append(piece, length);
        if (input.size() > offline_model::MaxInputBytes) { return 2; }
    }
    if (std::string_view(argv[1]) == "--claim-v1")
    {
        // The fifth byte of a synthetic input selects a controlled reply.
        char code = 0;
        if (!ReadFile(reinterpret_cast<HANDLE>(model), &code, 1, &length, nullptr) || length != 1 ||
            input.rfind("Assess one historical claim.", 0) != 0) { return 2; }
        ContentHash hash;
        if (!hash.Add(reinterpret_cast<const uint8_t*>(input.data()), input.size())) { return 2; }
        const auto digest = hash.Finish();
        offline_model::ClaimReply choice;
        if (digest.size() != sizeof(choice.PromptSha256)) { return 2; }
        for (size_t i = 0; i < digest.size(); ++i) { choice.PromptSha256[i] = static_cast<char>(digest[i]); }
        choice.PromptTokens = 42;
        choice.Choice = offline_model::ClaimChoice::Support;
        switch (code)
        {
        case 'A': break;
        case 'B': choice.Choice = offline_model::ClaimChoice::Refute; break;
        case 'C': choice.Choice = offline_model::ClaimChoice::Abstain; break;
        case 'X': choice.Choice = static_cast<offline_model::ClaimChoice>('X'); break;
        case 'G': choice.PromptSha256[0] = 'x'; break;
        case 'Z': choice.PromptTokens = 0; break;
        case 'U': choice.PromptTokens = offline_model::MaxContextTokens - offline_model::MaxGeneratedTokens + 1; break;
        case 'T': choice.Magic = offline_model::Reply{}.Magic; break;
        case 'S': return Write(&choice, sizeof(choice) - 1) ? 0 : 2;
        case 'O': return Write(&choice, sizeof(choice)) && Write("A", 1) ? 0 : 2;
        case 'P': Write(&choice, sizeof(choice)); return 7;
        default: return 2;
        }
        return Write(&choice, sizeof(choice)) ? 0 : 2;
    }
    offline_model::Reply frame;
    frame.PromptTokens = frame.GeneratedTokens = 1;
    std::string answer = "test text\x1b[2J\xc2\x9b\xe2\x80\xae";
    if (input.rfind("Explain only the supplied minimized historical image-comparison facts.", 0) == 0 ||
        input.rfind("Explain the supplied historical IRP observation counts.", 0) == 0)
    {
        ContentHash hash;
        if (!hash.Add(reinterpret_cast<const uint8_t*>(input.data()), input.size())) { return 2; }
        const auto digest = hash.Finish();
        if (digest.size() != 64) { return 2; }
        answer.clear();
        for (const auto digit : digest) { answer.push_back(static_cast<char>(digit)); }
    }
    else if (input == "bad-utf8") { answer.assign(1, static_cast<char>(0xff)); }
    else if (input == "bad-count") { frame.GeneratedTokens = offline_model::MaxGeneratedTokens + 1; }
    else if (input == "wrong-stop") { frame.ReachedTokenLimit = 1; }
    else if (input == "token-limit") { frame.GeneratedTokens = offline_model::MaxGeneratedTokens; frame.ReachedTokenLimit = 1; }
    else if (input == "empty-eog") { frame.GeneratedTokens = 0; answer.clear(); }
    else if (input == "oversize-output") { answer.assign(offline_model::MaxTextBytes + 1, 'x'); }
    else if (input == "bad-magic") { frame.Magic = 0; }
    else if (input == "short-frame") { return Write(&frame, 4) ? 0 : 2; }
    else if (input == "partial-failure") { Write(answer.data(), static_cast<DWORD>(answer.size())); return 7; }
    else if (input == "length-mismatch") { frame.TextBytes = 1; }
    else
    {
        const std::string marker = "private-stream-witness:";
        if (input != marker + std::string(offline_model::MaxInputBytes - marker.size(), 'x')) { return 2; }
    }
    frame.TextBytes += static_cast<uint32_t>(answer.size());
    return Write(&frame, sizeof(frame)) && Write(answer.data(), static_cast<DWORD>(answer.size())) ? 0 : 2;
}
