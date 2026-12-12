#include "../OfflineModelProtocol.h"
#include "../OfflineClaimReceipt.h"
#include "../ContentHash.h"
#include "../ParserWorkerProcess.h"
#include "llama.h"
#include <array>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace
{
    using namespace offline_model;

    bool ReadPrompt(std::string& text)
    {
        const auto input = GetStdHandle(STD_INPUT_HANDLE);
        if (GetFileType(input) != FILE_TYPE_PIPE) { return false; }
        char buffer[2048];
        for (;;)
        {
            DWORD size = 0;
            if (!ReadFile(input, buffer, sizeof(buffer), &size, nullptr))
            {
                if (GetLastError() != ERROR_BROKEN_PIPE) { return false; }
                break;
            }
            if (size == 0) { break; }
            if (text.size() + size > MaxInputBytes) { return false; }
            text.append(buffer, size);
        }
        return !text.empty() && text.find('\0') == std::string::npos &&
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0) > 0;
    }

    bool ChooseClaim(const llama_vocab* vocab, llama_context* context, const std::string& prompt, ClaimReply& reply,
        ClaimReceipt* record)
    {
        const auto* logits = llama_get_logits_ith(context, -1);
        const auto count = llama_vocab_n_tokens(vocab);
        if (!logits || count <= 0) { return false; }
        constexpr char labels[] = "ABC";
        std::array<float, 3> scores{};
        for (size_t i = 0; i < scores.size(); ++i)
        {
            llama_token token = -1;
            char piece[8]{};
            if (llama_tokenize(vocab, labels + i, 1, &token, 1, false, false) != 1 || token < 0 || token >= count ||
                llama_vocab_is_eog(vocab, token) || llama_vocab_is_control(vocab, token) ||
                llama_token_to_piece(vocab, token, piece, sizeof(piece), 0, false) != 1 || piece[0] != labels[i] ||
                !std::isfinite(logits[token])) { return false; }
            scores[i] = logits[token];
            if (record)
            {
                record->TokenIds[i] = static_cast<uint32_t>(token);
                record->Logits[i] = scores[i];
            }
        }
        // Compare only the three allowed first tokens. Ties abstain.
        reply.Choice = SelectChoice(scores.data());
        ContentHash hash;
        if (!hash.Add(reinterpret_cast<const uint8_t*>(prompt.data()), prompt.size())) { return false; }
        const auto digest = hash.Finish();
        if (digest.size() != sizeof(reply.PromptSha256)) { return false; }
        for (size_t i = 0; i < digest.size(); ++i) { reply.PromptSha256[i] = static_cast<char>(digest[i]); }
        return true;
    }

    bool Generate(FILE* input, const std::string& prompt, Reply& reply, std::string& text,
        ClaimReply* claim, ClaimReceipt* record)
    {
        auto parameters = llama_model_default_params();
        parameters.n_gpu_layers = 0;
        parameters.load_mode = LLAMA_LOAD_MODE_NONE;
        parameters.progress_callback = [](float, void*) { return true; };
        std::unique_ptr<llama_model, decltype(&llama_model_free)> model(
            llama_model_load_from_file_ptr(input, parameters), llama_model_free);
        if (!model || llama_model_has_encoder(model.get()) || !llama_model_has_decoder(model.get())) { return false; }
        const char* format = llama_model_chat_template(model.get(), nullptr);
        const llama_chat_message message{"user", prompt.c_str()};
        std::array<char, MaxInputBytes + 4096> formatted{};
        const int32_t size = format ? llama_chat_apply_template(format, &message, 1, true, formatted.data(),
            static_cast<int32_t>(formatted.size())) : -1;
        if (size <= 0 || size >= static_cast<int32_t>(formatted.size())) { return false; }
        const auto vocab = llama_model_get_vocab(model.get());
        std::array<llama_token, MaxContextTokens - MaxGeneratedTokens> tokens{};
        const int32_t count = llama_tokenize(vocab, formatted.data(), size, tokens.data(), static_cast<int32_t>(tokens.size()), true, true);
        if (count <= 0 || count + MaxGeneratedTokens > llama_model_n_ctx_train(model.get())) { return false; }
        auto settings = llama_context_default_params();
        settings.n_ctx = count + MaxGeneratedTokens;
        settings.n_batch = count;
        settings.n_threads = 2;
        settings.n_threads_batch = 2;
        std::unique_ptr<llama_context, decltype(&llama_free)> context(llama_init_from_model(model.get(), settings), llama_free);
        if (!context) { return false; }
        std::unique_ptr<llama_batch_ext, decltype(&llama_batch_ext_free)> batch(llama_batch_ext_init(context.get()), llama_batch_ext_free);
        std::unique_ptr<llama_sampler, decltype(&llama_sampler_free)> sampler(llama_sampler_init_greedy(), llama_sampler_free);
        if (!batch || !sampler) { return false; }
        for (llama_pos pos = 0; pos < count; ++pos)
        {
            const int32_t index = llama_batch_ext_add_token(batch.get(), 0, tokens[pos]);
            if (index < 0 || !llama_batch_ext_set_pos(batch.get(), index, &pos)) { return false; }
        }
        int32_t last = count - 1;
        std::array<char, MaxTextBytes> piece;
        reply.PromptTokens = static_cast<uint32_t>(count);
        while (reply.GeneratedTokens < MaxGeneratedTokens)
        {
            if (!llama_batch_ext_set_output_logits(batch.get(), last, true) ||
                llama_process(context.get(), LLAMA_PROCESS_TYPE_DECODE, batch.get()) != 0) { return false; }
            if (claim)
            {
                claim->PromptTokens = reply.PromptTokens;
                return ChooseClaim(vocab, context.get(), prompt, *claim, record);
            }
            const auto next = llama_sampler_sample(sampler.get(), context.get(), -1);
            if (llama_vocab_is_eog(vocab, next)) { break; }
            const auto length = llama_token_to_piece(vocab, next, piece.data(), static_cast<int32_t>(piece.size()), 0, false);
            if (length < 0 || text.size() + length > MaxTextBytes) { return false; }
            text.append(piece.data(), length);
            const llama_pos pos = count + static_cast<llama_pos>(reply.GeneratedTokens++);
            llama_batch_ext_clear(batch.get());
            last = llama_batch_ext_add_token(batch.get(), 0, next);
            if (last < 0 || !llama_batch_ext_set_pos(batch.get(), last, &pos)) { return false; }
        }
        reply.TextBytes = static_cast<uint32_t>(text.size());
        reply.ReachedTokenLimit = reply.GeneratedTokens == MaxGeneratedTokens;
        return true;
    }
}

int main(int argc, char** argv)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    const bool witnessed = argc == 4 && std::string_view(argv[1]) == "--claim-receipt-v1";
    const bool choosing = witnessed || (argc == 3 && std::string_view(argv[1]) == "--claim-v1");
    if ((!choosing && (argc != 3 || std::string_view(argv[1]) != "--infer-v1")) || !IsRestrictedParserWorker())
    { return 2; }
    uintptr_t value = 0;
    const std::string_view argument(argv[argc - 1]);
    const auto parsed = std::from_chars(argument.data(), argument.data() + argument.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != argument.data() + argument.size() || !value ||
        GetFileType(reinterpret_cast<HANDLE>(value)) != FILE_TYPE_DISK) { return 2; }
    offline_model::ClaimReceipt record;
    if (witnessed && !offline_model::StartClaimReceipt(reinterpret_cast<HANDLE>(value), argv[2],
        offline_model::ReceiptKind::CpuDecode, record)) { return 2; }
    const int fd = _open_osfhandle(static_cast<intptr_t>(value), _O_RDONLY | _O_BINARY);
    if (fd < 0) { return 2; }
    std::unique_ptr<FILE, decltype(&fclose)> input(_fdopen(fd, "rb"), fclose);
    if (!input) { _close(fd); return 2; }
    std::string prompt, text;
    if (!ReadPrompt(prompt)) { return 2; }
    const auto silence = [](ggml_log_level, const char*, void*) {};
    llama_log_set(silence, nullptr);
    ggml_log_set(silence, nullptr);
    llama_backend_init();
    offline_model::Reply reply;
    auto& claim = record.Reply;
    const bool ok = Generate(input.get(), prompt, reply, text, choosing ? &claim : nullptr, witnessed ? &record : nullptr);
    llama_backend_free();
    if (!ok || _setmode(_fileno(stdout), _O_BINARY) == -1) { return 1; }
    if (witnessed) { return fwrite(&record, sizeof(record), 1, stdout) == 1 && fflush(stdout) == 0 ? 0 : 1; }
    if (choosing) { return fwrite(&claim, sizeof(claim), 1, stdout) == 1 && fflush(stdout) == 0 ? 0 : 1; }
    return fwrite(&reply, sizeof(reply), 1, stdout) == 1 && fwrite(text.data(), 1, text.size(), stdout) == text.size() &&
        fflush(stdout) == 0 ? 0 : 1;
}
