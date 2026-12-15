// Standalone, offline Intel PT replay. Only the AppContainer child calls libipt.
#include "Segment.h"
#include "../../user/EtlCaptureStatement.h"
#include "../../user/ParserWorkerProcess.h"
#include "../../user/ReferenceArtifact.h"
#include "../../user/SchemaArtifact.h"

#include <array>

namespace
{
    using namespace intel_pt;
    using mcpjson::Quote;

    bool Write(HANDLE output, const void* data, size_t size)
    {
        DWORD sent = 0;
        return size <= MAXDWORD && WriteFile(output, data, static_cast<DWORD>(size), &sent, nullptr) && sent == size;
    }

    int Error(const char* message)
    {
        const auto err = GetStdHandle(STD_ERROR_HANDLE);
        if (IsLocalConsoleOrPipe(err)) Write(err, message, std::strlen(message));
        return 2;
    }

    bool Receive(void* buffer, DWORD size)
    {
        auto data = static_cast<uint8_t*>(buffer);
        while (size)
        {
            DWORD count = 0;
            if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), data, size, &count, nullptr) || !count) return false;
            data += count;
            size -= count;
        }
        return true;
    }

    int Worker(const wchar_t* hash, const wchar_t* handle, bool independent)
    {
        uint64_t id = 0;
        if (!IsRestrictedParserWorker() || !trace_json::Decimal(handle, &id)) return 2;
        const auto file = reinterpret_cast<HANDLE>(id);
        LARGE_INTEGER size{};
        if (GetFileType(file) != FILE_TYPE_DISK || !GetFileSizeEx(file, &size) ||
            size.QuadPart <= 0 || size.QuadPart > MaxTrace) return 2;
        std::vector<uint8_t> bytes(static_cast<size_t>(size.QuadPart));
        DWORD received = 0;
        if (!approved_file::ReadAt(file, 0, bytes.data(), size.LowPart, &received) || received != size.LowPart ||
            ContentHash::Bytes(bytes) != hash) return 2;
        Input in{};
        std::array<uint8_t, MaxCode> code{};
        if (!Receive(&in, sizeof(in)) || in.CodeSize > code.size() || !Receive(code.data(), in.CodeSize)) return 2;
        Result result{};
        std::vector<Step> steps;
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        const bool ok = independent ? CrossCheck(bytes, in, code.data(), result, steps) :
            Decode(bytes, in, code.data(), result, steps);
        return ok && Write(output, &result, sizeof(result)) &&
            (steps.empty() || Write(output, steps.data(), steps.size() * sizeof(Step))) ? 0 : 2;
    }

    std::wstring Number(uint64_t n) { return Quote(std::to_wstring(n)); }

    struct ControllerBinding
    {
        SchemaArtifact File;
        etl_profile::StatementAuthority Key;
        std::wstring Session;

        bool Verify(const wchar_t* path, const wchar_t* point, const wchar_t* session,
            const SchemaArtifact& file, const SchemaArtifact& stream, const ExecutionTrace& trace)
        {
            if (!etl_profile::ParseStatementAuthority(L"capture_controller", point, Key) ||
                !File.Open(path, etl_profile::MaxStatementBytes)) return false;
            std::vector<uint8_t> token(static_cast<size_t>(File.Bytes()));
            DWORD received = 0;
            if (!approved_file::ReadAt(File.Handle(), 0, token.data(), static_cast<DWORD>(token.size()), &received) ||
                received != token.size() || ContentHash::Bytes(token) != File.Sha256) return false;
            Session = session;
            return etl_profile::VerifyProcessorTraceStatement(token, Key, {
                Session, trace.SourceId, trace.Producer, trace.TargetId, trace.BootId, trace.VmId,
                file.Sha256, stream.Sha256, trace.FileSha256, file.Bytes(), stream.Bytes()});
        }

        std::wstring Json() const
        {
            return L"{\"capture_controller_statement_authenticated\":true,\"session_id\":" + Quote(Session) +
                L",\"statement_file_sha256\":" + Quote(File.Sha256) + L",\"trusted_key_sha256\":" + Quote(Key.Sha256) + L"}";
        }
    };

    std::string Report(const SchemaArtifact& file, const SchemaArtifact& stream, const SchemaArtifact& exe,
        const Segment& segment, const std::optional<ControllerBinding>& binding,
        const wchar_t* gap, const Result& result, const std::vector<Step>& steps)
    {
        const auto& in = segment.Request;
        std::wstring text = binding ? L"{\"schema\":\"kn.intel_pt_flow.v2\",\"pt_statement\":" + binding->Json() :
            L"{\"schema\":\"kn.intel_pt_flow.v1\"";
        text += L",\"status\":";
        text += Quote(gap ? L"partial" : L"decoded") + L",\"gap\":" + (gap ? Quote(gap) : L"null");
        text += L",\"segment_sha256\":" + Quote(file.Sha256) + L",\"pt_stream_sha256\":" + Quote(stream.Sha256) +
            L",\"pt_stream_bytes\":" + Number(stream.Bytes()) + L",\"pt_decoder_sha256\":" + Quote(exe.Sha256) +
            L",\"decoder\":\"libipt-2.2.1\",\"pt_cpu\":{\"vendor\":" + Quote(segment.Vendor) +
            L",\"family\":" + Number(in.Family) + L",\"model\":" + Number(in.Model) +
            L",\"stepping\":" + Number(in.Stepping) + L"},\"pt_vm_mode\":" + Quote(in.NonRoot ? L"non_root" : L"root");
        text += L",\"sideband\":" + ExecutionTracePageJson(segment.Context, 0, 2);
        text += L",\"decoder_isolated\":";
        text += result.Version ? L"true" : L"false";
        text += L",\"raw_decoder_used\":";
        text += result.Version && result.Reason != Gap::Cpu ? L"true" : L"false";
        text += L",\"pt_cross_decoder\":\"Zydis-4.1.0\",\"pt_cross_check\":";
        text += Quote(!result.Version || result.Reason != Gap::None ? L"not_run" : gap ? L"disagreed" : L"matched");
        text += L",\"pt_checked_bytes\":" + Number(result.Offset) + L",\"pt_checked_packets\":" + Number(result.Packets);
        text += L",\"pt_reported_level\":" + Quote(gap ? L"unqualified" : L"X3") +
            L",\"verified_level\":\"unqualified\",\"collector_authenticated\":false,\"runtime_mapping_verified\":false"
            L",\"execution_observed\":false,\"control_flow_observed\":false,\"write_observed\":false"
            L",\"actor_attributed\":false,\"continuous_execution\":false,\"live_backend_opened\":false"
            L",\"pt_steps\":[";
        constexpr const wchar_t* labels[] = {L"other", L"call", L"jump", L"taken", L"not_taken",
            L"indirect_call", L"indirect_jump", L"return_tip", L"return_tnt"};
        size_t decision = 0;
        for (const auto& step : steps)
        {
            if (&step != &steps.front()) text += L",";
            text += L"{\"ip\":" + Number(step.Ip) + L",\"pt_code_offset\":" + Number(step.Ip - in.Base) +
                L",\"size\":" + Number(step.Size) + L",\"kind\":" + Quote(labels[static_cast<size_t>(step.Class)]) +
                L",\"pt_decision\":" + (UsesTnt(step.Class) ? Number(decision++) : L"null");
            if (UsesTip(step.Class) || step.Class == Kind::ReturnTnt)
                text += L",\"pt_target_ip\":" + Number(step.Target);
            if (UsesTip(step.Class))
                text += L",\"pt_tip_offset\":" + Number(step.TipOffset) + L",\"pt_tip_bytes\":" + Number(step.TipBytes);
            text += L"}";
        }
        text += L"]}";
        return mcpjson::WideToUtf8(text);
    }

    bool Hash(const std::wstring& text)
    {
        return text.size() == 64 && text.find_first_not_of(L"0123456789abcdef") == std::wstring::npos;
    }

    int Run(int argc, wchar_t** argv)
    {
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!IsLocalConsoleOrPipe(output)) return 2;
        constexpr char usage[] =
            "KnPtReplay --segment FILE --sha256 HEX --pt STREAM "
            "[--statement FILE --controller POINT --session UUID] [--check-report HEX]\n"
            "KnPtReplay --capabilities\n";
        if (argc == 2 && std::wstring(argv[1]) == L"--help") return Write(output, usage, sizeof(usage)-1) ? 0 : 2;
        if (argc == 2 && std::wstring(argv[1]) == L"--capabilities")
        {
            constexpr char capabilities[] =
                "{\"schema\":\"kn.intel_pt_capabilities.v1\",\"saved_segment\":\"compiled\","
                "\"source_cpu\":\"not_probed\",\"host_pt\":\"not_probed\",\"live_collection\":\"unsupported\","
                "\"vmi\":\"unsupported\",\"format\":\"kn.intel_pt_segment.v1\",\"mode\":\"amd64\","
                "\"max_stream_bytes\":65536,\"max_instructions\":4096,\"max_packets\":8192,"
                "\"collector_authenticated\":false,\"live_backend_opened\":false}\n";
            return Write(output, capabilities, sizeof(capabilities)-1) ? 0 : 2;
        }
        const bool withStatement = argc == 13 || argc == 15;
        const int end = withStatement ? 13 : 7;
        const bool check = argc == end + 2;
        if ((argc != end && !check) || std::wstring(argv[1]) != L"--segment" ||
            std::wstring(argv[3]) != L"--sha256" || !Hash(argv[4]) || std::wstring(argv[5]) != L"--pt" ||
            (withStatement && (std::wstring(argv[7]) != L"--statement" || std::wstring(argv[9]) != L"--controller" ||
                std::wstring(argv[11]) != L"--session")) ||
            (check && (std::wstring(argv[end]) != L"--check-report" || !Hash(argv[end + 1])))) return Error(usage);

        SchemaArtifact file, stream, exe;
        std::vector<wchar_t> name(32768);
        const auto n = GetModuleFileNameW(nullptr, name.data(), static_cast<DWORD>(name.size()));
        if (!n || n >= name.size() || !exe.Open(name.data(), 64u << 20) || !exe.PinPath() ||
            !file.Open(argv[2], ExecutionTraceMaxBytes) || file.Sha256 != argv[4] ||
            !stream.Open(argv[6], MaxTrace)) return Error("Unavailable input or different segment digest.\n");

        Segment segment;
        std::string bytes(static_cast<size_t>(file.Bytes()), '\0');
        DWORD received = 0;
        if (!approved_file::ReadAt(file.Handle(), 0, bytes.data(), static_cast<DWORD>(bytes.size()), &received) ||
            received != bytes.size() || Digest(bytes) != file.Sha256 || !segment.Parse(bytes) ||
            segment.StreamHash != stream.Sha256) return Error("Invalid segment or unrelated PT stream.\n");

        // Authentication is mandatory when requested, even for partial traces.
        // Keep the original read lease in the parent through report publication.
        std::optional<ControllerBinding> binding;
        if (withStatement && !binding.emplace().Verify(argv[8], argv[10], argv[12], file, stream, segment.Context))
            return Error("Unavailable or unbound PT controller statement.\n");

        Result result{};
        std::vector<Step> steps;
        const auto* gap = segment.Bind();
        if (!gap)
        {
            const auto& code = segment.Code->Bytes;
            std::string frame(reinterpret_cast<const char*>(&segment.Request), sizeof(Input));
            frame.append(reinterpret_cast<const char*>(code.data()), code.size());
            ParserWorkerRequest request;
            request.Executable = exe.Path;
            request.ExpectedExecutableSha256 = exe.Sha256;
            request.Arguments = {L"--pt-worker", stream.Sha256};
            request.ReadOnlyFiles = {stream.Handle()};
            request.StandardInput = frame;
            request.TimeoutMs = 15000;
            request.OutputLimit = MaxReply;
            const auto worker = RunParserWorker(request);
            if (worker.Status != L"exited" || !worker.SandboxVerified || worker.ExitCode != 0 ||
                !Accept(worker.Output, segment, stream.Bytes(), result, steps))
                return Error("Isolated PT replay failed or returned an invalid result.\n");
            gap = GapName(result.Reason);
            if (!gap)
            {
                request.Arguments[0] = L"--pt-check";
                const auto independent = RunParserWorker(request);
                Result second{};
                std::vector<Step> walk;
                if (independent.Status != L"exited" || !independent.SandboxVerified || independent.ExitCode != 0 ||
                    !Accept(independent.Output, segment, stream.Bytes(), second, walk))
                    return Error("Independent PT check unavailable or invalid.\n");
                if (worker.Output != independent.Output)
                {
                    steps.clear();
                    gap = L"independent_decode_disagreement";
                }
            }
        }

        const auto text = Report(file, stream, exe, segment, binding, gap, result, steps);
        const auto digest = Digest(text);
        if (text.empty() || text.size() > 2 * 1024 * 1024 || !Hash(digest) ||
            !file.Unchanged() || !stream.Unchanged() || (binding && !binding->File.Unchanged()) ||
            !exe.Unchanged() || !exe.PathNamesFile())
            return Error("Inputs changed or report unavailable.\n");
        const bool match = !check || digest == argv[end + 1];
        const auto receipt = std::string("{\"schema\":\"kn.intel_pt_replay.") +
            (binding ? "v2" : "v1") + "\",\"report_sha256\":\"" +
            mcpjson::WideToUtf8(digest) + "\",\"matched\":" + (!check ? "null" : match ? "true" : "false") +
            ",\"report\":" + text + "}\n";
        if (!Write(output, receipt.data(), receipt.size())) return 2;
        return gap || !match ? 1 : 0;
    }
}

int wmain(int argc, wchar_t** argv)
{
    try
    {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        if (argc == 4 && std::wstring(argv[1]) == L"--pt-worker") return Worker(argv[2], argv[3], false);
        if (argc == 4 && std::wstring(argv[1]) == L"--pt-check") return Worker(argv[2], argv[3], true);
        return Run(argc, argv);
    }
    catch (...) { return 2; }
}
