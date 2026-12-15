// Standalone, offline Intel PT replay. Only the AppContainer child calls libipt.
#include "Series.h"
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

    int Worker(const wchar_t* hash, const wchar_t* start, const wchar_t* length, const wchar_t* handle, bool independent)
    {
        uint64_t id = 0, offset = 0, count = 0;
        if (!IsRestrictedParserWorker() || !trace_json::Decimal(handle, &id) ||
            !trace_json::Decimal(start, &offset) || !trace_json::Decimal(length, &count) ||
            !count || count > MaxTrace) return 2;
        const auto file = reinterpret_cast<HANDLE>(id);
        LARGE_INTEGER size{};
        if (GetFileType(file) != FILE_TYPE_DISK || !GetFileSizeEx(file, &size) ||
            size.QuadPart <= 0 || size.QuadPart > MaxSeriesBytes || offset > size.LowPart ||
            count > size.LowPart - offset) return 2;
        std::vector<uint8_t> bytes(static_cast<size_t>(count));
        DWORD received = 0;
        if (!approved_file::ReadAt(file, offset, bytes.data(), static_cast<DWORD>(count), &received) || received != count ||
            ContentHash::Bytes(bytes) != hash) return 2;
        Input in{};
        static_assert(sizeof(Input) + MaxImage == ParserWorkerRequest::MaxInputBytes);
        std::array<uint8_t, MaxImage> code{};
        if (!Receive(&in, sizeof(in))) return 2;
        const auto bytesNeeded = ImageBytes(in);
        if (!bytesNeeded || !Receive(code.data(), bytesNeeded)) return 2;
        Result result{};
        std::vector<Step> steps;
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        const bool ok = independent ? CrossCheck(bytes, in, code.data(), result, steps) :
            Decode(bytes, in, code.data(), result, steps);
        return ok && Write(output, &result, sizeof(result)) &&
            (steps.empty() || Write(output, steps.data(), steps.size() * sizeof(Step))) ? 0 : 2;
    }

    std::wstring Number(uint64_t n) { return Quote(std::to_wstring(n)); }

    bool ReadText(const SchemaArtifact& file, std::string& bytes)
    {
        bytes.resize(static_cast<size_t>(file.Bytes()));
        DWORD received = 0;
        return approved_file::ReadAt(file.Handle(), 0, bytes.data(), static_cast<DWORD>(bytes.size()), &received) &&
            received == bytes.size() && Digest(bytes) == file.Sha256;
    }

    struct StreamRange
    {
        HANDLE File = INVALID_HANDLE_VALUE;
        uint32_t Offset = 0, Bytes = 0;
        std::wstring Sha256;
    };

    struct ControllerBinding
    {
        SchemaArtifact File;
        etl_profile::StatementAuthority Key;
        std::wstring Session;

        bool Read(const wchar_t* path, const wchar_t* point, const wchar_t* session, std::vector<uint8_t>& token)
        {
            if (!etl_profile::ParseStatementAuthority(L"capture_controller", point, Key) ||
                !File.Open(path, etl_profile::MaxStatementBytes)) return false;
            token.resize(static_cast<size_t>(File.Bytes()));
            DWORD received = 0;
            if (!approved_file::ReadAt(File.Handle(), 0, token.data(), static_cast<DWORD>(token.size()), &received) ||
                received != token.size() || ContentHash::Bytes(token) != File.Sha256) return false;
            Session = session;
            return true;
        }

        bool Verify(const wchar_t* path, const wchar_t* point, const wchar_t* session,
            const SchemaArtifact& file, const StreamRange& stream, const ExecutionTrace& trace)
        {
            std::vector<uint8_t> token;
            if (!Read(path, point, session, token)) return false;
            return etl_profile::VerifyProcessorTraceStatement(token, Key, {
                Session, trace.SourceId, trace.Producer, trace.TargetId, trace.BootId, trace.VmId,
                file.Sha256, stream.Sha256, trace.FileSha256, file.Bytes(), stream.Bytes});
        }

        std::wstring Json() const
        {
            return L"{\"capture_controller_statement_authenticated\":true,\"session_id\":" + Quote(Session) +
                L",\"statement_file_sha256\":" + Quote(File.Sha256) + L",\"trusted_key_sha256\":" + Quote(Key.Sha256) + L"}";
        }
    };

    void AppendSteps(std::wstring& text, const std::vector<Step>& steps, const CodeWindow& active,
        size_t begin, size_t end, size_t& decision)
    {
        constexpr const wchar_t* labels[] = {L"other", L"call", L"jump", L"taken", L"not_taken",
            L"indirect_call", L"indirect_jump", L"return_tip", L"return_tnt"};
        for (size_t i = begin; i < end; ++i)
        {
            const auto& step = steps[i];
            if (i != begin) text += L",";
            text += L"{\"ip\":" + Number(step.Ip) + L",\"pt_code_offset\":" + Number(step.Ip - active.Base) +
                L",\"size\":" + Number(step.Size) + L",\"kind\":" + Quote(labels[static_cast<size_t>(step.Class)]) +
                L",\"pt_decision\":" + (UsesTnt(step.Class) ? Number(decision++) : L"null");
            if (UsesTip(step.Class) || step.Class == Kind::ReturnTnt)
                text += L",\"pt_target_ip\":" + Number(step.Target);
            if (UsesTip(step.Class))
                text += L",\"pt_tip_offset\":" + Number(step.TipOffset) + L",\"pt_tip_bytes\":" + Number(step.TipBytes);
            text += L"}";
        }
    }

    std::string Report(const SchemaArtifact& file, const StreamRange& stream, const SchemaArtifact& exe,
        const Segment& segment, const std::optional<ControllerBinding>& binding,
        const wchar_t* gap, const Result& result, const std::vector<Step>& steps)
    {
        const auto& in = segment.Request;
        std::wstring text = segment.Resumed() ? L"{\"schema\":\"kn.intel_pt_flow.v3\"" :
            binding ? L"{\"schema\":\"kn.intel_pt_flow.v2\"" : L"{\"schema\":\"kn.intel_pt_flow.v1\"";
        if (binding) text += L",\"pt_statement\":" + binding->Json();
        text += L",\"status\":";
        text += Quote(gap ? L"partial" : L"decoded") + L",\"gap\":" + (gap ? Quote(gap) : L"null");
        text += L",\"segment_sha256\":" + Quote(file.Sha256) + L",\"pt_stream_sha256\":" + Quote(stream.Sha256) +
            L",\"pt_stream_bytes\":" + Number(stream.Bytes) + L",\"pt_decoder_sha256\":" + Quote(exe.Sha256) +
            L",\"decoder\":\"libipt-2.2.1\",\"pt_cpu\":{\"vendor\":" + Quote(segment.Vendor) +
            L",\"family\":" + Number(in.Family) + L",\"model\":" + Number(in.Model) +
            L",\"stepping\":" + Number(in.Stepping) + L"},\"pt_vm_mode\":" + Quote(in.NonRoot ? L"non_root" : L"root");
        text += L",\"sideband\":" + ExecutionTracePageJson(segment.Context, 0, segment.Context.Samples.size());
        text += L",\"decoder_isolated\":";
        text += result.Version ? L"true" : L"false";
        text += L",\"raw_decoder_used\":";
        text += result.Version && result.Reason != Gap::Cpu ? L"true" : L"false";
        text += L",\"pt_cross_decoder\":\"Zydis-4.1.0\",\"pt_cross_check\":";
        text += Quote(!result.Version || result.Reason != Gap::None ? L"not_run" : steps.empty() ? L"disagreed" : L"matched");
        text += L",\"pt_checked_bytes\":" + Number(result.Offset) + L",\"pt_checked_packets\":" + Number(result.Packets);
        text += L",\"pt_reported_level\":" + Quote(gap ? L"unqualified" : L"X3") +
            L",\"verified_level\":\"unqualified\",\"collector_authenticated\":false,\"runtime_mapping_verified\":false"
            L",\"execution_observed\":false,\"control_flow_observed\":false,\"write_observed\":false"
            L",\"actor_attributed\":false,\"continuous_execution\":false,\"live_backend_opened\":false"
            L",\"pt_steps\":[";
        size_t decision = 0;
        if (!segment.Resumed()) AppendSteps(text, steps, in.Windows[0], 0, steps.size(), decision);
        else
        {
            // Never flatten two enabled windows into an apparently continuous path.
            text += L"],\"pt_window_count\":" + Number(segment.Context.Samples.size() / 2) + L",\"pt_windows\":[";
            for (uint32_t i = 0; !steps.empty() && i < in.WindowCount; ++i)
            {
                const auto& window = in.Windows[i];
                const auto& row = result.Windows[i];
                if (i) text += L",";
                text += L"{\"index\":" + Number(i) + L",\"pt_from_tick\":" + Number(window.BeginTick) +
                    L",\"pt_to_tick\":" + Number(window.EndTick) +
                    L",\"pt_unobserved_ticks\":" + (i ? Number(window.BeginTick - in.Windows[i-1].EndTick) : L"null") +
                    L",\"pt_resume_offset\":" + (i ? Number(row.ResumeOffset) : L"null") +
                    L",\"pt_disable_offset\":" + Number(row.DisableOffset) +
                    L",\"pt_code_version\":" + Quote(segment.Code[i]->Id) +
                    L",\"pt_code_sha256\":" + Quote(segment.Code[i]->Sha256) +
                    L",\"pt_reported_level\":\"X3\",\"verified_level\":\"unqualified\""
                    L",\"continuous_execution\":false,\"pt_steps\":[";
                AppendSteps(text, steps, window, i ? result.Windows[i-1].EndStep : 0, row.EndStep, decision);
                text += L"]}";
            }
        }
        text += L"]}";
        return mcpjson::WideToUtf8(text);
    }

    struct Capture
    {
        SchemaArtifact File, Raw;
        StreamRange Stream;
        std::vector<uint8_t> WindowRecording;
        Segment Metadata;
        std::optional<ControllerBinding> Binding;
        const wchar_t* Gap = nullptr;
        std::string Text;
        std::wstring ReportHash;

        const char* Open(const wchar_t* path, const std::wstring& expected, const wchar_t* raw,
            const SchemaArtifact* packed = nullptr, const SeriesIndex::Member* part = nullptr, ContentHash* whole = nullptr)
        {
            if ((packed && !part) || (!packed && !raw) ||
                !File.Open(path, ExecutionTraceMaxBytes) || File.Sha256 != expected ||
                (!packed && !Raw.Open(raw, MaxTrace))) return "Unavailable input or different segment digest.\n";
            std::string bytes;
            if (!ReadText(File, bytes) || !Metadata.Parse(bytes) || !Hash(Metadata.StreamHash))
                return "Invalid segment or unrelated PT stream.\n";
            Stream = {packed ? packed->Handle() : Raw.Handle(), packed ? part->Offset : 0,
                part ? part->Bytes : static_cast<uint32_t>(Raw.Bytes()), Metadata.StreamHash};
            if (!packed && (Stream.Bytes != Raw.Bytes() || Stream.Sha256 != Raw.Sha256))
                return "Invalid segment or unrelated PT stream.\n";
            if (whole || Metadata.Resumed())
            {
                std::vector<uint8_t> buffer(Stream.Bytes);
                DWORD read = 0;
                if (!approved_file::ReadAt(Stream.File, Stream.Offset, buffer.data(), Stream.Bytes, &read) ||
                    read != Stream.Bytes || ContentHash::Bytes(buffer) != Stream.Sha256 ||
                    (whole && !whole->Add(buffer.data(), buffer.size()))) return "Invalid PT series member.\n";
                if (Metadata.Resumed()) WindowRecording = std::move(buffer);
            }
            return nullptr;
        }

        bool Verify(const wchar_t* path, const wchar_t* key, const wchar_t* session)
        {
            return Binding.emplace().Verify(path, key, session, File, Stream, Metadata.Context);
        }

        bool Unchanged()
        {
            return File.Unchanged() && (Raw.Handle() == INVALID_HANDLE_VALUE || Raw.Unchanged()) &&
                (!Binding || Binding->File.Unchanged());
        }
    };

    const char* Replay(Capture& member, const SchemaArtifact& exe, const Timeline& timeline)
    {
        auto& segment = member.Metadata;
        const auto& stream = member.Stream;
        Result result{};
        std::vector<Step> steps;
        auto& gap = member.Gap;
        gap = segment.Bind();
        if (!gap && !timeline.empty()) gap = ConflictingEvidence(timeline, segment);
        if (!gap)
        {
            std::string frame(reinterpret_cast<const char*>(&segment.Request), sizeof(Input));
            for (uint32_t i = 0; i < segment.Request.WindowCount; ++i)
            {
                if (segment.Request.Windows[i].CodeOffset != frame.size() - sizeof(Input)) continue;
                const auto& bytes = segment.Code[i]->Bytes;
                frame.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
            }
            if (frame.size() != sizeof(Input) + ImageBytes(segment.Request)) return "Invalid PT code frame.\n";
            ParserWorkerRequest request;
            request.Executable = exe.Path;
            request.ExpectedExecutableSha256 = exe.Sha256;
            request.Arguments = {L"--pt-worker", stream.Sha256, std::to_wstring(stream.Offset), std::to_wstring(stream.Bytes)};
            request.ReadOnlyFiles = {stream.File};
            request.StandardInput = frame;
            request.TimeoutMs = 15000;
            request.OutputLimit = MaxReply;
            const auto worker = RunParserWorker(request);
            if (worker.Status != L"exited" || !worker.SandboxVerified || worker.ExitCode != 0 ||
                !Accept(worker.Output, segment, stream.Bytes, result, steps, member.WindowRecording))
                return "Isolated PT replay failed or returned an invalid result.\n";
            gap = GapName(result.Reason);
            if (!gap)
            {
                request.Arguments[0] = L"--pt-check";
                const auto independent = RunParserWorker(request);
                Result second{};
                std::vector<Step> walk;
                if (independent.Status != L"exited" || !independent.SandboxVerified || independent.ExitCode != 0 ||
                    !Accept(independent.Output, segment, stream.Bytes, second, walk, member.WindowRecording))
                    return "Independent PT check unavailable or invalid.\n";
                if (worker.Output != independent.Output)
                {
                    steps.clear();
                    gap = L"independent_decode_disagreement";
                }
            }
        }

        if (!gap && segment.Resumed()) gap = L"tracing_disabled";
        member.Text = Report(member.File, stream, exe, segment, member.Binding, gap, result, steps);
        if (member.Text.empty() || member.Text.size() > 2 * 1024 * 1024) return "PT report unavailable.\n";
        member.ReportHash = Digest(member.Text);
        return Hash(member.ReportHash) ? nullptr : "PT report unavailable.\n";
    }

    int Publish(HANDLE output, const char* schema, const std::string& text, const std::wstring& digest,
        const wchar_t* expected, bool partial)
    {
        const bool match = !expected || digest == expected;
        const auto receipt = std::string("{\"schema\":\"") + schema + "\",\"report_sha256\":\"" +
            mcpjson::WideToUtf8(digest) + "\",\"matched\":" + (!expected ? "null" : match ? "true" : "false") +
            ",\"report\":" + text + "}\n";
        if (!Write(output, receipt.data(), receipt.size())) return 2;
        return partial || !match ? 1 : 0;
    }

    struct Series
    {
        SchemaArtifact Index, Packed;
        SeriesIndex Inventory;
        ControllerBinding OrderStatement;
        std::optional<etl_profile::ProcessorTraceInventory> Order;
        // Segment::Code and Timeline borrow from these fixed slots.
        std::array<Capture, MaxSegments> Members;
        Timeline Parts;

        int Prepare(HANDLE output, int argc, wchar_t** argv, const char* usage)
        {
            if (argc < 14 || (argc - 2) % 6 || static_cast<size_t>(argc - 2) / 6 > MaxSegments) return Error(usage);
            std::wstring rows;
            ContentHash whole;
            for (int pos = 2; pos < argc; pos += 6)
            {
                if (std::wstring(argv[pos]) != L"--segment" || std::wstring(argv[pos+2]) != L"--sha256" ||
                    !Hash(argv[pos+3]) || std::wstring(argv[pos+4]) != L"--pt") return Error(usage);
                auto& member = Members[Parts.size()];
                if (const auto failure = member.Open(argv[pos+1], argv[pos+3], argv[pos+5], nullptr, nullptr, &whole))
                    return Error(failure);
                if (!Parts.empty() && !SameSource(Parts.front()->Context, member.Metadata.Context))
                    return Error("Incompatible PT capture scope or clock.\n");
                Parts.push_back(&member.Metadata);
                if (!rows.empty()) rows += L",";
                rows += L"{\"segment_sha256\":" + Quote(member.File.Sha256) +
                    L",\"pt_stream_bytes\":" + Number(member.Stream.Bytes) + L"}";
            }
            const auto text = mcpjson::WideToUtf8(L"{\"schema\":\"kn.intel_pt_series.v1\",\"pt_stream_sha256\":" +
                Quote(whole.Finish()) + L",\"pt_segments\":[" + rows + L"]}\n");
            if (!Inventory.Parse(text)) return Error("Invalid or duplicate PT series member.\n");
            for (size_t i = 0; i < Parts.size(); ++i)
                if (!Members[i].Unchanged()) return Error("PT series member changed.\n");
            return Write(output, text.data(), text.size()) ? 0 : 2;
        }

        std::string ReportJson(const SchemaArtifact& exe, bool& partial) const
        {
            std::wstring boundaries;
            size_t decoded = 0;
            for (size_t i = 0; i < Parts.size(); ++i)
            {
                if (!Members[i].Gap) ++decoded;
                if (!i) continue;
                if (i != 1) boundaries += L",";
                const bool skipped = Order && Order->Ordinals[i] - Order->Ordinals[i-1] > 1;
                boundaries += Boundary(Parts, i, Members[i-1].Gap || Members[i].Gap, partial, skipped);
            }
            if (decoded != Parts.size() || (Order && (!Order->Completed || Order->SegmentCount != Parts.size())))
                partial = true;
            std::wstring head = Order ? L"{\"schema\":\"kn.intel_pt_series_flow.v2\",\"status\":" :
                L"{\"schema\":\"kn.intel_pt_series_flow.v1\",\"status\":";
            head += Quote(partial ? L"partial" : L"decoded") + L",\"pt_series_sha256\":" + Quote(Index.Sha256) +
                L",\"pt_stream_sha256\":" + Quote(Inventory.StreamHash) + L",\"pt_stream_bytes\":" + Number(Inventory.Bytes) +
                L",\"pt_decoder_sha256\":" + Quote(exe.Sha256) + L",\"pt_segment_count\":" + Number(Parts.size()) +
                L",\"pt_decoded_count\":" + Number(decoded) + L",\"pt_all_statements_authenticated\":";
            head += Members[0].Binding ? L"true" : L"false";
            head += Order ? L",\"pt_series_order_authenticated\":true" : L",\"pt_series_order_authenticated\":false";
            if (Order)
            {
                head += L",\"pt_series_statement\":" + OrderStatement.Json() +
                    L",\"pt_capture_stop\":" + Quote(Order->Completed ? L"completed" : L"interrupted") +
                    L",\"pt_capture_segment_count\":" + Number(Order->SegmentCount) +
                    L",\"pt_missing_segments\":" + Number(Order->SegmentCount - Parts.size()) +
                    L",\"pt_missing_ranges\":" + MissingRanges(*Order);
            }
            head += L",\"verified_level\":\"unqualified\""
                L",\"collector_authenticated\":false,\"runtime_mapping_verified\":false,\"execution_observed\":false"
                L",\"control_flow_observed\":false,\"write_observed\":false,\"actor_attributed\":false"
                L",\"continuous_execution\":false,\"live_backend_opened\":false,\"pt_boundaries\":[" +
                boundaries + L"],\"pt_segments\":[";
            auto text = mcpjson::WideToUtf8(head);
            for (size_t i = 0; i < Parts.size(); ++i)
            {
                if (i) text += ",";
                text += "{\"index\":\"" + std::to_string(i) + "\"";
                if (Order) text += ",\"pt_capture_ordinal\":\"" + std::to_string(Order->Ordinals[i]) + "\"";
                text += ",\"pt_stream_offset\":\"" + std::to_string(Inventory.Parts[i].Offset) + "\",\"report_sha256\":\"" +
                    mcpjson::WideToUtf8(Members[i].ReportHash) + "\",\"report\":";
                text += Members[i].Text;
                text += "}";
            }
            return text + "]}";
        }

        int Run(HANDLE output, SchemaArtifact& exe, int end, wchar_t** argv, const wchar_t* check, const char* usage)
        {
            std::string raw;
            if (!Index.Open(argv[2], MaxSeriesIndex) || Index.Sha256 != argv[4] || !ReadText(Index, raw) ||
                !Inventory.Parse(raw)) return Error("Invalid or unavailable PT index.\n");

            int pos = 5;
            const auto flag = [&](const wchar_t* name) { return pos + 1 < end && std::wstring(argv[pos]) == name; };
            const wchar_t* key = nullptr;
            const wchar_t* session = nullptr;
            const wchar_t* statement = nullptr;
            const wchar_t* statementPin = nullptr;
            if (flag(L"--controller"))
            {
                key = argv[pos + 1];
                pos += 2;
                if (!flag(L"--session")) return Error(usage);
                session = argv[pos + 1];
                pos += 2;
                if (flag(L"--series-statement"))
                {
                    statement = argv[pos + 1];
                    pos += 2;
                    if (!flag(L"--statement-sha256") || !Hash(argv[pos + 1])) return Error(usage);
                    statementPin = argv[pos + 1];
                    pos += 2;
                }
            }
            const bool packed = flag(L"--packed-pt");
            if (packed)
            {
                if (!Packed.Open(argv[pos + 1], MaxSeriesBytes) || Packed.Bytes() != Inventory.Bytes ||
                    Packed.Sha256 != Inventory.StreamHash) return Error("Unavailable or unrelated packed PT stream.\n");
                pos += 2;
            }
            ContentHash whole;
            for (const auto& pin : Inventory.Parts)
            {
                if (!flag(L"--segment")) return Error(usage);
                const auto* path = argv[pos + 1];
                pos += 2;
                const wchar_t* file = nullptr;
                if (!packed)
                {
                    if (!flag(L"--pt")) return Error(usage);
                    file = argv[pos + 1];
                    pos += 2;
                }
                auto& member = Members[Parts.size()];
                if (const auto failure = member.Open(path, pin.Digest, file, packed ? &Packed : nullptr, &pin, &whole))
                    return Error(failure);
                if (key)
                {
                    if (!flag(L"--statement")) return Error(usage);
                    if (!member.Verify(argv[pos + 1], key, session))
                        return Error("Unavailable or unbound PT controller statement.\n");
                    pos += 2;
                }
                if (!Parts.empty() && !SameSource(Parts.front()->Context, member.Metadata.Context))
                    return Error("Incompatible PT capture scope or clock.\n");
                Parts.push_back(&member.Metadata);
            }
            if (pos != end) return Error(usage);
            if (whole.Finish() != Inventory.StreamHash) return Error("PT stream digest mismatch.\n");

            if (statement)
            {
                std::vector<uint8_t> token;
                if (!OrderStatement.Read(statement, key, session, token) || OrderStatement.File.Sha256 != statementPin)
                    return Error("Unavailable or different PT series statement.\n");
                std::vector<std::wstring> hashes;
                for (size_t i = 0; i < Parts.size(); ++i) hashes.push_back(Members[i].Binding->File.Sha256);
                Order = etl_profile::VerifyProcessorTraceInventory(token, OrderStatement.Key,
                    OrderStatement.Session, Index.Sha256, hashes);
                if (!Order) return Error("Invalid or unbound PT series statement.\n");
            }

            // No worker starts until all member leases, signatures and ranges agree.
            for (size_t i = 0; i < Parts.size(); ++i)
                if (const auto failure = Replay(Members[i], exe, Parts)) return Error(failure);
            bool partial = false;
            const auto text = ReportJson(exe, partial);
            const auto digest = Digest(text);
            if (text.empty() || !Hash(digest) || !Index.Unchanged() || (packed && !Packed.Unchanged()) ||
                (Order && !OrderStatement.File.Unchanged()) || !exe.Unchanged() || !exe.PathNamesFile())
                return Error("Inputs changed or series report unavailable.\n");
            for (size_t i = 0; i < Parts.size(); ++i)
                if (!Members[i].Unchanged()) return Error("PT series member changed.\n");
            return Publish(output, Order ? "kn.intel_pt_series_replay.v2" : "kn.intel_pt_series_replay.v1",
                text, digest, check, partial);
        }
    };

    int Run(int argc, wchar_t** argv)
    {
        const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
        if (!IsLocalConsoleOrPipe(output)) return 2;
        constexpr char usage[] =
            "KnPtReplay --segment FILE --sha256 HEX --pt STREAM "
            "[--statement FILE --controller POINT --session UUID] [--check-report HEX]\n"
            "KnPtReplay --prepare-series (--segment FILE --sha256 HEX --pt STREAM)...\n"
            "KnPtReplay --series INDEX --sha256 HEX [--controller POINT --session UUID "
            "[--series-statement FILE --statement-sha256 HEX]] [--packed-pt FILE] "
            "(--segment FILE [--pt STREAM] [--statement FILE])... [--check-report HEX]\n"
            "KnPtReplay --capabilities\n";
        if (argc == 2 && std::wstring(argv[1]) == L"--help") return Write(output, usage, sizeof(usage)-1) ? 0 : 2;
        if (argc == 2 && std::wstring(argv[1]) == L"--capabilities")
        {
            constexpr char capabilities[] =
                "{\"schema\":\"kn.intel_pt_capabilities.v1\",\"saved_segment\":\"compiled\","
                "\"saved_series\":\"compiled\",\"series_format\":\"kn.intel_pt_series.v1\","
                "\"series_statement_format\":\"kn.intel_pt_series_statement.v1\","
                "\"max_segments\":8,\"max_series_stream_bytes\":524288,"
                "\"resumed_format\":\"kn.intel_pt_segment.v2\",\"max_windows\":8,\"max_image_bytes\":7776,"
                "\"source_cpu\":\"not_probed\",\"host_pt\":\"not_probed\",\"live_collection\":\"unsupported\","
                "\"vmi\":\"unsupported\",\"format\":\"kn.intel_pt_segment.v1\",\"mode\":\"amd64\","
                "\"max_stream_bytes\":65536,\"max_instructions\":4096,\"max_packets\":8192,"
                "\"collector_authenticated\":false,\"live_backend_opened\":false}\n";
            return Write(output, capabilities, sizeof(capabilities)-1) ? 0 : 2;
        }
        if (argc >= 2 && std::wstring(argv[1]) == L"--prepare-series")
        {
            Series bundle;
            return bundle.Prepare(output, argc, argv, usage);
        }
        if (argc < 7 || !(argc & 1) || std::wstring(argv[3]) != L"--sha256" || !Hash(argv[4])) return Error(usage);
        const bool series = std::wstring(argv[1]) == L"--series";
        const auto* check = std::wstring(argv[argc-2]) == L"--check-report" ? argv[argc-1] : nullptr;
        const int end = check ? argc - 2 : argc;
        const bool withStatement = end == 13;
        if ((check && !Hash(check)) || (!series && ((end != 7 && !withStatement) ||
            std::wstring(argv[1]) != L"--segment" || std::wstring(argv[5]) != L"--pt" ||
            (withStatement && (std::wstring(argv[7]) != L"--statement" || std::wstring(argv[9]) != L"--controller" ||
                std::wstring(argv[11]) != L"--session"))))) return Error(usage);

        SchemaArtifact exe;
        std::vector<wchar_t> name(32768);
        const auto n = GetModuleFileNameW(nullptr, name.data(), static_cast<DWORD>(name.size()));
        if (!n || n >= name.size() || !exe.Open(name.data(), 64u << 20) || !exe.PinPath())
            return Error("Unavailable input or different segment digest.\n");
        if (series)
        {
            Series bundle;
            return bundle.Run(output, exe, end, argv, check, usage);
        }

        Capture member;
        if (const auto failure = member.Open(argv[2], argv[4], argv[6])) return Error(failure);
        if (withStatement && !member.Verify(argv[8], argv[10], argv[12]))
            return Error("Unavailable or unbound PT controller statement.\n");
        if (const auto failure = Replay(member, exe, {})) return Error(failure);
        if (!member.Unchanged() || !exe.Unchanged() || !exe.PathNamesFile())
            return Error("Inputs changed or report unavailable.\n");
        return Publish(output, member.Metadata.Resumed() ? "kn.intel_pt_replay.v3" :
            withStatement ? "kn.intel_pt_replay.v2" : "kn.intel_pt_replay.v1",
            member.Text, member.ReportHash, check, member.Gap != nullptr);
    }
}

int wmain(int argc, wchar_t** argv)
{
    try
    {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        if (argc == 6 && std::wstring(argv[1]) == L"--pt-worker") return Worker(argv[2], argv[3], argv[4], argv[5], false);
        if (argc == 6 && std::wstring(argv[1]) == L"--pt-check") return Worker(argv[2], argv[3], argv[4], argv[5], true);
        return Run(argc, argv);
    }
    catch (...) { return 2; }
}
