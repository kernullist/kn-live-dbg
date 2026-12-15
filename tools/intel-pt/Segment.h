#pragma once

#include "Flow.h"
#include "../../user/ExecutionTrace.h"
#include "../../user/TraceJsonFields.h"
#include "../../user/ContentHash.h"

#include <algorithm>
#include <cstring>

namespace intel_pt
{
    inline std::wstring Digest(const std::string& bytes)
    {
        ContentHash hash;
        return hash.Add(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()) ? hash.Finish() : L"";
    }

    struct Segment
    {
        ExecutionTrace Context;
        Input Request{};
        std::wstring Vendor;
        std::wstring StreamHash;
        const TraceCodeVersion* Code[MaxWindows]{};

        bool Parse(const std::string& raw)
        {
            using namespace trace_json;
            const auto json = mcpjson::Utf8ToWide(raw);
            Object envelope, cpu;
            std::wstring schema, mode;
            auto& in = Request;
            in.Version = Protocol;
            if (json.empty() || json.front() == 0xfeff || mcpjson::WideToUtf8(json) != raw ||
                !Members(json, {L"schema", L"pt_stream_sha256", L"pt_cpu", L"pt_vm_mode", L"context"}, &envelope) ||
                !Text(envelope[L"schema"], &schema) ||
                (schema != L"kn.intel_pt_segment.v1" && schema != L"kn.intel_pt_segment.v2") ||
                !Text(envelope[L"pt_stream_sha256"], &StreamHash, 64) ||
                !Text(envelope[L"pt_vm_mode"], &mode) || (mode != L"root" && mode != L"non_root") ||
                !Members(envelope[L"pt_cpu"], {L"vendor", L"family", L"model", L"stepping"}, &cpu) ||
                !Text(cpu[L"vendor"], &Vendor) || !Number(cpu[L"family"], &in.Family) || in.Family > UINT16_MAX ||
                !Number(cpu[L"model"], &in.Model) || in.Model > UINT8_MAX ||
                !Number(cpu[L"stepping"], &in.Stepping) || in.Stepping > UINT8_MAX) return false;
            in.NonRoot = mode == L"non_root";
            const auto& source = envelope[L"context"];
            if (!ParseExecutionTrace(source, &Context, nullptr) || Context.Etl ||
                Context.Kind != L"saved_context" || Context.Samples.size() < 2 || Context.Samples.size() % 2 ||
                Context.Samples.size() > 2 * MaxWindows || Resumed() != (schema == L"kn.intel_pt_segment.v2")) return false;
            Context.FileSha256 = Digest(mcpjson::WideToUtf8(source));
            return Context.FileSha256.size() == 64;
        }

        bool Resumed() const { return Context.Samples.size() > 2; }

        const wchar_t* Bind()
        {
            const auto& samples = Context.Samples;
            const auto& first = samples.front();
            const auto& last = samples.back();
            if (Vendor != L"GenuineIntel") return L"unsupported_cpu";
            if (Context.Vtl != 0u) return L"unsupported_vtl";
            if (Context.ClockDomain != L"intel_pt_tsc" || first.Tick >= last.Tick || last.Tick >= (1ull << 56))
                return L"clock_unresolved";
            if (Context.ReportedLost != 0ull || Context.SequenceGaps != 0 ||
                std::any_of(Context.Loss.begin(), Context.Loss.end(), [&](const auto& loss)
                    { return loss.FirstTick <= last.Tick && first.Tick <= loss.LastTick; })) return L"trace_loss";
            if (!first.Cpu || first.Cpu != last.Cpu) return L"cpu_migration_or_unknown";
            if (Context.Spaces.size() != 1) return L"address_space_unresolved";
            const auto& space = Context.Spaces.front();
            for (size_t i = 0; i < samples.size(); ++i)
            {
                const auto& sample = samples[i];
                if (i && samples[i-1].Tick >= sample.Tick) return L"clock_unresolved";
                if (sample.Cpu != first.Cpu) return L"cpu_migration_or_unknown";
                if (sample.Space != space.Id) return L"address_space_unresolved";
                if (!space.ProcessId || !space.ProcessCreateTime || !space.Epoch || !first.ThreadId ||
                    first.ThreadId != sample.ThreadId || first.ThreadCreateTime != sample.ThreadCreateTime ||
                    first.ThreadCreateTime < space.ProcessCreateTime) return L"lifetime_unresolved";
            }
            if (!space.RootIdentity || (space.RootIdentity & 4095) != 0) return L"address_space_unresolved";
            Request.Root = space.RootIdentity;
            Request.WindowCount = static_cast<uint32_t>(samples.size() / 2);
            uint32_t size = 0;
            for (uint32_t i = 0; i < Request.WindowCount; ++i)
            {
                const auto& a = samples[2*i];
                const auto& b = samples[2*i + 1];
                if (a.CodeVersion.empty() || a.CodeVersion != b.CodeVersion) return L"code_version_unresolved";
                const auto it = std::find_if(Context.Code.begin(), Context.Code.end(), [&](const auto& code)
                    { return code.Id == a.CodeVersion; });
                if (it == Context.Code.end() || it->Space != space.Id || it->FirstTick > a.Tick || it->LastTick < b.Tick ||
                    a.Ip < it->Base || a.Ip - it->Base >= it->Bytes.size() ||
                    b.Ip < it->Base || b.Ip - it->Base >= it->Bytes.size()) return L"code_version_unresolved";
                for (const auto& other : Context.Code)
                {
                    if (other.Id == it->Id || other.Space != space.Id ||
                        other.LastTick < a.Tick || other.FirstTick > b.Tick) continue;
                    const bool overlap = other.Base >= it->Base ? other.Base - it->Base < it->Bytes.size() :
                        it->Base - other.Base < other.Bytes.size();
                    if (overlap) return L"code_version_unresolved";
                }
                Code[i] = &*it;
                auto& w = Request.Windows[i];
                w = {it->Base, a.Ip, b.Ip, a.Tick, b.Tick, size, static_cast<uint32_t>(it->Bytes.size())};
                for (uint32_t j = 0; j < i; ++j)
                    if (Code[j] == Code[i]) { w.CodeOffset = Request.Windows[j].CodeOffset; break; }
                if (w.CodeOffset == size) size += w.CodeSize;
            }
            return ImageBytes(Request) ? nullptr : L"decoder_limit";
        }
    };

    inline const wchar_t* GapName(Gap reason)
    {
        switch (reason)
        {
        case Gap::None: return nullptr;
        case Gap::Cpu: return L"unsupported_cpu";
        case Gap::Sync: return L"missing_sync";
        case Gap::Packet: return L"invalid_packet";
        case Gap::Overflow: return L"trace_overflow";
        case Gap::Discontinuity: return L"trace_discontinuity";
        case Gap::Clock: return L"clock_unresolved";
        case Gap::Paging: return L"address_space_unresolved";
        case Gap::Mode: return L"mode_unresolved";
        case Gap::Boundary: return L"boundary_mismatch";
        case Gap::Code: return L"code_version_unresolved";
        case Gap::Decode: return L"decode_failed";
        case Gap::Budget: return L"decoder_limit";
        case Gap::UnusedDecisions: return L"unused_branch_decisions";
        case Gap::Unsupported: return L"unsupported_flow";
        case Gap::Target: return L"branch_target_unresolved";
        }
        return nullptr;
    }

    // Treat the child as untrusted. Never publish child-supplied strings or bytes.
    inline bool Accept(const std::string& raw, const Segment& segment, uint64_t length,
        Result& result, std::vector<Step>& steps, const std::vector<uint8_t>& recording = {})
    {
        if (length > MaxTrace || raw.size() < sizeof(result)) return false;
        std::memcpy(&result, raw.data(), sizeof(result));
        if (result.Version != Protocol || result.Count > MaxSteps || result.Packets > MaxPackets ||
            result.Outcomes > MaxSteps || result.Offset > length || result.Packets > result.Offset ||
            raw.size() != sizeof(result) + sizeof(Step) * result.Count) return false;
        if (result.Reason != Gap::None) return GapName(result.Reason) && !result.Count;
        if (!result.Count || result.Offset != length || !result.Packets) return false;

        const auto& request = segment.Request;
        if (!ImageBytes(request) || (request.WindowCount > 1 && recording.size() != length)) return false;
        // For resumed streams corroborate the reported marker offsets with
        // fixed expected bytes. Packet traversal stays inside the workers.
        const auto matches = [&](uint32_t offset, uint8_t tag, uint64_t value, size_t width) {
            return offset < recording.size() && width < recording.size() - offset &&
                recording[offset] == tag && !std::memcmp(recording.data() + offset + 1, &value, width);
        };
        steps.resize(result.Count);
        std::memcpy(steps.data(), raw.data() + sizeof(result), steps.size() * sizeof(Step));
        // PSB through PSBEND requires at least 43 bytes. Each additional
        // window needs a TSC and full TIP.PGE after the preceding TIP.PGD.
        uint32_t branches = 0, minPackets = 10 + 5 * (request.WindowCount - 1), begin = 0;
        for (uint32_t window = 0; window < request.WindowCount; ++window)
        {
            const auto& row = result.Windows[window];
            const auto& in = request.Windows[window];
            if (!segment.Code[window] || row.EndStep <= begin || row.EndStep > result.Count ||
                steps[begin].Ip != in.BeginIp || row.EndTscOffset > length || row.DisableOffset > length ||
                row.DisableOffset < row.EndTscOffset + 11 || row.ResumeOffset > length ||
                row.BeginTscOffset > length || row.BeginTscOffset + 8 > row.EndTscOffset) return false;
            if (request.WindowCount > 1 && (!matches(row.BeginTscOffset, 0x19, in.BeginTick, 7) ||
                !matches(row.EndTscOffset, 0x19, in.EndTick, 7) ||
                !matches(row.DisableOffset, 0x01, 0, 0))) return false;
            const auto& bytes = segment.Code[window]->Bytes;
            uint32_t tnt = 0, earliestTip = 43;
            if (window)
            {
                if (row.BeginTscOffset <= result.Windows[window-1].DisableOffset ||
                    row.ResumeOffset < row.BeginTscOffset + 8 || !matches(row.ResumeOffset, 0xd1, in.BeginIp, 8))
                    return false;
                earliestTip = row.ResumeOffset + 9;
            }
            else if (row.ResumeOffset || row.BeginTscOffset < 16) return false;
            for (size_t i = begin; i < row.EndStep; ++i)
            {
                const auto& step = steps[i];
                if (!step.Size || step.Size > 15 || step.Class > Kind::ReturnTnt || step.Ip < in.Base ||
                    step.Ip - in.Base >= bytes.size() || step.Size > bytes.size() - (step.Ip - in.Base) ||
                    std::memcmp(step.Bytes, bytes.data() + (step.Ip - in.Base), step.Size) != 0 ||
                    std::any_of(step.Bytes + step.Size, step.Bytes + sizeof(step.Bytes), [](uint8_t b) { return b != 0; }))
                    return false;
                const auto next = i + 1 == row.EndStep ? in.EndIp : steps[i+1].Ip;
                if ((step.Class == Kind::Other || step.Class == Kind::NotTaken) && next - step.Ip != step.Size) return false;
                if (UsesTip(step.Class))
                {
                    if (step.TipOffset < earliestTip || step.TipOffset > row.EndTscOffset ||
                        (step.TipBytes != 3 && step.TipBytes != 5 && step.TipBytes != 7 && step.TipBytes != 9) ||
                        step.TipBytes > row.EndTscOffset - step.TipOffset) return false;
                    earliestTip = step.TipOffset + step.TipBytes;
                    ++minPackets;
                    tnt = 0;
                }
                else if (step.TipOffset || step.TipBytes) return false;
                if (UsesTip(step.Class) || step.Class == Kind::ReturnTnt)
                {
                    if (step.Target != next || next < in.Base || next - in.Base >= bytes.size()) return false;
                }
                else if (step.Target) return false;
                if (UsesTnt(step.Class))
                {
                    if (tnt % 47 == 0) ++minPackets;
                    if (tnt % 6 == 0) ++earliestTip;
                    ++tnt;
                }
                if (UsesTnt(step.Class) || UsesTip(step.Class)) ++branches;
            }
            if (branches != row.EndOutcome || earliestTip > row.EndTscOffset) return false;
            begin = row.EndStep;
        }
        return begin == result.Count && branches == result.Outcomes && minPackets <= result.Packets &&
            result.Windows[request.WindowCount-1].DisableOffset + 3 <= length;
    }
}
