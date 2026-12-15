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
        const TraceCodeVersion* Code = nullptr;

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
                !Text(envelope[L"schema"], &schema) || schema != L"kn.intel_pt_segment.v1" ||
                !Text(envelope[L"pt_stream_sha256"], &StreamHash, 64) ||
                !Text(envelope[L"pt_vm_mode"], &mode) || (mode != L"root" && mode != L"non_root") ||
                !Members(envelope[L"pt_cpu"], {L"vendor", L"family", L"model", L"stepping"}, &cpu) ||
                !Text(cpu[L"vendor"], &Vendor) || !Number(cpu[L"family"], &in.Family) || in.Family > UINT16_MAX ||
                !Number(cpu[L"model"], &in.Model) || in.Model > UINT8_MAX ||
                !Number(cpu[L"stepping"], &in.Stepping) || in.Stepping > UINT8_MAX) return false;
            in.NonRoot = mode == L"non_root";
            const auto& source = envelope[L"context"];
            if (!ParseExecutionTrace(source, &Context, nullptr) || Context.Etl ||
                Context.Kind != L"saved_context" || Context.Samples.size() != 2) return false;
            Context.FileSha256 = Digest(mcpjson::WideToUtf8(source));
            return Context.FileSha256.size() == 64;
        }

        // Two producer snapshots must bracket the entire segment in one epoch.
        // Missing or conflicting observations never select bytes by VA alone.
        const wchar_t* Bind()
        {
            const auto& a = Context.Samples.front();
            const auto& b = Context.Samples.back();
            if (Vendor != L"GenuineIntel") return L"unsupported_cpu";
            if (Context.Vtl != 0u) return L"unsupported_vtl";
            if (Context.ClockDomain != L"intel_pt_tsc" || a.Tick >= b.Tick || b.Tick >= (1ull << 56))
                return L"clock_unresolved";
            if (Context.ReportedLost != 0ull || Context.SequenceGaps != 0 ||
                std::any_of(Context.Loss.begin(), Context.Loss.end(), [&](const auto& loss)
                    { return loss.FirstTick <= b.Tick && a.Tick <= loss.LastTick; })) return L"trace_loss";
            if (!a.Cpu || a.Cpu != b.Cpu) return L"cpu_migration_or_unknown";
            if (a.Space != b.Space || Context.Spaces.size() != 1) return L"address_space_unresolved";
            const auto& space = Context.Spaces.front();
            if (!space.ProcessId || !space.ProcessCreateTime || !space.Epoch || !a.ThreadId ||
                a.ThreadId != b.ThreadId || a.ThreadCreateTime != b.ThreadCreateTime ||
                a.ThreadCreateTime < space.ProcessCreateTime) return L"lifetime_unresolved";
            if (!space.RootIdentity || (space.RootIdentity & 4095) != 0) return L"address_space_unresolved";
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
            Code = &*it;
            Request.Base = Code->Base;
            Request.Root = space.RootIdentity;
            Request.BeginIp = a.Ip;
            Request.EndIp = b.Ip;
            Request.BeginTick = a.Tick;
            Request.EndTick = b.Tick;
            Request.CodeSize = static_cast<uint32_t>(Code->Bytes.size());
            return nullptr;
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
        Result& result, std::vector<Step>& steps)
    {
        if (!segment.Code || raw.size() < sizeof(result)) return false;
        std::memcpy(&result, raw.data(), sizeof(result));
        if (result.Version != Protocol || result.Count > MaxSteps || result.Packets > MaxPackets ||
            result.Outcomes > MaxSteps || result.Offset > length || result.Packets > result.Offset ||
            raw.size() != sizeof(result) + sizeof(Step) * result.Count) return false;
        if (result.Reason != Gap::None) return GapName(result.Reason) && !result.Count;
        if (!result.Count || result.Offset != length || !result.Packets) return false;

        const auto& in = segment.Request;
        const auto& bytes = segment.Code->Bytes;
        steps.resize(result.Count);
        std::memcpy(steps.data(), raw.data() + sizeof(result), sizeof(Step) * result.Count);
        if (steps.front().Ip != in.BeginIp) return false;
        // At minimum the header through PSBEND uses 43 bytes, and the
        // closing TSC, FUP, TIP.PGD and STOP need another 14.
        // There are ten mandatory packets outside the body. Between
        // successive TIPs, one TNT packet holds at most 47 decisions,
        // with at most six decisions per byte in either encoding.
        uint32_t branches = 0, tnt = 0, minPackets = 10, earliestTip = 43;
        for (size_t i = 0; i < steps.size(); ++i)
        {
            const auto& step = steps[i];
            if (!step.Size || step.Size > 15 || step.Class > Kind::ReturnTnt || step.Ip < in.Base ||
                step.Ip - in.Base >= bytes.size() || step.Size > bytes.size() - (step.Ip - in.Base) ||
                std::memcmp(step.Bytes, bytes.data() + (step.Ip - in.Base), step.Size) != 0 ||
                std::any_of(step.Bytes + step.Size, step.Bytes + sizeof(step.Bytes), [](uint8_t b) { return b != 0; }))
                return false;
            const auto next = i + 1 == steps.size() ? in.EndIp : steps[i+1].Ip;
            if ((step.Class == Kind::Other || step.Class == Kind::NotTaken) && next - step.Ip != step.Size) return false;
            if (UsesTip(step.Class))
            {
                if (step.TipOffset < earliestTip || step.TipOffset > length ||
                    (step.TipBytes != 3 && step.TipBytes != 5 && step.TipBytes != 7 && step.TipBytes != 9) ||
                    step.TipBytes + 14 > length - step.TipOffset) return false;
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
        return branches == result.Outcomes && minPackets <= result.Packets && earliestTip + 14 <= length;
    }
}
