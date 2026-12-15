#include "Flow.h"

// Use the static library. No runtime search for a decoder or trace image.
#define pt_export
#include <intel-pt.h>

#include <algorithm>
#include <cstring>
#include <memory>

namespace intel_pt
{
    namespace
    {
        struct Image
        {
            const Input& Request;
            const uint8_t* Code;
            uint32_t Window = 0;
            bool Miss = false;
        };

        int ReadCode(uint8_t* buffer, size_t size, const pt_asid* asid, uint64_t ip, void* context)
        {
            auto& image = *static_cast<Image*>(context);
            const auto& in = image.Request.Windows[image.Window];
            if (!asid || asid->cr3 != image.Request.Root || asid->vmcs != pt_asid_no_vmcs ||
                ip < in.Base || ip - in.Base >= in.CodeSize)
            {
                image.Miss = true;
                return -pte_nomap;
            }
            const auto offset = static_cast<size_t>(ip - in.Base);
            const auto count = (std::min)(size, in.CodeSize - offset);
            std::memcpy(buffer, image.Code + in.CodeOffset + offset, count);
            return static_cast<int>(count);
        }

        // Preserve packet order. Each TIP occupies one slot between TNT outcomes.
        struct Outcome
        {
            uint32_t TipOffset, TipBytes;
            bool Taken;
        };

        // Reject gaps and unsupported features even if libipt could synchronize
        // again later. Account for the whole stream, including trailing bytes.
        Gap Packets(const pt_config& config, const Input& in, Result& result, std::vector<Outcome>& outcomes)
        {
            std::unique_ptr<pt_packet_decoder, decltype(&pt_pkt_free_decoder)>
                decoder(pt_pkt_alloc_decoder(&config), pt_pkt_free_decoder);
            if (!decoder || pt_pkt_sync_set(decoder.get(), 0) < 0) { return Gap::Sync; }
            enum Phase { Start, Header, Body, EndIp, Disable, ResumeClock, ResumeIp, Stop, Done };
            Phase phase = Start;
            uint32_t window = 0;
            bool mode = false, paging = false, ip = false, time = false;
            const auto length = static_cast<uint32_t>(config.end - config.begin);
            while (result.Offset < length)
            {
                if (result.Packets >= MaxPackets) { return Gap::Budget; }
                pt_packet packet{};
                const auto read = pt_pkt_next(decoder.get(), &packet, sizeof(packet));
                if (read <= 0 || read != packet.size || packet.size > length - result.Offset) { return Gap::Packet; }
                const auto& data = packet.payload;
                auto& row = result.Windows[window];
                if (packet.type == ppt_ovf) { return Gap::Overflow; }
                if (packet.type != ppt_pad || phase == Start || phase == Done)
                {
                    switch (phase)
                    {
                    case Start:
                        if (packet.type != ppt_psb) { return Gap::Sync; }
                        phase = Header;
                        break;
                    case Header:
                        switch (packet.type)
                        {
                        case ppt_mode:
                            if (mode || data.mode.leaf != pt_mol_exec ||
                                pt_get_exec_mode(&data.mode.bits.exec) != ptem_64bit) { return Gap::Mode; }
                            mode = true;
                            break;
                        case ppt_pip:
                            if (paging || data.pip.cr3 != in.Root || data.pip.nr != in.NonRoot) { return Gap::Paging; }
                            paging = true;
                            break;
                        case ppt_tsc:
                            if (time || data.tsc.tsc != in.Windows[0].BeginTick) { return Gap::Clock; }
                            row.BeginTscOffset = result.Offset;
                            time = true;
                            break;
                        case ppt_fup:
                            if (ip || (data.ip.ipc != pt_ipc_full && data.ip.ipc != pt_ipc_sext_48)) { return Gap::Boundary; }
                            ip = true;
                            break;
                        case ppt_psbend:
                            if (!time) { return Gap::Clock; }
                            if (!paging) { return Gap::Paging; }
                            if (!mode) { return Gap::Mode; }
                            if (!ip) { return Gap::Boundary; }
                            phase = Body;
                            break;
                        default: return Gap::Unsupported;
                        }
                        break;
                    case Body:
                        if (packet.type == ppt_tsc)
                        {
                            if (data.tsc.tsc != in.Windows[window].EndTick) { return Gap::Clock; }
                            row.EndTscOffset = result.Offset;
                            row.EndOutcome = static_cast<uint32_t>(outcomes.size());
                            phase = EndIp;
                        }
                        else if (packet.type == ppt_tnt_8 || packet.type == ppt_tnt_64)
                        {
                            if (!data.tnt.bit_size || data.tnt.bit_size > 47) { return Gap::Packet; }
                            if (data.tnt.bit_size > MaxSteps - outcomes.size()) { return Gap::Budget; }
                            for (unsigned bit = data.tnt.bit_size; bit; --bit)
                                outcomes.push_back({0, 0, ((data.tnt.payload >> (bit - 1)) & 1) != 0});
                        }
                        else if (packet.type == ppt_tip)
                        {
                            if (data.ip.ipc == pt_ipc_suppressed) return Gap::Target;
                            if (outcomes.size() == MaxSteps) return Gap::Budget;
                            outcomes.push_back({result.Offset, packet.size, false});
                        }
                        else if (packet.type == ppt_pip) { return Gap::Paging; }
                        else if (packet.type == ppt_mode) { return Gap::Mode; }
                        else { return Gap::Unsupported; }
                        break;
                    case EndIp:
                        if (packet.type != ppt_fup || data.ip.ipc == pt_ipc_suppressed) { return Gap::Boundary; }
                        phase = Disable;
                        break;
                    case Disable:
                        if (packet.type != ppt_tip_pgd || data.ip.ipc != pt_ipc_suppressed) { return Gap::Boundary; }
                        row.DisableOffset = result.Offset;
                        phase = window + 1 == in.WindowCount ? Stop : ResumeClock;
                        break;
                    case ResumeClock:
                        if (packet.type != ppt_tsc || data.tsc.tsc != in.Windows[window+1].BeginTick)
                            return Gap::Clock;
                        result.Windows[window+1].BeginTscOffset = result.Offset;
                        phase = ResumeIp;
                        break;
                    case ResumeIp:
                        if (packet.type != ppt_tip_pge || data.ip.ipc != pt_ipc_full ||
                            data.ip.ip != in.Windows[window+1].BeginIp) return Gap::Boundary;
                        result.Windows[++window].ResumeOffset = result.Offset;
                        phase = Body;
                        break;
                    case Stop:
                        if (packet.type != ppt_stop) { return Gap::Discontinuity; }
                        phase = Done;
                        break;
                    case Done: return Gap::Discontinuity;
                    }
                }
                result.Offset += packet.size;
                ++result.Packets;
            }
            result.Outcomes = static_cast<uint32_t>(outcomes.size());
            return phase == Done ? Gap::None : Gap::Discontinuity;
        }

        // libipt reports the same instruction class for near direct and
        // indirect transfers. Only FF /2 and FF /4 consume a TIP here.
        Gap NearBranch(const pt_insn& insn, Step& step)
        {
            const bool call = insn.iclass == ptic_call;
            for (unsigned i = 0; i < insn.size; ++i)
            {
                const auto op = insn.raw[i];
                if ((op >= 0x40 && op <= 0x4f) || (op >= 0x64 && op <= 0x67) ||
                    op == 0x26 || op == 0x2e || op == 0x36 || op == 0x3e || op == 0xf2 || op == 0xf3) continue;
                if (op == 0xff && i + 1 < insn.size && ((insn.raw[i + 1] >> 3) & 7) == (call ? 2 : 4))
                    step.Class = call ? Kind::IndirectCall : Kind::IndirectJump;
                else if (call ? op == 0xe8 : (op == 0xe9 || op == 0xeb))
                    step.Class = call ? Kind::Call : Kind::Jump;
                else return Gap::Unsupported;
                return Gap::None;
            }
            return Gap::Decode;
        }

        Gap Instructions(const pt_config& config, Image& image, const std::vector<Outcome>& outcomes,
            Result& result, std::vector<Step>& steps)
        {
            const auto& in = image.Request;
            std::unique_ptr<pt_insn_decoder, decltype(&pt_insn_free_decoder)>
                decoder(pt_insn_alloc_decoder(&config), pt_insn_free_decoder);
            if (!decoder || pt_image_set_callback(pt_insn_get_image(decoder.get()), ReadCode, &image) < 0)
                return Gap::Decode;
            auto status = pt_insn_sync_set(decoder.get(), 0);
            bool enabled = false, paging = false, mode = false, disabled = false, stopped = false;
            size_t used = 0;
            while (status >= 0)
            {
                if (status & pts_event_pending)
                {
                    pt_event event{};
                    status = pt_insn_event(decoder.get(), &event, sizeof(event));
                    if (status < 0) { break; }
                    const bool initial = event.status_update && steps.empty();
                    const auto& data = event.variant;
                    if (event.type == ptev_enabled && !initial)
                    {
                        if (!disabled || stopped || event.status_update || image.Window + 1 >= in.WindowCount)
                            return Gap::Discontinuity;
                        // No byte from the new image is available to the
                        // instruction walk until the decoder reports enable.
                        ++image.Window;
                        disabled = false;
                        enabled = false;
                    }
                    const auto& active = in.Windows[image.Window];
                    if (!event.has_tsc || event.lost_mtc || event.lost_cyc ||
                        event.tsc != (initial || event.type == ptev_enabled ? active.BeginTick : active.EndTick))
                        return Gap::Clock;
                    switch (event.type)
                    {
                    case ptev_enabled:
                        if (enabled || event.ip_suppressed || data.enabled.ip != active.BeginIp) return Gap::Boundary;
                        enabled = true;
                        break;
                    case ptev_async_paging:
                        if (!initial || paging || data.async_paging.ip != active.BeginIp ||
                            data.async_paging.cr3 != in.Root || data.async_paging.non_root != in.NonRoot) return Gap::Paging;
                        paging = true;
                        break;
                    case ptev_exec_mode:
                        if (!initial || mode || data.exec_mode.mode != ptem_64bit ||
                            data.exec_mode.ip != active.BeginIp) return Gap::Mode;
                        mode = true;
                        break;
                    case ptev_async_disabled: {
                        auto& row = result.Windows[image.Window];
                        const auto begin = image.Window ? result.Windows[image.Window-1].EndStep : 0;
                        if (event.status_update || disabled || !enabled || steps.size() <= begin || !event.ip_suppressed ||
                            data.async_disabled.at != active.EndIp) return Gap::Boundary;
                        if (used != row.EndOutcome) return Gap::UnusedDecisions;
                        row.EndStep = static_cast<uint32_t>(steps.size());
                        for (size_t i = begin; i < steps.size(); ++i)
                            if (UsesTip(steps[i].Class) || steps[i].Class == Kind::ReturnTnt)
                                steps[i].Target = i + 1 == steps.size() ? active.EndIp : steps[i + 1].Ip;
                        disabled = true;
                        break;
                    }
                    case ptev_stop:
                        if (!disabled || stopped || event.status_update || image.Window + 1 != in.WindowCount)
                            return Gap::Discontinuity;
                        stopped = true;
                        break;
                    default: return Gap::Unsupported;
                    }
                    continue;
                }
                if (status & pts_eos)
                {
                    uint64_t end = 0;
                    if (!stopped || pt_insn_get_offset(decoder.get(), &end) < 0 ||
                        end != static_cast<uint64_t>(config.end - config.begin)) return Gap::Discontinuity;
                    if (image.Miss) return Gap::Code;
                    if (used != outcomes.size()) return Gap::UnusedDecisions;
                    return Gap::None;
                }
                if (!enabled || !paging || !mode || disabled) return Gap::Discontinuity;
                if (steps.size() == MaxSteps) return Gap::Budget;
                pt_insn insn{};
                status = pt_insn_next(decoder.get(), &insn, sizeof(insn));
                if (status < 0) break;
                if (insn.mode != ptem_64bit || insn.speculative || insn.truncated ||
                    !insn.size || insn.size > sizeof(insn.raw)) return Gap::Decode;
                const size_t limit = result.Windows[image.Window].EndOutcome;
                Step step{};
                step.Ip = insn.ip;
                step.Size = insn.size;
                switch (insn.iclass)
                {
                case ptic_other: step.Class = Kind::Other; break;
                case ptic_call:
                case ptic_jump:
                    if (const auto error = NearBranch(insn, step); error != Gap::None) return error;
                    break;
                case ptic_return:
                    if (used == limit) return Gap::Target;
                    if (outcomes[used].TipBytes) step.Class = Kind::ReturnTip;
                    else
                    {
                        if (!outcomes[used++].Taken) return Gap::Target;
                        step.Class = Kind::ReturnTnt;
                    }
                    break;
                case ptic_cond_jump:
                    if (used == limit || outcomes[used].TipBytes) return Gap::Discontinuity;
                    step.Class = outcomes[used++].Taken ? Kind::Taken : Kind::NotTaken;
                    break;
                default: return Gap::Unsupported;
                }
                if (UsesTip(step.Class))
                {
                    if (used == limit || !outcomes[used].TipBytes) return Gap::Target;
                    step.TipOffset = outcomes[used].TipOffset;
                    step.TipBytes = outcomes[used++].TipBytes;
                }
                std::memcpy(step.Bytes, insn.raw, insn.size);
                steps.push_back(step);
            }
            return image.Miss || status == -pte_nomap ? Gap::Code : Gap::Decode;
        }
    }

    bool Decode(std::vector<uint8_t>& trace, const Input& input, const uint8_t* code,
        Result& result, std::vector<Step>& steps)
    {
        const auto version = pt_library_version();
        if (version.major != 2 || version.minor != 2 || version.patch != 1 ||
            trace.empty() || trace.size() > MaxTrace || !ImageBytes(input) ||
            input.Family > UINT16_MAX || input.Model > UINT8_MAX || input.Stepping > UINT8_MAX) return false;
        pt_config config;
        pt_config_init(&config);
        config.begin = trace.data();
        config.end = trace.data() + trace.size();
        config.cpu = {pcv_intel, static_cast<uint16_t>(input.Family),
            static_cast<uint8_t>(input.Model), static_cast<uint8_t>(input.Stepping)};
        result = {};
        result.Version = Protocol;
        steps.clear();
        std::vector<Outcome> outcomes;
        result.Reason = pt_cpu_errata(&config.errata, &config.cpu) < 0 ?
            Gap::Cpu : Packets(config, input, result, outcomes);
        if (result.Reason == Gap::None)
        {
            Image image{input, code};
            result.Reason = Instructions(config, image, outcomes, result, steps);
        }
        if (result.Reason != Gap::None) steps.clear();
        result.Count = static_cast<uint32_t>(steps.size());
        return true;
    }
}
