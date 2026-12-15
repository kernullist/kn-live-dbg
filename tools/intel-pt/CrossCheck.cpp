// A second AppContainer reconstructs the same segment without libipt's
// packet reader, instruction decoder or the first worker's output.
#include "Flow.h"
#include <Zydis.h>
#include <cstring>
#include <deque>

namespace intel_pt
{
    namespace
    {
        class Cursor
        {
        public:
            explicit Cursor(const std::vector<uint8_t>& bytes) : Data(bytes) {}

            bool Take(uint8_t value)
            {
                if (Position == Data.size() || Data[Position] != value) return false;
                ++Position;
                return true;
            }

            bool Read(unsigned count, uint64_t& value)
            {
                if (count > 8 || count > Data.size() - Position) return false;
                value = 0;
                for (unsigned i = 0; i < count; ++i) value |= uint64_t{Data[Position++]} << (8 * i);
                return true;
            }

            uint32_t Offset() const { return static_cast<uint32_t>(Position); }
            bool Tip() const { return Position < Data.size() && (Data[Position] & 0x1f) == 0x0d; }

            // Only IP packets update this base. Direct branch destinations
            // and compressed returns do not participate in IP decompression.
            bool Address(uint8_t opcode, uint64_t& last, bool first = false)
            {
                uint64_t value = 0;
                if (Take(opcode | 0xc0)) return Read(8, last);
                if (Take(opcode | 0x60))
                {
                    if (!Read(6, value)) return false;
                    if (value & (1ull << 47)) value |= 0xffff000000000000ull;
                    last = value;
                    return true;
                }
                if (first) return false;
                const unsigned n = Take(opcode | 0x20) ? 2 : Take(opcode | 0x40) ? 4 : Take(opcode | 0x80) ? 6 : 0;
                if (!n || !Read(n, value)) return false;
                last = (last & (UINT64_MAX << (n * 8))) | value;
                return true;
            }

            uint32_t Packets = 0;

            bool Next()
            {
                while (Take(0)) ++Packets;
                return ++Packets <= MaxPackets && Position < Data.size();
            }

            bool Finished() const { return Position == Data.size(); }

        private:
            const std::vector<uint8_t>& Data;
            size_t Position = 0;
        };

        struct Branch
        {
            uint64_t Value; // A target address for TIP or one decision bit for TNT.
            uint32_t Offset, Size;
        };

        bool ReadSegment(Cursor& c, const Input& in, std::vector<Branch>& branches, Result& result)
        {
            for (int i = 0; i < 8; ++i)
                if (!c.Take(0x02) || !c.Take(0x82)) return false;
            ++c.Packets;
            unsigned header = 0;
            uint64_t value = 0, last = 0;
            while (header != 15)
            {
                if (!c.Next()) return false;
                if (c.Take(0x02))
                {
                    if ((header & 1) || !c.Take(0x43) || !c.Read(6, value) ||
                        value != ((in.Root >> 4) | in.NonRoot)) return false;
                    header |= 1;
                }
                else if (c.Take(0x19))
                {
                    if ((header & 2) || !c.Read(7, value) || value != in.Windows[0].BeginTick) return false;
                    result.Windows[0].BeginTscOffset = c.Offset() - 8;
                    header |= 2;
                }
                else if (c.Take(0x99))
                {
                    if ((header & 4) || !(c.Take(1) || c.Take(5))) return false;
                    header |= 4;
                }
                else
                {
                    if ((header & 8) || !c.Address(0x1d, last, true) || last != in.Windows[0].BeginIp) return false;
                    header |= 8;
                }
            }
            if (!c.Next() || !c.Take(0x02) || !c.Take(0x23)) return false;
            for (uint32_t window = 0; window < in.WindowCount; ++window)
            {
                auto& row = result.Windows[window];
                const auto& active = in.Windows[window];
                if (window)
                {
                    if (!c.Next()) return false;
                    row.BeginTscOffset = c.Offset();
                    if (!c.Take(0x19) || !c.Read(7, value) || value != active.BeginTick || !c.Next()) return false;
                    row.ResumeOffset = c.Offset();
                    if (!c.Take(0xd1) || !c.Read(8, last) || last != active.BeginIp) return false;
                }
                for (;;)
                {
                    if (!c.Next()) return false;
                    if (c.Take(0x19)) break;
                    if (c.Tip())
                    {
                        const auto offset = c.Offset();
                        if (branches.size() == MaxSteps || !c.Address(0x0d, last)) return false;
                        branches.push_back({last, offset, c.Offset() - offset});
                        continue;
                    }
                    if (c.Take(0x02))
                    {
                        if (!c.Take(0xa3) || !c.Read(6, value)) return false;
                    }
                    else
                    {
                        if (!c.Read(1, value) || (value & 1)) return false;
                        value >>= 1;
                    }
                    // Drop the high stop bit. Oldest decision comes first.
                    if (value < 2) return false;
                    uint64_t mask = 1;
                    while ((mask << 1) <= value) mask <<= 1;
                    while ((mask >>= 1) != 0)
                    {
                        if (branches.size() == MaxSteps) return false;
                        branches.push_back({(value & mask) != 0, 0, 0});
                    }
                }
                row.EndTscOffset = c.Offset() - 1;
                row.EndOutcome = static_cast<uint32_t>(branches.size());
                if (!c.Read(7, value) || value != active.EndTick || !c.Next() ||
                    !c.Address(0x1d, last) || last != active.EndIp || !c.Next()) return false;
                row.DisableOffset = c.Offset();
                if (!c.Take(0x01)) return false;
            }
            return c.Next() && c.Take(0x02) && c.Take(0x83) && c.Finished();
        }

        bool Walk(const CodeWindow& in, const uint8_t* code, const std::vector<Branch>& branches,
            size_t used, size_t end, std::vector<Step>& steps)
        {
            ZydisDecoder decoder{};
            if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) return false;
            auto ip = in.BeginIp;
            const auto first = steps.size();
            std::deque<uint64_t> returns;
            // A loop may visit the disable IP before the last recorded branch.
            while (ip != in.EndIp || used != end)
            {
                if (steps.size() == MaxSteps || ip < in.Base || ip - in.Base >= in.CodeSize) return false;
                const size_t offset = ip - in.Base;
                ZydisDecodedInstruction insn{};
                ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
                if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code + offset, in.CodeSize - offset, &insn, operands)) ||
                    !insn.length || insn.length > 15 || insn.length > in.CodeSize - offset) return false;
                Step step{};
                step.Ip = ip;
                step.Size = insn.length;
                std::memcpy(step.Bytes, code + offset, step.Size);
                const auto category = insn.meta.category;
                const auto next = ip + step.Size;
                const auto followTip = [&](Kind kind) {
                    if (used == end || !branches[used].Size) return false;
                    const auto& tip = branches[used++];
                    step.Class = kind;
                    step.TipOffset = tip.Offset;
                    step.TipBytes = tip.Size;
                    step.Target = tip.Value;
                    ip = step.Target;
                    return true;
                };
                if (category == ZYDIS_CATEGORY_COND_BR || category == ZYDIS_CATEGORY_UNCOND_BR ||
                    category == ZYDIS_CATEGORY_CALL)
                {
                    if (!insn.operand_count_visible) return false;
                    const bool call = category == ZYDIS_CATEGORY_CALL;
                    const auto& operand = operands[0];
                    if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    {
                        ZyanU64 target = 0;
                        if (!operand.imm.is_relative ||
                            !ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &operand, ip, &target))) return false;
                        if (category == ZYDIS_CATEGORY_COND_BR)
                        {
                            if (used == end || branches[used].Size) return false;
                            step.Class = branches[used++].Value ? Kind::Taken : Kind::NotTaken;
                        }
                        else step.Class = call ? Kind::Call : Kind::Jump;
                        ip = step.Class == Kind::NotTaken ? next : target;
                    }
                    else if (category == ZYDIS_CATEGORY_COND_BR || insn.meta.branch_type != ZYDIS_BRANCH_TYPE_NEAR ||
                        (operand.type != ZYDIS_OPERAND_TYPE_REGISTER && operand.type != ZYDIS_OPERAND_TYPE_MEMORY) ||
                        !followTip(call ? Kind::IndirectCall : Kind::IndirectJump)) return false;

                    // A relative call to the following instruction does not
                    // push the compression stack. An indirect call always does.
                    if (call && (step.Class == Kind::IndirectCall || ip != next))
                    {
                        if (returns.size() == 64) returns.pop_front();
                        returns.push_back(next);
                    }
                }
                else if (category == ZYDIS_CATEGORY_RET)
                {
                    if (insn.mnemonic != ZYDIS_MNEMONIC_RET || insn.meta.branch_type != ZYDIS_BRANCH_TYPE_NEAR ||
                        used == end) return false;
                    if (branches[used].Size)
                    {
                        if (!followTip(Kind::ReturnTip)) return false;
                    }
                    else
                    {
                        if (!branches[used++].Value || returns.empty()) return false;
                        step.Class = Kind::ReturnTnt;
                        ip = step.Target = returns.back();
                        returns.pop_back();
                    }
                }
                else
                {
                    if (category == ZYDIS_CATEGORY_INTERRUPT || category == ZYDIS_CATEGORY_SYSCALL ||
                        category == ZYDIS_CATEGORY_SYSRET ||
                        category == ZYDIS_CATEGORY_INVALID) return false;
                    step.Class = Kind::Other;
                    ip = next;
                }
                steps.push_back(step);
            }
            return steps.size() != first && used == end;
        }
    }

    bool CrossCheck(const std::vector<uint8_t>& trace, const Input& input, const uint8_t* code,
        Result& result, std::vector<Step>& steps)
    {
        if (ZydisGetVersion() != 0x0004000100000000ull ||
            trace.empty() || trace.size() > MaxTrace || !ImageBytes(input)) return false;
        result = {};
        result.Version = Protocol;
        steps.clear();
        Cursor cursor(trace);
        std::vector<Branch> branches;
        bool matched = ReadSegment(cursor, input, branches, result);
        for (uint32_t i = 0; matched && i < input.WindowCount; ++i)
        {
            const auto& w = input.Windows[i];
            auto& row = result.Windows[i];
            // Start a new return stack even if the same code is active again.
            matched = Walk(w, code + w.CodeOffset, branches, i ? result.Windows[i-1].EndOutcome : 0,
                row.EndOutcome, steps);
            row.EndStep = static_cast<uint32_t>(steps.size());
        }
        if (!matched)
        {
            steps.clear();
            result.Reason = Gap::Decode;
            return true;
        }
        result.Offset = static_cast<uint32_t>(trace.size());
        result.Count = static_cast<uint32_t>(steps.size());
        result.Packets = cursor.Packets;
        result.Outcomes = static_cast<uint32_t>(branches.size());
        return true;
    }
}
