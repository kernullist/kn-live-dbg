// A second AppContainer reconstructs the same segment without libipt's
// packet reader, instruction decoder or the first worker's output.
#include "Flow.h"
#include <Zydis.h>
#include <cstring>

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

            bool Fup(uint64_t previous, uint64_t expected, bool first)
            {
                uint64_t value = 0;
                if (Take(0xdd)) return Read(8, value) && value == expected;
                if (Take(0x7d))
                {
                    if (!Read(6, value)) return false;
                    if (value & (1ull << 47)) value |= 0xffff000000000000ull;
                    return value == expected;
                }
                if (first) return false;
                const unsigned n = Take(0x3d) ? 2 : Take(0x5d) ? 4 : Take(0x9d) ? 6 : 0;
                if (!n || !Read(n, value)) return false;
                return ((previous & (UINT64_MAX << (n * 8))) | value) == expected;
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

        bool ReadSegment(Cursor& c, const Input& in, std::vector<uint8_t>& bits)
        {
            for (int i = 0; i < 8; ++i)
                if (!c.Take(0x02) || !c.Take(0x82)) return false;
            ++c.Packets;
            unsigned header = 0;
            uint64_t value = 0;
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
                    if ((header & 2) || !c.Read(7, value) || value != in.BeginTick) return false;
                    header |= 2;
                }
                else if (c.Take(0x99))
                {
                    if ((header & 4) || !(c.Take(1) || c.Take(5))) return false;
                    header |= 4;
                }
                else
                {
                    if ((header & 8) || !c.Fup(0, in.BeginIp, true)) return false;
                    header |= 8;
                }
            }
            if (!c.Next() || !c.Take(0x02) || !c.Take(0x23)) return false;
            for (;;)
            {
                if (!c.Next()) return false;
                if (c.Take(0x19)) break;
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
                    if (bits.size() == MaxSteps) return false;
                    bits.push_back((value & mask) != 0);
                }
            }
            return c.Read(7, value) && value == in.EndTick && c.Next() &&
                c.Fup(in.BeginIp, in.EndIp, false) && c.Next() && c.Take(0x01) &&
                c.Next() && c.Take(0x02) && c.Take(0x83) && c.Finished();
        }

        bool Walk(const Input& in, const uint8_t* code, const std::vector<uint8_t>& bits, std::vector<Step>& steps)
        {
            ZydisDecoder decoder{};
            if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) return false;
            auto ip = in.BeginIp;
            size_t used = 0;
            // A loop may visit the disable IP before the last recorded branch.
            // The terminal FUP follows every TNT packet in this profile.
            while (ip != in.EndIp || used != bits.size())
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
                if (category == ZYDIS_CATEGORY_COND_BR || category == ZYDIS_CATEGORY_UNCOND_BR ||
                    category == ZYDIS_CATEGORY_CALL)
                {
                    ZyanU64 target = 0;
                    if (!insn.operand_count_visible || operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
                        !operands[0].imm.is_relative ||
                        !ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &operands[0], ip, &target))) return false;
                    if (category == ZYDIS_CATEGORY_COND_BR)
                    {
                        if (used == bits.size()) return false;
                        step.Class = bits[used++] ? Kind::Taken : Kind::NotTaken;
                    }
                    else step.Class = category == ZYDIS_CATEGORY_CALL ? Kind::Call : Kind::Jump;
                    ip = step.Class == Kind::NotTaken ? ip + step.Size : target;
                }
                else
                {
                    if (category == ZYDIS_CATEGORY_RET || category == ZYDIS_CATEGORY_INTERRUPT ||
                        category == ZYDIS_CATEGORY_SYSCALL || category == ZYDIS_CATEGORY_SYSRET ||
                        category == ZYDIS_CATEGORY_INVALID) return false;
                    step.Class = Kind::Other;
                    ip += step.Size;
                }
                steps.push_back(step);
            }
            return !steps.empty() && used == bits.size();
        }
    }

    bool CrossCheck(const std::vector<uint8_t>& trace, const Input& input, const uint8_t* code,
        Result& result, std::vector<Step>& steps)
    {
        if (ZydisGetVersion() != 0x0004000100000000ull ||
            trace.empty() || trace.size() > MaxTrace || input.Version != Protocol ||
            !input.CodeSize || input.CodeSize > MaxCode) return false;
        result = {};
        result.Version = Protocol;
        steps.clear();
        Cursor cursor(trace);
        std::vector<uint8_t> decisions;
        if (!ReadSegment(cursor, input, decisions) || !Walk(input, code, decisions, steps))
        {
            steps.clear();
            result.Reason = Gap::Decode;
            return true;
        }
        result.Offset = static_cast<uint32_t>(trace.size());
        result.Count = static_cast<uint32_t>(steps.size());
        result.Packets = cursor.Packets;
        result.Decisions = static_cast<uint32_t>(decisions.size());
        return true;
    }
}
