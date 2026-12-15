// Direct controls only. This executable accepts no recordings or paths.
#include "Segment.h"
#include <cstdio>
#include <cstdlib>

namespace
{
    using namespace intel_pt;
    unsigned checked = 0;

    void Require(bool ok)
    {
        if (!ok)
        {
            std::fprintf(stderr, "Intel PT control failed at %u\n", checked + 1);
            std::exit(1);
        }
        ++checked;
    }

    std::string Frame(const Result& result, const std::vector<Step>& steps)
    {
        std::string frame(reinterpret_cast<const char*>(&result), sizeof(result));
        for (const auto& row : steps) frame.append(reinterpret_cast<const char*>(&row), sizeof(row));
        return frame;
    }

    std::vector<uint8_t> Recording()
    {
        std::vector<uint8_t> raw;
        for (int i = 0; i < 8; ++i) raw.insert(raw.end(), {2, 0x82});
        raw.insert(raw.end(), {2, 0x43, 0, 1, 0, 0, 0, 0, 0x19, 77, 0, 0, 0, 0, 0, 0, 0x99, 1});
        raw.insert(raw.end(), {0xdd, 0, 0, 16, 0, 0, 0, 0, 0, 2, 0x23, 6, 0x19, 99, 0, 0, 0, 0, 0, 0});
        raw.insert(raw.end(), {0xdd, 6, 0, 16, 0, 0, 0, 0, 0, 1, 2, 0x83});
        return raw;
    }
}

int main()
{
    using namespace intel_pt;
    Segment segment;
    TraceCodeVersion code;
    code.Bytes = {0x75, 2, 0x90, 0x90, 0x90, 0x90, 0x90};
    segment.Code = &code;
    segment.Request = {0x100000, 0x1000, 0x100000, 0x100006, 77, 99, Protocol, 6, 94, 3, 0, 7};
    const auto& input = segment.Request;
    auto raw = Recording();
    Result first{}, second{};
    std::vector<Step> steps, other;
    Require(Decode(raw, input, code.Bytes.data(), first, steps));
    Require(CrossCheck(raw, input, code.Bytes.data(), second, other));
    Require(first.Reason == Gap::None && first.Count == 3 && first.Packets == 11 && first.Decisions == 1);
    const auto good = Frame(first, steps);
    Require(Frame(second, other) == good);

    const auto accepts = [&](const std::string& text)
    {
        Result result{};
        std::vector<Step> walk;
        return Accept(text, segment, raw.size(), result, walk);
    };
    Require(accepts(good));
    Require(!accepts(good + 'x'));
    for (size_t n = 0; n < good.size(); ++n) Require(!accepts(good.substr(0, n)));
    // All node bytes including the zero tail, lengths, and unknown class tags.
    for (size_t i = sizeof(Result); i < good.size(); ++i)
    {
        auto changed = good;
        changed[i] ^= char(0x40);
        Require(!accepts(changed));
    }
    for (const size_t offset : {0u, 4u, 8u, 12u, 16u, 20u})
    {
        auto changed = good;
        std::memset(changed.data() + offset, 0xff, 4);
        Require(!accepts(changed));
    }
    auto pending = first;
    pending.Reason = Gap::Overflow;
    Require(!accepts(Frame(pending, steps)));
    pending.Count = 0;
    Require(accepts(Frame(pending, {})));

    // Neither decoder can accept a proper prefix as an ended interval.
    for (size_t n = 1; n < raw.size(); ++n)
    {
        std::vector<uint8_t> partial(raw.begin(), raw.begin() + n);
        Require(Decode(partial, input, code.Bytes.data(), first, steps) && first.Reason != Gap::None && steps.empty());
        Require(CrossCheck(partial, input, code.Bytes.data(), second, other) && second.Reason != Gap::None && other.empty());
    }
    std::printf("Intel PT controls passed %u\n", checked);
}
