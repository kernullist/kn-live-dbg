// Direct controls only. This executable accepts no recordings or paths.
#include "Series.h"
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

    void SeriesControls()
    {
        const auto row = [](char digit, unsigned bytes) {
            return "{\"segment_sha256\":\"" + std::string(64, digit) + "\",\"pt_stream_bytes\":\"" +
                std::to_string(bytes) + "\"}";
        };
        const std::string prefix = "{\"schema\":\"kn.intel_pt_series.v1\",\"pt_stream_sha256\":\"" +
            std::string(64, '1') + "\",\"pt_segments\":[";
        const auto pair = prefix + row('a', 91) + "," + row('b', 103) + "]}";
        SeriesIndex index;
        Require(index.Parse(pair) && index.Bytes == 194 && index.Parts.size() == 2);
        Require(index.Parts[0].Offset == 0 && index.Parts[1].Offset == 91 && index.Parts[1].Bytes == 103);
        for (size_t n = 0; n < pair.size(); ++n)
            Require(!SeriesIndex{}.Parse(pair.substr(0, n)));
        for (const auto bytes : {0u, 65537u, UINT32_MAX})
            Require(!SeriesIndex{}.Parse(prefix + row('a', 91) + "," + row('b', bytes) + "]}"));
        Require(!SeriesIndex{}.Parse(prefix + row('a', 91) + "," + row('a', 103) + "]}"));
        Require(!SeriesIndex{}.Parse(prefix + row('a', 91) + "," + row('A', 103) + "]}"));
        Require(SeriesIndex{}.Parse(pair + std::string(MaxSeriesIndex - pair.size(), ' ')));
        Require(!SeriesIndex{}.Parse(pair + std::string(MaxSeriesIndex - pair.size() + 1, ' ')));

        Segment a, b;
        Timeline parts{&a, &b};
        a.Context.ClockDomain = b.Context.ClockDomain = L"intel_pt_tsc";
        a.Context.Samples.resize(2);
        b.Context.Samples.resize(2);
        a.Context.Spaces.resize(1);
        b.Context.Spaces.resize(1);
        auto& left = a.Context.Samples.back();
        auto& right = b.Context.Samples.front();
        left.Tick = right.Tick = 7;
        left.Cpu = right.Cpu = 0;
        left.Sequence = UINT64_MAX - 1;
        right.Sequence = UINT64_MAX;
        bool partial = false;
        Require(!Boundary(parts, 1, false, partial).empty() && !partial);
        const auto omitted = Boundary(parts, 1, false, partial, true);
        Require(partial && omitted.find(L"[\"capture_segment_gap\"]") != omitted.npos);
        partial = false;
        Require(MissingRanges({true, 2, {1, 2}}) == L"[]");
        Require(MissingRanges({false, 9, {2, 5, 6}}) ==
            L"[{\"first\":\"1\",\"last\":\"1\"},{\"first\":\"3\",\"last\":\"4\"},{\"first\":\"7\",\"last\":\"9\"}]");
        Require(MissingRanges({true, UINT64_MAX, {1, UINT64_MAX}}) ==
            L"[{\"first\":\"2\",\"last\":\"18446744073709551614\"}]");
        Require(MissingRanges({true, UINT64_MAX, {1, 2}}) ==
            L"[{\"first\":\"3\",\"last\":\"18446744073709551615\"}]");
        left.Sequence = UINT64_MAX;
        right.Sequence = 1;
        const auto reversed = Boundary(parts, 1, false, partial);
        Require(partial && reversed.find(L"sequence_conflict") != reversed.npos &&
            reversed.find(L"\"pt_missing_samples\":null") != reversed.npos);
        right.Sequence = UINT64_MAX;
        left.Sequence = 1;
        const auto large = Boundary(parts, 1, false, partial);
        Require(large.find(L"18446744073709551613") != large.npos);
        b.Context.Loss.push_back({8, 10, L"gap"});
        Require(!ReportedLoss(parts, 5, 7) && ReportedLoss(parts, 7, 8));
        Require(ReportedLoss(parts, 10, 11) && !ReportedLoss(parts, 11, 12));
    }

    void ResumeControls()
    {
        Segment segment;
        TraceCodeVersion a, b;
        a.Bytes = {0x75, 2, 0x90, 0x90, 0x90, 0x90, 0x90};
        b.Bytes = {0x75, 3, 0x90, 0x90, 0x90, 0x90, 0x90};
        auto code = a.Bytes;
        code.insert(code.end(), b.Bytes.begin(), b.Bytes.end());
        segment.Code[0] = &a;
        segment.Code[1] = &b;
        auto& input = segment.Request;
        input = {0x1000, Protocol, 6, 94, 3, 0, 2, {
            {0x100000, 0x100000, 0x100006, 77, 99, 0, 7},
            {0x100000, 0x100000, 0x100006, 110, 132, 7, 7}}};
        auto raw = Recording();
        raw.resize(raw.size() - 2);
        raw.insert(raw.end(), {0x19, 110, 0, 0, 0, 0, 0, 0, 0xd1, 0, 0, 16, 0, 0, 0, 0, 0, 6,
            0x19, 132, 0, 0, 0, 0, 0, 0, 0xdd, 6, 0, 16, 0, 0, 0, 0, 0, 1, 2, 0x83});
        Result first{}, second{};
        std::vector<Step> steps, other;
        Require(ImageBytes(input) == code.size());
        Require(Decode(raw, input, code.data(), first, steps) && first.Reason == Gap::None);
        Require(CrossCheck(raw, input, code.data(), second, other) && Frame(first, steps) == Frame(second, other));
        Require(steps.size() == 5 && steps[0].Bytes[1] == 2 && steps[3].Bytes[1] == 3);
        Require(first.Windows[0].EndStep == 3 && first.Windows[0].DisableOffset == 63 &&
            first.Windows[1].EndStep == 5 && first.Windows[1].ResumeOffset == 72 && first.Windows[1].DisableOffset == 99);
        const auto accepts = [&](const Result& header, const std::vector<Step>& path) {
            Result receipt{};
            std::vector<Step> walk;
            return Accept(Frame(header, path), segment, raw.size(), receipt, walk, raw);
        };
        Require(accepts(first, steps));
        auto misplaced = first;
        --misplaced.Windows[0].DisableOffset;
        Require(!accepts(misplaced, steps));
        for (const auto offset : {24u, 25u, 46u, 47u, 63u, 64u, 65u, 72u, 73u, 82u, 83u, 99u})
        {
            raw[offset] ^= 1;
            Require(!accepts(first, steps));
            raw[offset] ^= 1;
        }
        auto stale = steps;
        stale[3] = steps[0];
        Require(!accepts(first, stale));
        for (const auto value : {0u, 1u, 2u, 4u, 5u, 6u, UINT32_MAX})
        {
            auto forged = first;
            forged.Windows[0].EndStep = value;
            Require(!accepts(forged, steps));
        }
        auto wrong = first;
        wrong.Windows[0].EndOutcome = 2;
        Require(!accepts(wrong, steps));
        for (const auto value : {0u, 71u, 74u, 100u, UINT32_MAX})
        {
            wrong = first;
            wrong.Windows[1].ResumeOffset = value;
            Require(!accepts(wrong, steps));
        }
        for (const auto value : {0u, 1u, 8u, static_cast<uint32_t>(MaxImage + 1), UINT32_MAX})
        {
            auto bad = input;
            bad.Windows[1].CodeOffset = value;
            Require(ImageBytes(bad) == (value == 0 ? 7u : 0u));
        }
        for (const auto count : {0u, 9u, UINT32_MAX})
        {
            auto bad = input;
            bad.WindowCount = count;
            Require(!Decode(raw, bad, code.data(), second, other));
            Require(!CrossCheck(raw, bad, code.data(), second, other));
        }
        for (size_t n = 1; n < raw.size(); ++n)
        {
            std::vector<uint8_t> partial(raw.begin(), raw.begin() + n);
            Require(Decode(partial, input, code.data(), second, other) && second.Reason != Gap::None && other.empty());
            Require(CrossCheck(partial, input, code.data(), second, other) && second.Reason != Gap::None && other.empty());
        }
    }

    void TargetControls()
    {
        Segment segment;
        TraceCodeVersion code;
        // Call to +4, explicit return to +2, direct jump to the end.
        code.Bytes = {0xff, 0xd0, 0xeb, 2, 0xc3, 0x90, 0x90};
        segment.Code[0] = &code;
        segment.Request = {0x1000, Protocol, 6, 94, 3, 0, 1, {{0x100000, 0x100000, 0x100006, 77, 99, 0, 7}}};
        const auto& input = segment.Request;
        auto raw = Recording();
        raw.erase(raw.begin() + 45);
        raw.insert(raw.begin() + 45, {0xcd, 4, 0, 16, 0, 0, 0, 0, 0, 0x2d, 2, 0});
        Result first{}, second{};
        std::vector<Step> steps, other;
        Require(Decode(raw, input, code.Bytes.data(), first, steps));
        Require(CrossCheck(raw, input, code.Bytes.data(), second, other));
        Require(first.Reason == Gap::None && first.Outcomes == 2 && first.Packets == 12 && steps.size() == 3);
        Require(Frame(first, steps) == Frame(second, other));
        Require(steps[0].Class == Kind::IndirectCall && steps[0].Target == 0x100004 &&
            steps[0].TipOffset == 45 && steps[0].TipBytes == 9);
        Require(steps[1].Class == Kind::ReturnTip && steps[1].Target == 0x100002 &&
            steps[1].TipOffset == 54 && steps[1].TipBytes == 3);
        const auto accepts = [&](const Result& header, const std::vector<Step>& path) {
            Result receipt{};
            std::vector<Step> walk;
            return Accept(Frame(header, path), segment, raw.size(), receipt, walk);
        };
        Require(accepts(first, steps));
        for (const auto value : {0u, 42u, 45u, 53u, 61u, UINT32_MAX})
        {
            auto forged = steps;
            forged[1].TipOffset = value;
            Require(!accepts(first, forged));
        }
        for (const auto value : {0u, 1u, 2u, 4u, 6u, 8u, 10u, UINT32_MAX})
        {
            auto forged = steps;
            forged[1].TipBytes = value;
            Require(!accepts(first, forged));
        }
        for (size_t i = 0; i < steps.size(); ++i)
        {
            auto forged = steps;
            forged[i].Target ^= 1;
            Require(!accepts(first, forged));
        }
        auto wrong = first;
        --wrong.Packets;
        Require(!accepts(wrong, steps));
        wrong = first;
        --wrong.Outcomes;
        Require(!accepts(wrong, steps));
        auto forged = steps;
        forged[1].Class = Kind::ReturnTnt;
        Require(!accepts(first, forged));
        forged = steps;
        forged[0].Class = Kind::Call;
        Require(!accepts(first, forged));
        // A valid prefix must never become a complete path by guessing a target.
        for (size_t n = 1; n < raw.size(); ++n)
        {
            std::vector<uint8_t> partial(raw.begin(), raw.begin() + n);
            Require(Decode(partial, input, code.Bytes.data(), first, steps) && first.Reason != Gap::None && steps.empty());
            Require(CrossCheck(partial, input, code.Bytes.data(), second, other) && second.Reason != Gap::None && other.empty());
        }

        // Two conditional outcomes separated by a TIP cannot occupy one TNT.
        code.Bytes = {0x75, 0, 0xff, 0xe0, 0x75, 0, 0x90};
        raw = Recording();
        raw.insert(raw.begin() + 46, {0x2d, 4, 0, 4});
        Require(Decode(raw, input, code.Bytes.data(), first, steps) && first.Reason == Gap::None);
        Require(CrossCheck(raw, input, code.Bytes.data(), second, other) && second.Reason == Gap::None);
        Require(steps.size() == 3 && first.Packets == 13 && first.Outcomes == 3 && steps[1].TipOffset == 46);
        Require(Frame(first, steps) == Frame(second, other) && accepts(first, steps));
        wrong = first;
        --wrong.Packets;
        Require(!accepts(wrong, steps));
        for (const auto offset : {43u, 53u})
        {
            forged = steps;
            forged[1].TipOffset = offset;
            Require(!accepts(first, forged));
        }
    }
}

int main()
{
    using namespace intel_pt;
    Segment segment;
    TraceCodeVersion code;
    code.Bytes = {0x75, 2, 0x90, 0x90, 0x90, 0x90, 0x90};
    segment.Code[0] = &code;
    segment.Request = {0x1000, Protocol, 6, 94, 3, 0, 1, {{0x100000, 0x100000, 0x100006, 77, 99, 0, 7}}};
    const auto& input = segment.Request;
    auto raw = Recording();
    Result first{}, second{};
    std::vector<Step> steps, other;
    Require(Decode(raw, input, code.Bytes.data(), first, steps));
    Require(CrossCheck(raw, input, code.Bytes.data(), second, other));
    Require(first.Reason == Gap::None && first.Count == 3 && first.Packets == 11 && first.Outcomes == 1);
    const auto good = Frame(first, steps);
    Require(Frame(second, other) == good);

    const auto accepts = [&](const std::string& text)
    {
        Result result{};
        std::vector<Step> walk;
        return Accept(text, segment, raw.size(), result, walk);
    };
    Require(accepts(good));
    auto shortLedger = first;
    --shortLedger.Packets; // Mandatory header and trailer account for all ten.
    Require(!accepts(Frame(shortLedger, steps)));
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
    TargetControls();
    SeriesControls();
    ResumeControls();
    std::printf("Intel PT controls passed %u\n", checked);
}
