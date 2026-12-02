#ifdef NDEBUG
#undef NDEBUG
#endif
#include "../user/EtlReadyStack.h"
#include <cassert>
#include <iostream>

using namespace etl_profile;

namespace
{
    struct Events
    {
        ReadyOrigin origin;
        EVENT_RECORD trigger{}, stack{};
        std::array<uint8_t, 16 + 193 * 8> bytes{};

        explicit Events(uint8_t width)
        {
            trigger.EventHeader.ProviderId = ThreadProvider;
            trigger.EventHeader.TimeStamp.QuadPart = 100;
            trigger.BufferContext.ProcessorNumber = 3;
            trigger.BufferContext.LoggerId = 2;
            origin.ready.at = EventRef(trigger, 8);
            origin.headerPid = origin.headerTid = UINT32_MAX;
            stack = trigger;
            stack.EventHeader.ProviderId = StackWalkProvider;
            stack.EventHeader.TimeStamp.QuadPart = 101;
            stack.EventHeader.EventDescriptor.Opcode = 32;
            stack.EventHeader.EventDescriptor.Version = 2;
            stack.EventHeader.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER |
                (width == 4 ? EVENT_HEADER_FLAG_32_BIT_HEADER : EVENT_HEADER_FLAG_64_BIT_HEADER);
            stack.UserData = bytes.data();
            stack.UserDataLength = static_cast<USHORT>(16 + width);
            Put(0, 100, 8);
            Put(8, 7, 4);
            Put(12, 11, 4);
            Put(16, 64, width);
        }
        void Put(size_t offset, uint64_t value, size_t n) { std::memcpy(bytes.data() + offset, &value, n); }
        ReadyStack Read(uint32_t n = 9, unsigned copies = 1) const
        {
            ReadyStack result;
            result.Observe(trigger, 8, origin);
            for (unsigned i = 0; i < copies; ++i) { result.Observe(stack, n + i, origin); }
            return result;
        }
    };

    void Expect(const ReadyStack& stack, const wchar_t* reason)
    {
        assert(!std::wcscmp(stack.Relation(true, false), reason));
    }
    void Check(uint8_t width)
    {
        Events e(width);
        ReadyStack decoded = e.Read();
        Expect(decoded, L"matched_inline_stack");
        assert(decoded.candidates[0].width == width && decoded.candidates[0].pid == 7 && decoded.candidates[0].tid == 11);
        assert(std::memcmp(decoded.candidates[0].bytes.data(), e.bytes.data(), e.stack.UserDataLength) == 0);
        assert(!std::wcscmp(decoded.Relation(false, false), L"trace_coverage_unqualified"));
        assert(!std::wcscmp(decoded.Relation(true, true), L"trace_coverage_unqualified"));
        Expect(e.Read(7), L"stack_precedes_trigger");
        Expect(e.Read(9, 0), L"no_matching_inline_stack");
        Expect(e.Read(9, 2), L"multiple_inline_stacks");
        Expect(e.Read(9, 5), L"stack_record_limit");
        auto alien = e.trigger;
        alien.BufferContext.ProcessorNumber++;
        decoded.Observe(alien, 10, e.origin);
        Expect(decoded, L"trigger_time_ambiguous");
        assert(decoded.firstOtherTrigger == 10);
        ReadyStack other;
        other.Observe(alien, 10, e.origin);
        Expect(other, L"trigger_time_ambiguous");
        e.stack.BufferContext.LoggerId++;
        Expect(e.Read(), L"no_matching_inline_stack");
        e.stack.BufferContext.LoggerId--;
        e.stack.BufferContext.ProcessorNumber++;
        Expect(e.Read(), L"stack_cpu_disagrees");
        e.stack.BufferContext.ProcessorNumber--;
        e.origin.headerPid = 6;
        Expect(e.Read(), L"stack_context_disagrees");
        e.origin.headerPid = 7;
        e.origin.headerTid = 12;
        Expect(e.Read(), L"stack_context_disagrees");
        e.origin.headerTid = 11;
        e.Put(0, 99, 8);
        Expect(e.Read(), L"no_matching_inline_stack");
        e.Put(0, 100, 8);
        e.stack.EventHeader.TimeStamp.QuadPart = 99;
        Expect(e.Read(), L"stack_precedes_trigger");
        e.stack.EventHeader.TimeStamp.QuadPart = 101;
        for (unsigned len : {8u, 16u, 17u, 16u + 193u * width})
        {
            e.stack.UserDataLength = static_cast<USHORT>(len);
            Expect(e.Read(), L"unsupported_frame_extent");
        }
        e.stack.UserDataLength = static_cast<USHORT>(16 + 192 * width);
        decoded = e.Read();
        Expect(decoded, L"matched_inline_stack");
        assert(decoded.candidates[0].count == 192);
        e.stack.EventHeader.EventDescriptor.Version++;
        Expect(e.Read(), L"unplaced_inline_stack");
        e.stack.EventHeader.EventDescriptor.Version--;
        e.stack.UserDataLength = 7;
        Expect(e.Read(), L"unplaced_inline_stack");
        e.stack.UserData = nullptr;
        Expect(e.Read(), L"unplaced_inline_stack");
    }

    void MapImages()
    {
        Events e(8);
        ImageIndex images;
        ScheduleHistory history;
        ImageEvent left{}, right{};
        images.names = {L'a'};
        left.nameUnits = 1;
        left.base = 32; left.size = 100; left.width = 8; left.logger = 2;
        left.opcode = 3; left.tick = 20; left.record = 3;
        right = left; right.opcode = 4; right.tick = 140; right.record = 16;
        auto report = [&]() {
            images.decoded = static_cast<uint32_t>(images.events.size());
            images.Sort();
            BuildIndex builds;
            builds.Sort(images);
            return e.Read().Json(e.origin, images, builds, ThreadIndex{}, history, true, false);
        };
        images.events = {left, right};
        assert(report().find(L"pid_zero_mapping_unqualified") != std::wstring::npos);
        e.Put(8, 0, 4);
        assert(report().find(L"\"rva\":32") != std::wstring::npos);
        e.Put(8, 7, 4);
        left.base |= 0xffff000000000000ull;
        right.base = left.base;
        e.Put(16, left.base + 32, 8);
        images.events = {left, right};
        assert(report().find(L"\"rva\":32") != std::wstring::npos);
        right.logger++;
        images.events = {left, right};
        assert(report().find(L"image_logger_conflict") != std::wstring::npos);
        right.logger--;
        left.pid = right.pid = 7;
        images.events = {left, right};
        assert(report().find(L"stack_thread_generation_unqualified") != std::wstring::npos);
        left.pid = right.pid = 0;
        images.events.push_back(left);
        images.events.push_back(right);
        assert(report().find(L"overlapping_address_spaces") != std::wstring::npos);
        history.PrepareProcessors(4);
        e.origin.cpuAtReady = {{50, 4, 3, 2, false}, EdgeKind::In, 0, 1};
        e.origin.source.witnesses.previousCpu = e.origin.cpuAtReady;
        auto& end = e.origin.source.end;
        end.cpu = 3; end.loggerId = 2; end.timestamp = 140; end.record = 12;
        assert(report().find(L"stack_cpu_context_conflict") != std::wstring::npos);
        e.Put(12, 0, 4);
        assert(report().find(L"matched_inline_stack") != std::wstring::npos);
    }
}

int main()
{
    Check(4);
    Check(8);
    MapImages();
    std::cout << "ReadyThread inline stack bounds, collisions and address spaces passed.\n";
}
