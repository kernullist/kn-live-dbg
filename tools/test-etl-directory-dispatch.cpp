// Exercise the production fourth pass with controlled ETW payloads and record order.
#include "../user/EtlDirectoryDispatch.h"
#include "../user/EtlFileIoFields.h"
#include <array>
#include <iostream>
#include <stdexcept>

namespace
{
    using namespace etl_profile;
    using namespace etl_file_lifetime;
    constexpr uint32_t issuer = 31, emitter = 42, issuerPid = 7, emitterPid = 8;
    enum class Change { None, MissingOpening, RecycledIssuer, Replay, UnsupportedSwitch, DuplicateReady,
        UnknownReady, Dpc, Deferred, PartialHeader, WrongHeader, DifferentCpu, EqualTick, WrongLogger, CpuScope,
        OtherCompletionTid, OtherCompletionPid, MissingEmitterOpening };

    void Require(bool value, const char* label)
    {
        if (!value) { throw std::runtime_error(label); }
    }

    struct Row
    {
        EVENT_RECORD record{};
        std::array<uint8_t, 72> data{};
        Row(GUID provider, UCHAR opcode, UCHAR version, USHORT length, USHORT cpu)
        {
            auto& h = record.EventHeader;
            h.ProviderId = provider;
            h.EventDescriptor.Opcode = opcode;
            h.EventDescriptor.Version = version;
            h.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER | EVENT_HEADER_FLAG_PROCESSOR_INDEX;
            h.ProcessId = h.ThreadId = UINT32_MAX;
            record.BufferContext.ProcessorIndex = cpu;
            record.BufferContext.LoggerId = 1;
            record.UserDataLength = length;
        }
        void Id(size_t offset, uint32_t id) { std::memcpy(data.data()+offset, &id, sizeof(id)); }
        PEVENT_RECORD At(unsigned n)
        {
            record.EventHeader.TimeStamp.QuadPart = n * 10;
            record.UserData = data.data();
            return &record;
        }
    };

    void Check(Change change)
    {
        Row begin(FileIoProvider, 77, 3, 42, 0), end(FileIoProvider, 76, 3, 20, 1);
        end.record.EventHeader.ThreadId = change == Change::OtherCompletionTid ? issuer : emitter;
        end.record.EventHeader.ProcessId = change == Change::OtherCompletionPid ? issuerPid : emitterPid;
        Record request, completion;
        request.Capture(begin.At(5), 5); request.tid = issuer;
        completion.Capture(end.At(9), 9);
        DirectoryDispatch d(request, completion, 2);
        const auto boundary = [&](unsigned n, UCHAR op, uint32_t tid, uint32_t pid) {
            Row row(ThreadProvider, op, 3, 72, 0);
            row.Id(0,pid); row.Id(4,tid);
            d.Observe(row.At(n), n);
        };
        const auto sw = [&](unsigned n, USHORT cpu, uint32_t incoming, uint32_t outgoing) {
            Row row(ThreadProvider, 36, 4, 24, cpu);
            row.Id(0,incoming); row.Id(4,outgoing); row.data[14] = 5;
            if (n == 6 && change == Change::UnsupportedSwitch) { --row.record.UserDataLength; }
            d.Observe(row.At(n), n);
        };
        if (change != Change::MissingOpening) { boundary(1,1,issuer,issuerPid); }
        if (change != Change::MissingEmitterOpening) { boundary(2,1,emitter,emitterPid); }
        sw(3,0,issuer,0); sw(4,1,emitter,0);
        d.Observe(begin.At(5),5);
        sw(6,0,0,issuer);
        if (change == Change::RecycledIssuer) { boundary(7,2,issuer,issuerPid); boundary(8,1,issuer,issuerPid); }
        if (change == Change::Replay) { end.data[0] ^= 1; }
        d.Observe(end.At(9),9);
        Row ready(ThreadProvider, 50, 2, 8, change == Change::DifferentCpu ? 0 : 1);
        ready.Id(0,issuer);
        if (change == Change::UnknownReady) { --ready.record.UserDataLength; }
        if (change == Change::Dpc) { ready.data[6] = ReadyDpc; }
        if (change == Change::Deferred) { ready.data[6] = ReadyDeferredFlags; }
        if (change == Change::PartialHeader) { ready.record.EventHeader.ThreadId = emitter; }
        if (change == Change::WrongHeader) { ready.record.EventHeader.ThreadId = emitter; ready.record.EventHeader.ProcessId = issuerPid; }
        if (change == Change::WrongLogger) { ++ready.record.BufferContext.LoggerId; }
        if (change == Change::CpuScope) { ready.record.EventHeader.Flags &= ~EVENT_HEADER_FLAG_PROCESSOR_INDEX; }
        d.Observe(ready.At(change == Change::EqualTick ? 9 : 10),10);
        if (change == Change::DuplicateReady) { d.Observe(ready.At(11),11); }
        sw(12,0,issuer,0); sw(13,1,0,emitter);
        boundary(14,2,issuer,issuerPid); boundary(15,2,emitter,emitterPid);
        d.threads.Sort();
        const auto issuing = d.Bracket(issuer,true,true);
        const auto emitting = d.Bracket(completion.headerTid,false,true);
        const bool raw = d.AtCompletion(d.issuer,nullptr,true).measured;
        const bool qualified = d.AtCompletion(d.issuer,&issuing,true).measured;
        const bool scheduled = d.AtCompletion(d.source,&emitting,true).measured;
        const bool ordered = d.ReadyAfterCompletion(raw).measured;
        const bool same = d.SameScheduledContext(emitting,scheduled,ordered);
        Require(!d.AtCompletion(d.issuer,nullptr,false).measured, "incomplete source");
        const bool span = change != Change::Replay && change != Change::RecycledIssuer && change != Change::UnsupportedSwitch;
        Require(raw == span, "numeric interval");
        Require(qualified == (span && change != Change::MissingOpening), "issuing generation");
        const bool readyOk = span && change != Change::UnknownReady && change != Change::DuplicateReady &&
            change != Change::Deferred && change != Change::EqualTick && change != Change::WrongLogger && change != Change::CpuScope;
        Require(ordered == readyOk, "ready order");
        const bool sourceKnown = change != Change::OtherCompletionTid && change != Change::OtherCompletionPid &&
            change != Change::MissingEmitterOpening;
        Require(same == (readyOk && sourceKnown && change != Change::Dpc && change != Change::PartialHeader &&
            change != Change::WrongHeader && change != Change::DifferentCpu), "completion CPU context");
    }
}

int main()
{
    try
    {
        for (auto c : {Change::None, Change::MissingOpening, Change::RecycledIssuer, Change::Replay,
            Change::UnsupportedSwitch, Change::DuplicateReady, Change::UnknownReady, Change::Dpc, Change::Deferred,
            Change::PartialHeader, Change::WrongHeader, Change::DifferentCpu, Change::EqualTick, Change::WrongLogger,
            Change::CpuScope, Change::OtherCompletionTid, Change::OtherCompletionPid, Change::MissingEmitterOpening}) { Check(c); }
        std::cout << "Directory dispatch record, generation, clock, CPU and replay controls passed.\n";
    }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
