// Standalone queue and framing test. No device is opened. Only the
// selected production functions in the temporary .inl files run here.
#define WIN32_NO_STATUS
#include "../user/DeviceClient.h"
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include "../shared/TimelineDrainCounters.h"
#include "../shared/TimelineImageFilePins.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <stdexcept>

static void Check(bool ok, const char* what)
{
    if (!ok) { throw std::runtime_error(what); }
}

using KIRQL = unsigned;
using NTSTATUS = LONG;
using PSECTION_OBJECT_POINTERS = void*;
constexpr unsigned UserMode = 1;
constexpr ULONG FO_DIRECT_DEVICE_OPEN = 1, FO_VOLUME_OPEN = 2;
static void KeAcquireSpinLock(KSPIN_LOCK* lock, unsigned* old)
{
    Check(!*lock, "recursive lock");
    *lock = true;
    *old = PASSIVE_LEVEL;
}
static void KeReleaseSpinLock(KSPIN_LOCK* lock, unsigned) { Check(*lock, "release"); *lock = false; }
struct Context { ULONG OwnerPid = 1; bool WriteEnabled = true, OwnsController = true; };
using PKNDBG_FILE_CONTEXT = Context*;
struct File { void* SectionObjectPointer{}; ULONG Flags{}; Context* FsContext{}; int Refs{}; };
using PFILE_OBJECT = File*;
struct RequestStatus { unsigned RequestorMode = UserMode, Completions = 0; ULONG_PTR Bytes = 0; };
using PIRP = RequestStatus*;
struct StackFrame
{
    struct { struct { DWORD InputBufferLength, OutputBufferLength, IoControlCode; } DeviceIoControl; } Parameters;
    File* FileObject;
};
using PIO_STACK_LOCATION = StackFrame*;
static File Reference, Image;
static int Type;
static int* IoFileObjectType = &Type;
static unsigned KeGetCurrentIrql() { return PASSIVE_LEVEL; }
static bool KeAreAllApcsDisabled() { return false; }
static bool IoGetTopLevelIrp() { return false; }
static unsigned IoGetRequestorProcess(PIRP) { return 1; }
static unsigned PsGetCurrentProcess() { return 1; }
static HANDLE PsGetCurrentProcessId() { return reinterpret_cast<HANDLE>(ULONG_PTR{1}); }
static bool FlagOn(ULONG flags, ULONG bits) { return (flags & bits) != 0; }
static void ObReferenceObject(File* file) { ++file->Refs; }
static void ObDereferenceObjectDeferDelete(File* file) { Check(--file->Refs >= 0, "double release"); }
static NTSTATUS ObReferenceObjectByHandle(HANDLE value, ULONG, int, unsigned, PVOID* object, void*)
{
    Check(reinterpret_cast<ULONG_PTR>(value) == 42, "reference input preserved");
    *object = &Reference;
    ObReferenceObject(&Reference);
    return STATUS_SUCCESS;
}
#ifndef NT_SUCCESS
#define NT_SUCCESS(s) ((s) >= 0)
#endif

#include "state.inl"
#include "queue.inl"

static bool ClearOnQuery = false;
static void Clear()
{
    KIRQL irql{};
    KeAcquireSpinLock(&g_KnDbgTimelineLock, &irql);
    KnDbgTimelineClearLocked();
    KeReleaseSpinLock(&g_KnDbgTimelineLock, irql);
}
static void KnDbgCompareImageStream(KnDbgPinnedImage, File*, KNDBG_IMAGE_STREAM_SAMPLE&)
{
    Check(!g_KnDbgTimelineLock, "stream work under ring lock");
}
static void KnDbgQueryImageFile(File*, KNDBG_IMAGE_FILE_QUERY&)
{
    Check(!g_KnDbgTimelineLock, "file work under ring lock");
    if (ClearOnQuery) { Clear(); }
}
static NTSTATUS KnDbgCompleteIrp(PIRP request, NTSTATUS status, ULONG_PTR count)
{
    Check(!g_KnDbgTimelineLock && !Reference.Refs, "completion while owned");
    ++request->Completions;
    request->Bytes = count;
    return status;
}

#include "drain.inl"

static void Push(unsigned type)
{
    KNDBG_TIMELINE_EVENT_RECORD row{};
    row.ProcessId = 57;
    row.Type = type;
    KnDbgTimelinePushEvent(&row, type == KNDBG_TIMELINE_EVENT_IMAGE_LOAD ? &Image : nullptr);
}

struct TimelineImageReference
{
    struct
    {
        std::wstring Sha256;
        HANDLE Handle() const { return reinterpret_cast<HANDLE>(ULONG_PTR{42}); }
        uint64_t Bytes() const { return 0; }
    } File;
    uint64_t ReadBeginUtc{}, ReadEndUtc{};
    std::shared_ptr<const TimelineReferenceRetention> Retention;
};

struct MemoryReader
{
    std::mutex managedCallbackMutex_;
    std::atomic<unsigned> versionFlags_{0};
    std::atomic<uint64_t> observationEpoch_{23};
    std::unique_ptr<TimelineImageReference> timelineReference_;
    Context Owner;
    unsigned Calls = 0, Damage = 0;
    bool DrainTimelineEvents(uint32_t, std::vector<TimelineLiveEvent>*, TimelineLiveStatus*, std::wstring*);
    bool Ioctl(DWORD code, void* buffer, DWORD input, DWORD output, DWORD* returned, std::wstring*)
    {
        ++Calls;
        File file{};
        file.FsContext = &Owner;
        StackFrame stack{};
        stack.FileObject = &file;
        stack.Parameters.DeviceIoControl = {input, output, code};
        RequestStatus request;
        std::vector<uint8_t> bytes((std::max)(input, output) + 16, 0xab);
        std::memcpy(bytes.data(), buffer, input);
        const auto status = KnDbgHandleTimelineDrain(&request, &stack, bytes.data());
        Check(request.Completions == 1 && request.Bytes <= output, "completion and output bound");
        for (size_t i = (std::max)(input, output); i < bytes.size(); ++i) { Check(bytes[i] == 0xab, "canary"); }
        if (!NT_SUCCESS(status))
        {
            Check(!request.Bytes, "failure returned data");
            return false;
        }
        *returned = static_cast<DWORD>(request.Bytes);
        if (Damage == 1) { --*returned; }
        if (Damage == 2) { bytes[*returned - 1] ^= 1; }
        std::memcpy(buffer, bytes.data(), *returned);
        return true;
    }
};

#include "reader.inl"

static void CheckExtent(unsigned mode, MemoryReader& client)
{
    const unsigned code = mode == 2 ? IOCTL_KNDBG_TIMELINE_DRAIN_IMAGE_REFERENCE :
        mode ? IOCTL_KNDBG_TIMELINE_DRAIN_IMAGE_FILES : IOCTL_KNDBG_TIMELINE_DRAIN;
    const unsigned stride = mode == 2 ? sizeof(KNDBG_TIMELINE_REFERENCE_EVENT) :
        mode ? sizeof(KNDBG_TIMELINE_FILE_EVENT) : sizeof(KNDBG_TIMELINE_EVENT_RECORD);
    const unsigned exact = 32 + stride + 40;
    std::vector<uint8_t> bytes(exact + 8);
    KNDBG_TIMELINE_COUNTER_DRAIN_REQUEST request{};
    request.Drain.Size = 24;
    request.Drain.MaxEvents = 1;
    request.ReferenceHandle = mode == 2 ? 42 : 0;
    request.Version = 1;
    const auto submit = [&](unsigned input, unsigned output)
    {
        std::memcpy(bytes.data(), &request, sizeof(request));
        DWORD length = 0;
        const bool ok = client.Ioctl(code, bytes.data(), input, output, &length, nullptr);
        Check(length == (ok ? exact : 0), "advertised byte count");
        return ok;
    };
    Clear();
    Push(KNDBG_TIMELINE_EVENT_PROCESS_CREATE);
    Check(!submit(23, exact) && !submit(25, exact) && !submit(24, exact - 1), "short or padded request");
    request.Reserved = 1;
    Check(!submit(24, exact), "unknown request flag");
    request.Reserved = 0;
    request.Version = 2;
    Check(!submit(24, exact), "unknown request version");
    request.Version = 1;
    if (mode == 2)
    {
        client.Owner.OwnsController = false;
        Check(!submit(24, exact), "reference owner");
        client.Owner.OwnsController = true;
    }
    else
    {
        request.ReferenceHandle = 42;
        Check(!submit(24, exact), "unexpected reference");
        request.ReferenceHandle = 0;
    }
    Check(g_KnDbgTimelineCount == 1 && !g_KnDbgTimelineCounters.Drained, "rejection consumed a row");
    Check(submit(24, exact) && !g_KnDbgTimelineCount, "one exact row");
    // Independent offsets check the exact layout including empty padding.
    uint64_t words[5]{};
    std::memcpy(words, bytes.data() + 32 + stride, sizeof(words));
    Check(words[0] == (1ull << 32) + 40 && words[1] == g_KnDbgTimelineCounters.Generation &&
        !words[2] && !words[3] && words[4] == 1, "wire trailer layout");
}

static void Exercise(unsigned mode)
{
    MemoryReader client;
    CheckExtent(mode, client);
    Clear();
    if (mode) { client.versionFlags_ = KNDBG_VERSION_FLAG_TIMELINE_IMAGE_FILE_ID; }
    if (mode == 2)
    {
        client.versionFlags_ |= KNDBG_VERSION_FLAG_TIMELINE_IMAGE_STREAM;
        client.timelineReference_ = std::make_unique<TimelineImageReference>();
    }
    std::vector<TimelineLiveEvent> rows;
    TimelineLiveStatus observed{};
    const auto read = [&](unsigned limit) { return client.DrainTimelineEvents(limit, &rows, &observed, nullptr); };
    const auto generation = g_KnDbgTimelineCounters.Generation;
    for (int i = 0; i < 96; ++i) { Push(KNDBG_TIMELINE_EVENT_PROCESS_CREATE); }
    for (int i = 0; i < 3; ++i) { Push(KNDBG_TIMELINE_EVENT_THREAD_CREATE); }
    for (int i = 0; i < 35; ++i) { Push(KNDBG_TIMELINE_EVENT_PROCESS_EXIT); }
    Check(read(3) && !observed.Connection && !observed.Counters.Size && rows.size() == 3 &&
        rows.front().Sequence == 4 && observed.Count == 125 && observed.Dropped == 6, "legacy consumer");
    client.versionFlags_ |= KNDBG_VERSION_FLAG_TIMELINE_DRAIN_COUNTERS;
    client.Owner.WriteEnabled = false;
    Check(!read(5) && rows.empty() && g_KnDbgTimelineCount == 125, "denied drain");
    client.Owner.WriteEnabled = true;
    Check(read(5) && rows.size() == 5 && rows.front().Sequence == 7 && rows.back().Sequence == 11 &&
        observed.Connection == 23 && observed.Counters.Generation == generation && observed.Count == 120 &&
        observed.Counters.ThreadShed == 3 && observed.Counters.Overwritten == 3 && observed.Counters.Drained == 8,
        "post-legacy counters");
    Check(read(1024) && rows.size() == 120 && observed.Counters.Drained == 128, "last rows");
    Check(read(0) && rows.empty() && observed.Counters.Drained == 128, "empty drain");
    for (unsigned damage : {1u, 2u})
    {
        client.Damage = damage;
        const auto before = client.Calls;
        Push(KNDBG_TIMELINE_EVENT_PROCESS_CREATE);
        Check(!read(1) && rows.empty() && client.Calls == before + 1 && !g_KnDbgTimelineCount, "no retry");
    }
    client.Damage = 0;
    Check(read(1) && rows.empty() && observed.Counters.Drained == 130, "unknown response loss");
    if (mode)
    {
        g_KnDbgRecordImageFiles = true;
        Push(KNDBG_TIMELINE_EVENT_IMAGE_LOAD);
        ClearOnQuery = true;
        Check(read(1) && rows.size() == 1 && observed.Counters.Generation == generation &&
            observed.Counters.Drained == 131 && !g_KnDbgImageFileDrainBusy && !Image.Refs, "frozen sample");
        ClearOnQuery = false;
        g_KnDbgRecordImageFiles = false;
    }
    else { Clear(); }
    Check(read(1) && rows.empty() && observed.Counters.Generation == generation + 1 &&
        observed.NextSequence == 1 && !observed.Counters.Drained && !observed.Dropped, "post-clear reset");
    client.versionFlags_ &= ~KNDBG_VERSION_FLAG_TIMELINE_DRAIN_COUNTERS;
    Check(read(1) && !observed.Connection && !observed.Counters.Generation, "no stale receipt");
}

int main()
{
    try
    {
        std::vector<KNDBG_TIMELINE_EVENT_RECORD> ring(128);
        g_KnDbgTimelineRing = ring.data();
        g_KnDbgTimelineCapacity = static_cast<ULONG>(ring.size());
        g_KnDbgTimelineFlags = KNDBG_TIMELINE_STATUS_ACTIVE;
        g_KnDbgTimelineCounters = timeline_drain::Start(1);
        for (unsigned mode : {0u, 1u, 2u}) { Exercise(mode); }
        std::puts("timeline: three drain layouts, mixed consumers, interrupted replies and clears passed");
        return 0;
    }
    catch (const std::exception& error)
    {
        std::fprintf(stderr, "fixture failure: %s\n", error.what());
        return 1;
    }
}
