#pragma once

#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include <memory>
#include <atomic>
#include "AddressSpaceDescriptor.h"
#include "NativeReadObservation.h"
#include "ProcessResolveObservation.h"
#include "../shared/KnLiveDbgManagedCallbacks.h"

struct NativeConnectionObservation;
struct NativeTranslationObservation;
struct ProcessLoggingAction;
struct TimelineImageReference;
struct TimelineReferenceRetention;

struct PhysicalTranslationInfo
{
    uint32_t Flags;
    uint64_t DirectoryTableBase;
    uint64_t VirtualAddress;
    uint64_t PhysicalAddress;
    uint64_t PageSize;
    uint64_t PageOffset;
    uint64_t PageBytes;
    uint32_t RequestedLength;
    uint32_t TranslatedLength;
    uint32_t PagingLevels;
    uint64_t Pml4e;
    uint64_t Pml5e;
    uint64_t Pdpte;
    uint64_t Pde;
    uint64_t Pte;
    uint64_t Pml5eAddress;
    uint64_t Pml4eAddress;
    uint64_t PdpteAddress;
    uint64_t PdeAddress;
    uint64_t PteAddress;
};

struct DriverSessionStatus
{
    uint32_t Flags;
    uint32_t OwnerPid;
    uint32_t CurrentPid;
    uint32_t OpenHandleCount;
};

// Current-AS first-byte probe. WriteGateEnabled is session write mode, not PTE.W.
struct AddressQueryInfo
{
    uint64_t Address = 0;
    uint32_t RequestedLength = 0;
    uint32_t ProbedLength = 0;
    bool IsReadable = false;
    bool WriteGateEnabled = false;
};

struct ControlRegisters
{
    uint32_t ProcessorNumber;
    uint64_t Cr0;
    uint64_t Cr2;
    uint64_t Cr3;
    uint64_t Cr4;
    uint64_t Cr8;
};

struct IdtInfo
{
    uint32_t ProcessorNumber;
    uint64_t Base;
    uint32_t Limit;
};

struct PhysicalMemoryRange
{
    uint64_t BaseAddress = 0;
    uint64_t ByteCount = 0;
};

struct TimelineLiveStatus
{
    uint32_t Flags;
    uint32_t Capacity;
    uint32_t Count;
    uint64_t Dropped;
    uint64_t NextSequence;
    // Available only on a negotiated drain. A separate status query
    // cannot establish the epoch that produced any returned rows.
    uint64_t Connection = 0;
    KNDBG_TIMELINE_DRAIN_COUNTERS Counters{};
};

struct TimelineLiveEvent
{
    uint32_t Type;
    uint32_t Flags;
    uint32_t ProcessId;
    uint32_t ParentProcessId;
    uint32_t ThreadId;
    uint32_t CreatorProcessId;
    uint32_t CreatorThreadId;
    uint64_t Sequence;
    uint64_t Timestamp100ns;
    uint64_t ImageBase;
    uint64_t ImageSize;
    uint64_t FileObject;
    std::wstring ImagePath;
    KNDBG_IMAGE_FILE_QUERY ImageFile{};
    KNDBG_IMAGE_STREAM_SAMPLE ImageStream{};
    std::wstring ReferenceSha256;
    uint64_t ReferenceBytes = 0, ReferenceReadBeginUtc = 0, ReferenceReadEndUtc = 0;
    std::shared_ptr<const TimelineReferenceRetention> ReferenceRetention;
};

struct IotraceRecord
{
    uint64_t Sequence = 0;
    uint64_t Timestamp100ns = 0;
    uint64_t IoctlCode = 0;
    uint32_t ProcessId = 0;
    uint32_t InputLength = 0;
    uint32_t OutputLength = 0;
};

struct TimelineControlLease;
enum class TimelineActivation;

class DeviceClient
{
public:
    DeviceClient();
    ~DeviceClient();

    bool Open(std::wstring* error);
    bool Open(const std::wstring& userDeviceName, std::wstring* error);
    static NativeConnectionObservation ProbeExistingConnection(std::wstring* error);
    void Close();
    bool Close(DWORD& firstError);
    bool IsOpen() const;

    // A review retains an identity, never a HANDLE. The value is the local
    // observation epoch (zero when closed). Identity also distinguishes two
    // closed sessions and different clients with the same epoch.
    using SessionReview = std::shared_ptr<const uint64_t>;
    SessionReview CaptureSession();
    // Hold only for synchronous dispatch. Do not call Open or Close from
    // inside a pin. A stale or busy session returns a non-owning lock.
    std::unique_lock<std::mutex> TryPinSession(const SessionReview& review);

    // The provider owns callbacks and rundown. Closing this client releases
    // its control lease; no provider code ever points into KnLiveDbg.sys.
    bool ControlManagedCallbacks(uint32_t action, uint32_t mask, uint64_t expectedFilter,
        KNDBG_MANAGED_CALLBACK_STATUS* status, std::wstring* error);
    void CloseManagedCallbacks();

    // Boot-stable type index of "File" objects, learned by matching this
    // client's own device handle in a SystemExtendedHandleInformation walk
    // (no NtQueryObject name query, which can block on device objects).
    // Returns false when the index cannot be resolved.
    bool QueryFileObjectTypeIndex(uint32_t* objectTypeIndex, std::wstring* error);

    // Iotrace (ABI 17): interpose the target driver's IRP_MJ_DEVICE_CONTROL.
    // Mode is one of KNDBG_IOTRACE_MODE_*; driverObjectAddress is required
    // for ARM. *armed reports post-call state.
    bool ControlIotrace(
        uint32_t mode,
        uint64_t driverObjectAddress,
        uint32_t* armed,
        uint64_t* eventsRecorded,
        uint64_t* eventsDropped,
        std::wstring* error,
        DWORD* deviceError = nullptr);
    bool DrainIotrace(
        std::vector<IotraceRecord>* records,
        uint64_t* totalDropped,
        std::wstring* error);

    bool QueryVersion(std::wstring* error);
    AddressSpaceDescriptor AddressSpace() const;
    uint64_t ObservationEpoch() const;
    bool HasReadObservationContract() const;
    bool HasTranslationObservationContract() const;
    NativeReadObservation ReadObservation(KNDBG_OBSERVATION_READ_REQUEST request, std::wstring* error = nullptr);
    bool QuerySessionStatus(DriverSessionStatus* status, std::wstring* error);
    bool ResolveProcess(
        uint32_t processId,
        uint32_t directoryTableBaseOffset,
        uint32_t userDirectoryTableBaseOffset,
        ProcessAddressContext* context,
        std::wstring* error,
        DWORD* deviceError = nullptr,
        ProcessResolveObservation* observation = nullptr,
        uint64_t expectedEpoch = 0);
    bool SetWriteMode(bool enabled, std::wstring* error);
    bool ReadMemory(
        uint64_t address,
        uint32_t length,
        std::vector<uint8_t>* bytes,
        std::wstring* error,
        uint32_t flags = 0);
    bool ReadProcessVirtual(
        uint32_t processId,
        uint64_t expectedEprocess,
        uint64_t expectedCreateTime,
        uint64_t address,
        uint32_t length,
        std::vector<uint8_t>* bytes,
        std::wstring* error);
    bool WriteMemory(uint64_t address, const std::vector<uint8_t>& bytes, std::wstring* error);
    bool QueryAddress(uint64_t address, uint32_t length, AddressQueryInfo* info, std::wstring* error);
    bool QueryAddress(uint64_t address, uint32_t length, std::wstring* summary, std::wstring* error);
    bool TranslateVirtual(
        uint64_t directoryTableBase,
        uint64_t virtualAddress,
        uint32_t length,
        PhysicalTranslationInfo* info,
        std::wstring* error,
        NativeTranslationObservation* observation = nullptr,
        uint64_t expectedEpoch = 0);
    // Flush VA translations. When processId/directoryTableBase are supplied the
    // driver switches each CPU to that DTB before invlpg (ABI v13+).
    bool FlushVirtual(uint64_t virtualAddress, uint32_t length, std::wstring* error);
    bool FlushVirtual(
        uint64_t virtualAddress,
        uint32_t length,
        uint32_t processId,
        uint64_t directoryTableBase,
        std::wstring* error);
    bool ReadPhysical(uint64_t physicalAddress, uint32_t length, std::vector<uint8_t>* bytes, std::wstring* error);
    bool GetPhysicalMemoryRanges(
        std::vector<PhysicalMemoryRange>* ranges,
        uint64_t* totalBytes,
        std::wstring* error);
    bool WritePhysical(uint64_t physicalAddress, const std::vector<uint8_t>& bytes, std::wstring* error);

    // Writes a single byte to (EPROCESS + ProtectionFieldOffset) inside the
    // target process. Returns the old/new/read-back bytes plus the resolved
    // EPROCESS pointer so callers can verify the change took effect. The
    // driver requires write mode to be enabled and the standard write
    // acknowledge magic. Used to flip the calling process to PPL Antimalware
    // for ETW Microsoft-Windows-Threat-Intelligence subscription.
    bool SetProcessProtection(
        uint32_t processId,
        uint32_t protectionFieldOffset,
        uint8_t  newProtection,
        uint8_t* oldProtection,
        uint8_t* readBackProtection,
        uint64_t* eprocessAddress,
        std::wstring* error);

    // Enables EPROCESS VM/suspend logging flags used by ETW-TI
    // (PsIsProcessLoggingEnabled). Requires write mode. loggingFlags is a
    // KNDBG_PROCESS_LOG_* mask; 0 means KNDBG_PROCESS_LOG_DEFAULT.
    bool SetProcessLogging(
        uint32_t processId,
        uint32_t loggingFlags,
        uint32_t* appliedFlags,
        uint32_t* informationClassUsed,
        uint32_t* ntStatus,
        uint64_t* eprocessAddress,
        std::wstring* error,
        bool disable = false,
        ProcessLoggingAction* observation = nullptr,
        uint64_t expectedDeviceEpoch = 0);

    // Reads one architectural MSR (must be a KNDBG_MSR_* whitelist value) on
    // the requested logical processor. Read-only; does not require write mode.
    // On success, value receives the MSR value and actualProcessor (optional)
    // receives the processor the read actually ran on.
    bool ReadMsr(
        uint32_t msrIndex,
        uint32_t processorNumber,
        uint64_t* value,
        uint32_t* actualProcessor,
        std::wstring* error);

    // Reads the x64 control registers on the requested logical processor.
    // Read-only; does not require write mode.
    bool ReadControlRegisters(
        uint32_t processorNumber,
        ControlRegisters* registers,
        std::wstring* error);

    // Reads the IDTR (base + limit) on the requested logical processor via
    // __sidt. Read-only; does not require write mode.
    bool ReadIdt(
        uint32_t processorNumber,
        IdtInfo* info,
        std::wstring* error);

    bool ControlTimeline(
        uint32_t action,
        uint32_t capacity,
        std::wstring* error,
        TimelineControlLease* acquired = nullptr,
        const TimelineControlLease* expected = nullptr,
        const std::wstring& referencePath = {},
        const std::wstring& retainStore = {},
        std::wstring* retainedPath = nullptr);

    bool ActivateTimeline(TimelineActivation mode, uint32_t capacity, bool& alreadyActive, std::wstring* error,
        TimelineControlLease* acquired = nullptr);

    bool QueryTimelineStatus(
        TimelineLiveStatus* status,
        std::wstring* error);

    bool DrainTimelineEvents(
        uint32_t maxEvents,
        std::vector<TimelineLiveEvent>* events,
        TimelineLiveStatus* status,
        std::wstring* error);

private:
    bool OpenWithStatus(const std::wstring& userDeviceName, std::wstring* error, DWORD& status);
    bool CloseLocked(DWORD* firstError = nullptr);
    auto TimelineControlSender();
    bool ReadTimelineStatus(KNDBG_TIMELINE_STATUS_RESPONSE& response, std::wstring* error);
    bool Ioctl(
        DWORD code,
        void* buffer,
        DWORD inLength,
        DWORD outLength,
        DWORD* returned,
        std::wstring* error,
        DWORD* deviceError = nullptr,
        bool reportFailureBytes = false);

    HANDLE device_;
    std::atomic<uint32_t> pagingLevels_{0};
    std::atomic<uint32_t> versionFlags_{0};
    std::atomic<uint64_t> observationEpoch_{0};
    HANDLE managedCallbackPort_ = INVALID_HANDLE_VALUE;
    // Open and Close always take this before managedCallbackMutex_. Calls
    // on the pinned handle can still take the callback lock independently.
    std::mutex sessionMutex_;
    SessionReview reviewedSession_;
    std::mutex managedCallbackMutex_;
    std::unique_ptr<TimelineImageReference> timelineReference_;
};
