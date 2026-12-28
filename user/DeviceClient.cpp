#include "DeviceClient.h"
#include "TimelineControlObservation.h"
#include "TimelineImageReference.h"
#include "ProcessLoggingObservation.h"
#include "CommandInput.h"
#include "NativeHandleSnapshot.h"
#include "SessionWritePolicy.h"

#include "../shared/KnLiveDbgIoctl.h"
#include "../shared/TimelineImageFilePins.h"
#include "../shared/TimelineDrainCounters.h"

#include <limits>
#include <sstream>
#include <fltUser.h>
#include <cstring>

static std::wstring DeviceErrorText(const wchar_t* prefix, DWORD error)
{
    wchar_t buffer[512] = {};
    FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        error,
        0,
        buffer,
        static_cast<DWORD>(std::size(buffer)),
        nullptr);

    std::wstringstream stream;
    stream << prefix << L": " << error << L" " << buffer;
    return stream.str();
}

DeviceClient::DeviceClient() :
    device_(INVALID_HANDLE_VALUE)
{
}

DeviceClient::~DeviceClient()
{
    Close();
}

bool DeviceClient::Open(std::wstring* error)
{
    return Open(KNDBG_USER_DEVICE_NAME, error);
}

bool DeviceClient::Open(const std::wstring& userDeviceName, std::wstring* error)
{
    std::lock_guard<std::mutex> session(sessionMutex_);
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    bool ok = false;

    do
    {
        CloseLocked();

        if (userDeviceName.empty())
        {
            if (error != nullptr)
            {
                *error = L"device name is empty";
            }
            break;
        }

        device_ = CreateFileW(
            userDeviceName.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);

        if (device_ == INVALID_HANDLE_VALUE)
        {
            if (error != nullptr)
            {
                *error = DeviceErrorText(L"CreateFileW device failed", GetLastError());
            }
            break;
        }

        static std::atomic<uint64_t> nextEpoch{1};
        observationEpoch_.store(nextEpoch.fetch_add(1));
        ok = true;
    } while (false);

    return ok;
}

void DeviceClient::Close()
{
    std::lock_guard<std::mutex> session(sessionMutex_);
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    CloseLocked();
}

bool DeviceClient::Close(DWORD& firstError)
{
    std::lock_guard<std::mutex> session(sessionMutex_);
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    return CloseLocked(&firstError);
}

bool DeviceClient::CloseLocked(DWORD* firstError)
{
    // Revoke even when replacing a closed session or the next open fails.
    reviewedSession_.reset();
    timelineReference_.reset();
    observationEpoch_.store(0);
    pagingLevels_.store(0);
    versionFlags_.store(0);
    // A control holds the same lock from connection identity lookup through
    // completion. A replacement cannot inherit the old handle or capabilities.
    bool closed = true;
    if (firstError) { *firstError = ERROR_SUCCESS; }
    for (HANDLE* owned : {&managedCallbackPort_, &device_})
    {
        if (*owned == INVALID_HANDLE_VALUE) { continue; }
        if (!CloseHandle(*owned))
        {
            const DWORD error = GetLastError();
            if (closed && firstError) { *firstError = error; }
            closed = false;
        }
        *owned = INVALID_HANDLE_VALUE;
    }
    return closed;
}

DeviceClient::SessionReview DeviceClient::CaptureSession()
{
    std::lock_guard<std::mutex> session(sessionMutex_);
    if (!reviewedSession_) { reviewedSession_ = std::make_shared<const uint64_t>(ObservationEpoch()); }
    return reviewedSession_;
}

std::unique_lock<std::mutex> DeviceClient::TryPinSession(const SessionReview& review)
{
    std::unique_lock<std::mutex> pin(sessionMutex_, std::try_to_lock);
    if (!pin || !review || review != reviewedSession_) { return {}; }
    return pin;
}

bool DeviceClient::IsOpen() const
{
    return ObservationEpoch() != 0;
}

void DeviceClient::CloseManagedCallbacks()
{
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    if (managedCallbackPort_ != INVALID_HANDLE_VALUE)
    {
        CloseHandle(managedCallbackPort_);
        managedCallbackPort_ = INVALID_HANDLE_VALUE;
    }
}

bool DeviceClient::ControlManagedCallbacks(uint32_t action, uint32_t mask,
    uint64_t expectedFilter, KNDBG_MANAGED_CALLBACK_STATUS* status, std::wstring* error)
{
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    if (status == nullptr || !IsOpen())
    {
        if (error != nullptr) *error = L"managed callback control requires an open driver session and output";
        return false;
    }
    *status = {};
    HRESULT hr = S_OK;
    if (managedCallbackPort_ == INVALID_HANDLE_VALUE)
    {
        hr = FilterConnectCommunicationPort(KNDBG_MANAGED_CALLBACK_PORT, 0,
            nullptr, 0, nullptr, &managedCallbackPort_);
    }
    KNDBG_MANAGED_CALLBACK_REQUEST request = {};
    request.Magic = KNDBG_MANAGED_CALLBACK_MAGIC;
    request.Version = KNDBG_MANAGED_CALLBACK_VERSION;
    request.Size = sizeof(request);
    request.Action = action;
    request.Mask = mask;
    request.ExpectedFilter = expectedFilter;
    DWORD returned = 0;
    if (SUCCEEDED(hr))
        hr = FilterSendMessage(managedCallbackPort_, &request, sizeof(request),
            status, sizeof(*status), &returned);
    if (FAILED(hr) || returned != sizeof(*status) ||
        status->Magic != KNDBG_MANAGED_CALLBACK_MAGIC ||
        status->Version != KNDBG_MANAGED_CALLBACK_VERSION || status->Size != sizeof(*status) ||
        status->SupportedMask != KNDBG_MANAGED_BOTH || status->Filter == 0 ||
        (action != KNDBG_MANAGED_QUERY && status->Filter != expectedFilter))
    {
        // Do not retry a mutation after an uncertain reply. Closing the lease
        // restores defaults in the provider, including on transport failure.
        if (managedCallbackPort_ != INVALID_HANDLE_VALUE) CloseHandle(managedCallbackPort_);
        managedCallbackPort_ = INVALID_HANDLE_VALUE;
        if (error != nullptr)
        {
            std::wstringstream message;
            message << L"managed callback provider unavailable, disconnected, busy, or protocol mismatch (hr=0x"
                    << std::hex << static_cast<unsigned long>(hr) << L"); control lease closed";
            *error = message.str();
        }
        *status = {};
        return false;
    }
    return true;
}

bool DeviceClient::QueryFileObjectTypeIndex(uint32_t* objectTypeIndex, std::wstring* error)
{
    bool ok = false;
    do
    {
        if (objectTypeIndex == nullptr)
        {
            break;
        }
        *objectTypeIndex = 0;
        if (!IsOpen())
        {
            break;
        }
        std::vector<NativeHandleEntry> entries;
        if (!QueryNativeHandleSnapshot(&entries, error))
        {
            break;
        }
        const ULONG_PTR wanted = reinterpret_cast<ULONG_PTR>(device_);
        for (const auto& entry : entries)
        {
            if (entry.UniqueProcessId == GetCurrentProcessId() && entry.HandleValue == wanted)
            {
                *objectTypeIndex = entry.ObjectTypeIndex;
                ok = *objectTypeIndex != 0;
                break;
            }
        }
    } while (false);
    if (!ok && error != nullptr && error->empty())
    {
        *error = L"own File handle type was not available in the native snapshot";
    }
    return ok;
}

bool DeviceClient::Ioctl(
    DWORD code,
    void* buffer,
    DWORD inLength,
    DWORD outLength,
    DWORD* returned,
    std::wstring* error,
    DWORD* deviceError,
    bool reportFailureBytes)
{
    bool ok = false;

    do
    {
        if (deviceError != nullptr)
        {
            *deviceError = ERROR_SUCCESS;
        }

        if (device_ == INVALID_HANDLE_VALUE)
        {
            if (deviceError != nullptr)
            {
                *deviceError = ERROR_INVALID_HANDLE;
            }
            if (error != nullptr)
            {
                *error = L"Device is not open";
            }
            break;
        }

        DWORD localReturned = 0;
        if (!DeviceIoControl(device_, code, buffer, inLength, buffer, outLength, &localReturned, nullptr))
        {
            const DWORD lastError = GetLastError();
            if (reportFailureBytes && returned) { *returned = localReturned; }
            if (deviceError != nullptr)
            {
                *deviceError = lastError;
            }
            if (error != nullptr)
            {
                *error = DeviceErrorText(L"DeviceIoControl failed", lastError);
            }
            break;
        }

        if (returned != nullptr)
        {
            *returned = localReturned;
        }

        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::QueryVersion(std::wstring* error)
{
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    bool ok = false;
    pagingLevels_.store(0);
    versionFlags_.store(0);

    do
    {
        KNDBG_VERSION_RESPONSE response = {};
        DWORD returned = 0;
        if (!Ioctl(IOCTL_KNDBG_GET_VERSION, &response, 0, sizeof(response), &returned, error))
        {
            break;
        }

        if (returned < sizeof(response) || response.Size != sizeof(response) || response.AbiVersion != KNDBG_ABI_VERSION)
        {
            if (error != nullptr)
            {
                *error = L"Driver ABI version mismatch";
            }
            break;
        }

        if ((response.Flags & KNDBG_VERSION_FLAG_DEFAULT_WRITE_DENIED) == 0)
        {
            if (error != nullptr)
            {
                *error = L"Driver lacks default-write-denied support; deploy the matching SYS";
            }
            break;
        }

        pagingLevels_.store((response.Flags & KNDBG_VERSION_FLAG_LA57_ACTIVE) != 0 ? 5u : 4u);
        versionFlags_.store(response.Flags);
        ok = true;
    } while (false);

    return ok;
}

AddressSpaceDescriptor DeviceClient::AddressSpace() const
{
    return AddressSpaceDescriptor::FromPagingLevels(pagingLevels_.load());
}

uint64_t DeviceClient::ObservationEpoch() const
{
    return observationEpoch_.load();
}

bool DeviceClient::HasReadObservationContract() const
{
    return (versionFlags_.load() & KNDBG_VERSION_FLAG_READ_OBSERVATION) != 0;
}

NativeReadObservation DeviceClient::ReadObservation(KNDBG_OBSERVATION_READ_REQUEST request, std::wstring* error)
{
    const auto epoch = ObservationEpoch();
    const auto flags = versionFlags_.load();
    if (epoch == 0 || request.SourceEpoch != epoch || (flags & KNDBG_VERSION_FLAG_DEFAULT_WRITE_DENIED) == 0)
    {
        NativeReadObservation result;
        result.Requested = request.Length;
        result.SourceEpoch = request.SourceEpoch;
        result.Kind = request.Kind;
        result.Rejection = L"native_source_not_qualified";
        if (error != nullptr) { *error = result.Rejection; }
        return result;
    }
    auto result = ReadNativeObservation(request, (flags & KNDBG_VERSION_FLAG_READ_OBSERVATION) != 0,
        [&](DWORD code, void* buffer, DWORD input, DWORD output, DWORD* returned, DWORD* status)
        {
            return Ioctl(code, buffer, input, output, returned, error, status);
        });
    if (epoch != ObservationEpoch())
    {
        result.Bytes.clear();
        result.IdentityValidated = false;
        result.Rejection = L"native_source_changed";
    }
    if (!result.Rejection.empty() && error != nullptr) { *error = result.Rejection; }
    return result;
}

bool DeviceClient::QuerySessionStatus(DriverSessionStatus* status, std::wstring* error)
{
    bool ok = false;

    do
    {
        if (status == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"Invalid session status output";
            }
            break;
        }

        KNDBG_SESSION_STATUS_RESPONSE response = {};
        DWORD returned = 0;
        if (!Ioctl(IOCTL_KNDBG_GET_SESSION_STATUS, &response, 0, sizeof(response), &returned, error))
        {
            break;
        }

        if (returned < sizeof(response) || response.Size != sizeof(response))
        {
            if (error != nullptr)
            {
                *error = L"Invalid session status response";
            }
            break;
        }

        status->Flags = response.Flags;
        status->OwnerPid = response.OwnerPid;
        status->CurrentPid = response.CurrentPid;
        status->OpenHandleCount = response.OpenHandleCount;
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::ReadMsr(
    uint32_t msrIndex,
    uint32_t processorNumber,
    uint64_t* value,
    uint32_t* actualProcessor,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (value == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"Invalid MSR value output";
            }
            break;
        }

        union
        {
            KNDBG_READ_MSR_REQUEST Request;
            KNDBG_READ_MSR_RESPONSE Response;
        } buffer = {};

        buffer.Request.Size = sizeof(KNDBG_READ_MSR_REQUEST);
        buffer.Request.Flags = 0;
        buffer.Request.MsrIndex = msrIndex;
        buffer.Request.ProcessorNumber = processorNumber;

        DWORD returned = 0;
        if (!Ioctl(IOCTL_KNDBG_READ_MSR, &buffer, sizeof(KNDBG_READ_MSR_REQUEST), sizeof(KNDBG_READ_MSR_RESPONSE), &returned, error))
        {
            break;
        }

        if (returned < sizeof(KNDBG_READ_MSR_RESPONSE))
        {
            if (error != nullptr)
            {
                *error = L"Short MSR read response";
            }
            break;
        }

        *value = buffer.Response.Value;
        if (actualProcessor != nullptr)
        {
            *actualProcessor = buffer.Response.ProcessorNumber;
        }
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::ReadControlRegisters(
    uint32_t processorNumber,
    ControlRegisters* registers,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (registers == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"Invalid control register output";
            }
            break;
        }

        union
        {
            KNDBG_READ_CR_REQUEST Request;
            KNDBG_READ_CR_RESPONSE Response;
        } buffer = {};

        buffer.Request.Size = sizeof(KNDBG_READ_CR_REQUEST);
        buffer.Request.Flags = 0;
        buffer.Request.ProcessorNumber = processorNumber;

        DWORD returned = 0;
        if (!Ioctl(IOCTL_KNDBG_READ_CONTROL_REGISTERS, &buffer, sizeof(KNDBG_READ_CR_REQUEST), sizeof(KNDBG_READ_CR_RESPONSE), &returned, error))
        {
            break;
        }

        if (returned < sizeof(KNDBG_READ_CR_RESPONSE))
        {
            if (error != nullptr)
            {
                *error = L"Short control register response";
            }
            break;
        }

        registers->ProcessorNumber = buffer.Response.ProcessorNumber;
        registers->Cr0 = buffer.Response.Cr0;
        registers->Cr2 = buffer.Response.Cr2;
        registers->Cr3 = buffer.Response.Cr3;
        registers->Cr4 = buffer.Response.Cr4;
        registers->Cr8 = buffer.Response.Cr8;
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::ReadIdt(
    uint32_t processorNumber,
    IdtInfo* info,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (info == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"Invalid IDT output";
            }
            break;
        }

        union
        {
            KNDBG_READ_IDT_REQUEST Request;
            KNDBG_READ_IDT_RESPONSE Response;
        } buffer = {};

        buffer.Request.Size = sizeof(KNDBG_READ_IDT_REQUEST);
        buffer.Request.Flags = 0;
        buffer.Request.ProcessorNumber = processorNumber;

        DWORD returned = 0;
        if (!Ioctl(IOCTL_KNDBG_READ_IDT, &buffer, sizeof(KNDBG_READ_IDT_REQUEST), sizeof(KNDBG_READ_IDT_RESPONSE), &returned, error))
        {
            break;
        }

        if (returned < sizeof(KNDBG_READ_IDT_RESPONSE))
        {
            if (error != nullptr)
            {
                *error = L"Short IDT response";
            }
            break;
        }

        info->ProcessorNumber = buffer.Response.ProcessorNumber;
        info->Base = buffer.Response.IdtBase;
        info->Limit = buffer.Response.IdtLimit;
        ok = true;
    } while (false);

    return ok;
}

auto DeviceClient::TimelineControlSender()
{
    return [this](void* buffer, DWORD in, DWORD out, DWORD* returned, DWORD* win32, std::wstring* detail)
    { return Ioctl(IOCTL_KNDBG_TIMELINE_CONTROL, buffer, in, out, returned, detail, win32, true); };
}

bool DeviceClient::ControlTimeline(
    uint32_t action,
    uint32_t capacity,
    std::wstring* error,
    TimelineControlLease* acquired,
    const TimelineControlLease* expected,
    const std::wstring& referencePath,
    const std::wstring& retainStore,
    std::wstring* retainedPath)
{
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    if (retainedPath) { retainedPath->clear(); }
    if (!IsOpen())
    {
        if (acquired) { *acquired = {}; }
        if (error) { *error = L"Device is not open"; }
        return false;
    }
    const auto flags = versionFlags_.load();
    const bool detailed = (flags & KNDBG_VERSION_FLAG_TIMELINE_CONTROL_RECEIPT) != 0;
    const bool imageFileIds = (flags & KNDBG_VERSION_FLAG_TIMELINE_IMAGE_FILE_ID) != 0;
    std::unique_ptr<TimelineImageReference> next;
    if (!retainStore.empty() && referencePath.empty())
    {
        if (acquired) { *acquired = {}; }
        if (error) { *error = L"Reference retention requires a source file"; }
        return false;
    }
    if (!referencePath.empty())
    {
        if (acquired) { *acquired = {}; }
        if (action != KNDBG_TIMELINE_CONTROL_START_IMAGE_FILES || !imageFileIds || !(flags & KNDBG_VERSION_FLAG_TIMELINE_IMAGE_STREAM))
        {
            if (error) { *error = L"The driver does not support image stream comparison"; }
            return false;
        }
        next = std::make_unique<TimelineImageReference>();
        if (!next->Open(referencePath))
        {
            if (error) { *error = L"Cannot read and lease the local reference file (1 byte to 64 MiB)"; }
            return false;
        }
        if (!retainStore.empty())
        {
            if (!next->Retain(retainStore, error)) { return false; }
            if (retainedPath) { *retainedPath = next->RetainedFile->Path; }
        }
    }
    else if (action == KNDBG_TIMELINE_CONTROL_START_IMAGE_FILES && !imageFileIds)
    {
        if (acquired) { *acquired = {}; }
        if (error) { *error = L"The driver does not support image file ID capture"; }
        return false;
    }
    const bool accepted = GetTimelineControlJournal().Submit(action, capacity, ObservationEpoch(), detailed, TimelineControlSender(), error, acquired, expected);
    if (accepted && timeline_callbacks::IsStart(action)) { timelineReference_ = std::move(next); }
    if (accepted && action == KNDBG_TIMELINE_CONTROL_STOP) { timelineReference_.reset(); }
    return accepted;
}

bool DeviceClient::ActivateTimeline(TimelineActivation mode, uint32_t capacity, bool& alreadyActive, std::wstring* error,
    TimelineControlLease* acquired)
{
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    const bool detailed = (versionFlags_.load() & KNDBG_VERSION_FLAG_TIMELINE_CONTROL_RECEIPT) != 0;
    auto query = [this](KNDBG_TIMELINE_STATUS_RESPONSE& status, std::wstring* message) { return ReadTimelineStatus(status, message); };
    const bool accepted = GetTimelineControlJournal().Activate(mode, capacity, ObservationEpoch(), detailed, query, TimelineControlSender(), alreadyActive, error, acquired);
    if (accepted && !alreadyActive) { timelineReference_.reset(); }
    return accepted;
}

bool DeviceClient::ReadTimelineStatus(KNDBG_TIMELINE_STATUS_RESPONSE& response, std::wstring* error)
{
    DWORD returned = 0;
    if (!Ioctl(IOCTL_KNDBG_TIMELINE_STATUS, &response, 0, sizeof(response), &returned, error)) { return false; }
    if (returned != sizeof(response) || response.Size != sizeof(response))
    {
        if (error) { *error = returned < sizeof(response) ? L"Short timeline status response" : L"Invalid timeline status size"; }
        return false;
    }
    return true;
}

bool DeviceClient::QueryTimelineStatus(TimelineLiveStatus* status, std::wstring* error)
{
    if (!status)
    {
        if (error) { *error = L"Invalid timeline status output"; }
        return false;
    }
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    KNDBG_TIMELINE_STATUS_RESPONSE response{};
    if (!ReadTimelineStatus(response, error)) { return false; }
    *status = {response.Flags, response.Capacity, response.Count, response.Dropped, response.NextSequence};
    return true;
}

bool DeviceClient::DrainTimelineEvents(
    uint32_t maxEvents,
    std::vector<TimelineLiveEvent>* events,
    TimelineLiveStatus* status,
    std::wstring* error)
{
    std::lock_guard<std::mutex> lock(managedCallbackMutex_);
    bool ok = false;

    do
    {
        if (events == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"Invalid timeline event output";
            }
            break;
        }

        events->clear();
        if (maxEvents == 0)
        {
            maxEvents = 256;
        }
        if (maxEvents > 1024)
        {
            maxEvents = 1024;
        }

        DWORD headerLength = FIELD_OFFSET(KNDBG_TIMELINE_DRAIN_RESPONSE, Events);
        const auto capabilities = versionFlags_.load();
        const bool counters = (capabilities & KNDBG_VERSION_FLAG_TIMELINE_DRAIN_COUNTERS) != 0;
        const bool imageFiles = (capabilities & KNDBG_VERSION_FLAG_TIMELINE_IMAGE_FILE_ID) != 0;
        const auto* reference = timelineReference_.get();
        if (reference && (!imageFiles || !(capabilities & KNDBG_VERSION_FLAG_TIMELINE_IMAGE_STREAM)))
        {
            if (error) { *error = L"Image stream comparison capability unavailable"; }
            break;
        }
        const DWORD stride = reference ? sizeof(KNDBG_TIMELINE_REFERENCE_EVENT) :
            imageFiles ? sizeof(KNDBG_TIMELINE_FILE_EVENT) : sizeof(KNDBG_TIMELINE_EVENT_RECORD);
        const DWORD bufferLength = headerLength + maxEvents * stride +
            (counters ? static_cast<DWORD>(sizeof(KNDBG_TIMELINE_DRAIN_COUNTERS)) : 0);
        if (bufferLength > KNDBG_MAX_TRANSFER_SIZE)
        {
            if (error != nullptr)
            {
                *error = L"Timeline drain request is too large";
            }
            break;
        }

        std::vector<uint8_t> buffer(bufferLength);
        const auto request = timeline_drain::MakeRequest(maxEvents, reference != nullptr,
            reference ? reinterpret_cast<ULONG_PTR>(reference->File.Handle()) : 0, counters);
        std::memcpy(buffer.data(), &request, request.Drain.Size);

        DWORD returned = 0;
        if (!Ioctl(
                reference ? IOCTL_KNDBG_TIMELINE_DRAIN_IMAGE_REFERENCE :
                    imageFiles ? IOCTL_KNDBG_TIMELINE_DRAIN_IMAGE_FILES : IOCTL_KNDBG_TIMELINE_DRAIN,
                buffer.data(),
                request.Drain.Size,
                bufferLength,
                &returned,
                error))
        {
            break;
        }
        if (returned < headerLength)
        {
            if (error != nullptr)
            {
                *error = L"Short timeline drain response";
            }
            break;
        }

        KNDBG_TIMELINE_DRAIN_RESPONSE* response =
            reinterpret_cast<KNDBG_TIMELINE_DRAIN_RESPONSE*>(buffer.data());
        KNDBG_TIMELINE_DRAIN_COUNTERS detail{};
        const bool valid = returned <= bufferLength && (counters ?
            timeline_drain::ReadCounters(buffer.data(), returned, maxEvents, stride, detail) :
            imageFiles ? timeline_image_files::ValidDrain(*response, returned, maxEvents, reference != nullptr) :
            response->Count <= maxEvents && returned >= headerLength + response->Count * stride);
        if (!valid)
        {
            if (error != nullptr)
            {
                *error = counters ? L"Invalid timeline drain counters or extent" : L"Invalid timeline drain count";
            }
            break;
        }

        events->reserve(response->Count);
        for (uint32_t index = 0; index < response->Count; ++index)
        {
            const auto* row = buffer.data() + headerLength + static_cast<size_t>(index) * stride;
            TimelineLiveEvent event{};
            if (!DecodeTimelineDrainEvent(row, stride, reference, event))
            {
                events->clear();
                if (error) { *error = L"Invalid timeline file event"; }
                return false;
            }
            events->push_back(std::move(event));
        }

        if (status != nullptr)
        {
            status->Flags = 0;
            status->Capacity = 0;
            status->Count = response->Remaining;
            status->Dropped = response->Dropped;
            status->NextSequence = response->NextSequence;
            status->Connection = counters ? observationEpoch_.load() : 0;
            status->Counters = detail;
        }
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::ResolveProcess(
    uint32_t processId,
    uint32_t directoryTableBaseOffset,
    uint32_t userDirectoryTableBaseOffset,
    ProcessAddressContext* context,
    std::wstring* error,
    DWORD* deviceError)
{
    bool ok = false;

    do
    {
        if (deviceError != nullptr)
        {
            *deviceError = ERROR_SUCCESS;
        }

        if (context == nullptr || processId == 0 || directoryTableBaseOffset == 0)
        {
            if (deviceError != nullptr)
            {
                *deviceError = ERROR_INVALID_PARAMETER;
            }
            if (error != nullptr)
            {
                *error = L"Invalid process resolve request";
            }
            break;
        }

        union
        {
            KNDBG_PROCESS_RESOLVE_REQUEST Request;
            KNDBG_PROCESS_RESOLVE_RESPONSE Response;
        } buffer = {};

        buffer.Request.Size = sizeof(KNDBG_PROCESS_RESOLVE_REQUEST);
        buffer.Request.ProcessId = processId;
        buffer.Request.DirectoryTableBaseOffset = directoryTableBaseOffset;
        buffer.Request.UserDirectoryTableBaseOffset = userDirectoryTableBaseOffset;

        DWORD returned = 0;
        if (!Ioctl(
                IOCTL_KNDBG_RESOLVE_PROCESS,
                &buffer,
                sizeof(KNDBG_PROCESS_RESOLVE_REQUEST),
                sizeof(KNDBG_PROCESS_RESOLVE_RESPONSE),
                &returned,
                error,
                deviceError))
        {
            break;
        }

        if (returned < sizeof(KNDBG_PROCESS_RESOLVE_RESPONSE))
        {
            if (deviceError != nullptr)
            {
                *deviceError = ERROR_INSUFFICIENT_BUFFER;
            }
            if (error != nullptr)
            {
                *error = L"Short process resolve response";
            }
            break;
        }

        context->Flags = buffer.Response.Flags;
        context->ProcessId = buffer.Response.ProcessId;
        context->Eprocess = buffer.Response.Eprocess;
        context->DirectoryTableBase = buffer.Response.DirectoryTableBase;
        context->UserDirectoryTableBase = buffer.Response.UserDirectoryTableBase;
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::SetWriteMode(bool enabled, std::wstring* error)
{
    if (error != nullptr)
    {
        error->clear();
    }
    return ConfirmSessionWritePolicy(enabled, [&](bool wanted)
    {
        KNDBG_WRITE_MODE_REQUEST request = {};
        request.Size = sizeof(request);
        request.EnableWrite = wanted ? 1u : 0u;
        request.Acknowledge = KNDBG_WRITE_ACK_MAGIC;
        DWORD returned = 0;
        return Ioctl(IOCTL_KNDBG_SET_WRITE_MODE, &request, sizeof(request), sizeof(request), &returned, error) &&
            SessionWriteReplyMatches(request, returned, wanted);
    }, [&](bool* actual)
    {
        DriverSessionStatus status{};
        if (!QuerySessionStatus(&status, error))
        {
            return false;
        }
        *actual = (status.Flags & KNDBG_SESSION_FLAG_WRITE_ENABLED) != 0;
        return (status.Flags & KNDBG_SESSION_FLAG_OWNER_ACTIVE) != 0 &&
            status.OwnerPid == GetCurrentProcessId() && status.CurrentPid == GetCurrentProcessId() && status.OpenHandleCount != 0;
    }, error);
}

bool DeviceClient::ReadMemory(
    uint64_t address,
    uint32_t length,
    std::vector<uint8_t>* bytes,
    std::wstring* error,
    uint32_t flags)
{
    bool ok = false;

    do
    {
        if (!commandinput::IsValidAddressRange(address, length))
        {
            if (error != nullptr)
            {
                *error = L"Invalid memory range: zero length or address overflow";
            }
            break;
        }

        if (bytes == nullptr || length == 0 || length > KNDBG_MAX_TRANSFER_SIZE)
        {
            if (error != nullptr)
            {
                *error = L"Invalid read length";
            }
            break;
        }

        DWORD bufferLength = FIELD_OFFSET(KNDBG_READ_REQUEST, Data) + length;
        std::vector<uint8_t> buffer(bufferLength);
        KNDBG_READ_REQUEST* request = reinterpret_cast<KNDBG_READ_REQUEST*>(buffer.data());
        request->Size = FIELD_OFFSET(KNDBG_READ_REQUEST, Data);
        request->Address = address;
        request->Length = length;
        request->Flags = flags;

        DWORD returned = 0;
        if (!Ioctl(IOCTL_KNDBG_READ_VIRTUAL, buffer.data(), FIELD_OFFSET(KNDBG_READ_REQUEST, Data), bufferLength, &returned, error))
        {
            break;
        }

        if (returned < FIELD_OFFSET(KNDBG_READ_REQUEST, Data))
        {
            if (error != nullptr)
            {
                *error = L"Short read response";
            }
            break;
        }

        uint32_t copied = reinterpret_cast<KNDBG_READ_REQUEST*>(buffer.data())->Length;
        if (copied > length)
        {
            if (error != nullptr)
            {
                *error = L"Invalid copied length";
            }
            break;
        }

        if (returned < FIELD_OFFSET(KNDBG_READ_REQUEST, Data) + copied)
        {
            if (error != nullptr)
            {
                *error = L"Short read data response";
            }
            break;
        }

        bytes->assign(buffer.begin() + FIELD_OFFSET(KNDBG_READ_REQUEST, Data), buffer.begin() + FIELD_OFFSET(KNDBG_READ_REQUEST, Data) + copied);
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::ReadProcessVirtual(
    uint32_t processId,
    uint64_t expectedEprocess,
    uint64_t expectedCreateTime,
    uint64_t address,
    uint32_t length,
    std::vector<uint8_t>* bytes,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (!commandinput::IsValidAddressRange(address, length))
        {
            if (error != nullptr)
            {
                *error = L"Invalid memory range: zero length or address overflow";
            }
            break;
        }

        if (bytes != nullptr)
        {
            bytes->clear();
        }
        if (bytes == nullptr ||
            processId == 0 ||
            expectedEprocess == 0 ||
            expectedCreateTime == 0 ||
            length == 0 ||
            length > KNDBG_MAX_TRANSFER_SIZE)
        {
            if (error != nullptr)
            {
                *error =
                    L"Invalid process virtual read request";
            }
            break;
        }

        const DWORD headerLength =
            FIELD_OFFSET(
                KNDBG_PROCESS_VIRTUAL_READ_REQUEST,
                Data);
        const DWORD bufferLength = headerLength + length;
        if (bufferLength < headerLength)
        {
            if (error != nullptr)
            {
                *error =
                    L"Process virtual read buffer overflow";
            }
            break;
        }

        std::vector<uint8_t> buffer(bufferLength);
        KNDBG_PROCESS_VIRTUAL_READ_REQUEST* request =
            reinterpret_cast<
                KNDBG_PROCESS_VIRTUAL_READ_REQUEST*>(
                    buffer.data());
        request->Size = headerLength;
        request->ProcessId = processId;
        request->ExpectedEprocess = expectedEprocess;
        request->ExpectedCreateTime =
            expectedCreateTime;
        request->Address = address;
        request->Length = length;

        DWORD returned = 0;
        if (!Ioctl(
                IOCTL_KNDBG_READ_PROCESS_VIRTUAL,
                buffer.data(),
                headerLength,
                bufferLength,
                &returned,
                error))
        {
            break;
        }
        if (returned < headerLength)
        {
            if (error != nullptr)
            {
                *error =
                    L"Short process virtual read response";
            }
            break;
        }

        const KNDBG_PROCESS_VIRTUAL_READ_REQUEST* response =
            reinterpret_cast<
                const KNDBG_PROCESS_VIRTUAL_READ_REQUEST*>(
                    buffer.data());
        if (response->Size != bufferLength ||
            response->Flags != 0 ||
            response->Reserved != 0 ||
            response->Reserved2 != 0 ||
            response->ProcessId != processId ||
            response->ExpectedEprocess != expectedEprocess ||
            response->ExpectedCreateTime !=
                expectedCreateTime ||
            response->Address != address ||
            response->Length != length ||
            returned < headerLength + length)
        {
            if (error != nullptr)
            {
                *error =
                    L"Invalid process virtual read response";
            }
            break;
        }

        bytes->assign(
            buffer.begin() + headerLength,
            buffer.begin() + headerLength + length);
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::WriteMemory(uint64_t address, const std::vector<uint8_t>& bytes, std::wstring* error)
{
    bool ok = false;

    do
    {
        if (!commandinput::IsValidAddressRange(address, bytes.size()))
        {
            if (error != nullptr)
            {
                *error = L"Invalid memory range: zero length or address overflow";
            }
            break;
        }

        if (bytes.empty() || bytes.size() > KNDBG_MAX_TRANSFER_SIZE)
        {
            if (error != nullptr)
            {
                *error = L"Invalid write length";
            }
            break;
        }

        DWORD bufferLength = static_cast<DWORD>(FIELD_OFFSET(KNDBG_WRITE_REQUEST, Data) + bytes.size());
        std::vector<uint8_t> buffer(bufferLength);
        KNDBG_WRITE_REQUEST* request = reinterpret_cast<KNDBG_WRITE_REQUEST*>(buffer.data());
        request->Size = bufferLength;
        request->Address = address;
        request->Length = static_cast<uint32_t>(bytes.size());
        request->Acknowledge = KNDBG_WRITE_ACK_MAGIC;
        memcpy(request->Data, bytes.data(), bytes.size());

        DWORD returned = 0;
        if (!Ioctl(IOCTL_KNDBG_WRITE_VIRTUAL, buffer.data(), bufferLength, bufferLength, &returned, error))
        {
            break;
        }

        if (returned < FIELD_OFFSET(KNDBG_WRITE_REQUEST, Data))
        {
            if (error != nullptr)
            {
                *error = L"Short write response header";
            }
            break;
        }

        if (request->Length != bytes.size())
        {
            if (error != nullptr)
            {
                *error = L"Short write: requested=" + std::to_wstring(bytes.size()) +
                         L" written=" + std::to_wstring(request->Length);
            }
            break;
        }

        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::QueryAddress(uint64_t address, uint32_t length, AddressQueryInfo* info, std::wstring* error)
{
    bool ok = false;

    do
    {
        if (info == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"Invalid query output";
            }
            break;
        }

        if (length == 0 || length > KNDBG_MAX_TRANSFER_SIZE)
        {
            if (error != nullptr)
            {
                *error = L"Invalid query length";
            }
            break;
        }

        *info = AddressQueryInfo{};

        KNDBG_ADDRESS_QUERY_REQUEST request = {};
        request.Size = sizeof(request);
        request.Address = address;
        request.Length = length;

        union
        {
            KNDBG_ADDRESS_QUERY_REQUEST Request;
            KNDBG_ADDRESS_QUERY_RESPONSE Response;
        } buffer = {};

        buffer.Request = request;

        DWORD returned = 0;
        if (!Ioctl(IOCTL_KNDBG_QUERY_ADDRESS, &buffer, sizeof(request), sizeof(buffer.Response), &returned, error))
        {
            break;
        }

        if (returned < sizeof(KNDBG_ADDRESS_QUERY_RESPONSE))
        {
            if (error != nullptr)
            {
                *error = L"Short query response";
            }
            break;
        }

        info->Address = buffer.Response.Address;
        info->RequestedLength = buffer.Response.RequestedLength;
        info->ProbedLength = buffer.Response.ProbedLength;
        info->IsReadable = buffer.Response.IsReadable != 0;
        info->WriteGateEnabled =
            buffer.Response.IsWritable != 0 ||
            (buffer.Response.Reserved & KNDBG_ADDRESS_QUERY_RESERVED_WRITE_GATE) != 0;

        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::QueryAddress(uint64_t address, uint32_t length, std::wstring* summary, std::wstring* error)
{
    AddressQueryInfo info = {};
    if (!QueryAddress(address, length, &info, error))
    {
        return false;
    }

    if (summary != nullptr)
    {
        std::wstringstream stream;
        stream << L"address=0x" << std::hex << info.Address
               << L" readable=" << std::dec << (info.IsReadable ? 1 : 0)
               << L" write_gate=" << (info.WriteGateEnabled ? 1 : 0)
               << L" pte_writable=n/a"
               << L" probed=" << info.ProbedLength
               << L" requested=" << info.RequestedLength
               << L" probe_scope=current_as"
               << L" note=first_byte";
        *summary = stream.str();
    }

    return true;
}

bool DeviceClient::TranslateVirtual(
    uint64_t directoryTableBase,
    uint64_t virtualAddress,
    uint32_t length,
    PhysicalTranslationInfo* info,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (!commandinput::IsValidAddressRange(virtualAddress, length))
        {
            if (error != nullptr)
            {
                *error = L"Invalid memory range: zero length or address overflow";
            }
            break;
        }

        if (info == nullptr || length == 0 || length > KNDBG_MAX_TRANSFER_SIZE)
        {
            if (error != nullptr)
            {
                *error = L"Invalid translation request";
            }
            break;
        }

        union
        {
            KNDBG_TRANSLATE_VIRTUAL_REQUEST Request;
            KNDBG_TRANSLATE_VIRTUAL_RESPONSE Response;
        } buffer = {};

        buffer.Request.Size = sizeof(KNDBG_TRANSLATE_VIRTUAL_REQUEST);
        buffer.Request.DirectoryTableBase = directoryTableBase;
        buffer.Request.VirtualAddress = virtualAddress;
        buffer.Request.Length = length;

        DWORD returned = 0;
        if (!Ioctl(
                IOCTL_KNDBG_TRANSLATE_VIRTUAL,
                &buffer,
                sizeof(KNDBG_TRANSLATE_VIRTUAL_REQUEST),
                sizeof(KNDBG_TRANSLATE_VIRTUAL_RESPONSE),
                &returned,
                error))
        {
            break;
        }

        if (returned < sizeof(KNDBG_TRANSLATE_VIRTUAL_RESPONSE))
        {
            if (error != nullptr)
            {
                *error = L"Short translation response";
            }
            break;
        }

        info->Flags = buffer.Response.Flags;
        info->DirectoryTableBase = buffer.Response.DirectoryTableBase;
        info->VirtualAddress = buffer.Response.VirtualAddress;
        info->PhysicalAddress = buffer.Response.PhysicalAddress;
        info->PageSize = buffer.Response.PageSize;
        info->PageOffset = buffer.Response.PageOffset;
        info->PageBytes = buffer.Response.PageBytes;
        info->RequestedLength = buffer.Response.RequestedLength;
        info->TranslatedLength = buffer.Response.TranslatedLength;
        info->PagingLevels = buffer.Response.PagingLevels;
        info->Pml4e = buffer.Response.Pml4e;
        info->Pml5e = buffer.Response.Pml5e;
        info->Pdpte = buffer.Response.Pdpte;
        info->Pde = buffer.Response.Pde;
        info->Pte = buffer.Response.Pte;
        info->Pml5eAddress = buffer.Response.Pml5eAddress;
        info->Pml4eAddress = buffer.Response.Pml4eAddress;
        info->PdpteAddress = buffer.Response.PdpteAddress;
        info->PdeAddress = buffer.Response.PdeAddress;
        info->PteAddress = buffer.Response.PteAddress;

        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::FlushVirtual(uint64_t virtualAddress, uint32_t length, std::wstring* error)
{
    return FlushVirtual(virtualAddress, length, 0, 0, error);
}

bool DeviceClient::FlushVirtual(
    uint64_t virtualAddress,
    uint32_t length,
    uint32_t processId,
    uint64_t directoryTableBase,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (length == 0 || length > KNDBG_MAX_TRANSFER_SIZE)
        {
            if (error != nullptr)
            {
                *error = L"Invalid virtual flush length";
            }
            break;
        }

        KNDBG_FLUSH_VIRTUAL_REQUEST request = {};
        request.Size = sizeof(KNDBG_FLUSH_VIRTUAL_REQUEST);
        request.VirtualAddress = virtualAddress;
        request.Length = length;
        request.ProcessId = processId;
        request.Acknowledge = KNDBG_WRITE_ACK_MAGIC;
        request.DirectoryTableBase = directoryTableBase;
        if (directoryTableBase != 0)
        {
            request.Flags |= KNDBG_FLUSH_FLAG_PROCESS_DTB;
        }

        DWORD returned = 0;
        if (!Ioctl(
                IOCTL_KNDBG_FLUSH_VIRTUAL,
                &request,
                sizeof(request),
                sizeof(request),
                &returned,
                error))
        {
            break;
        }

        if (returned < sizeof(KNDBG_FLUSH_VIRTUAL_REQUEST))
        {
            if (error != nullptr)
            {
                *error = L"Short virtual flush response";
            }
            break;
        }

        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::SetProcessProtection(
    uint32_t processId,
    uint32_t protectionFieldOffset,
    uint8_t  newProtection,
    uint8_t* oldProtection,
    uint8_t* readBackProtection,
    uint64_t* eprocessAddress,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (processId == 0 || protectionFieldOffset == 0 || protectionFieldOffset > 0x2000)
        {
            if (error != nullptr)
            {
                *error = L"Invalid SetProcessProtection request";
            }
            break;
        }

        union
        {
            KNDBG_SET_PROCESS_PROTECTION_REQUEST Request;
            KNDBG_SET_PROCESS_PROTECTION_RESPONSE Response;
            unsigned char Padding[
                sizeof(KNDBG_SET_PROCESS_PROTECTION_REQUEST) >= sizeof(KNDBG_SET_PROCESS_PROTECTION_RESPONSE)
                    ? sizeof(KNDBG_SET_PROCESS_PROTECTION_REQUEST)
                    : sizeof(KNDBG_SET_PROCESS_PROTECTION_RESPONSE)];
        } buffer = {};

        buffer.Request.Size = sizeof(KNDBG_SET_PROCESS_PROTECTION_REQUEST);
        buffer.Request.ProcessId = processId;
        buffer.Request.ProtectionFieldOffset = protectionFieldOffset;
        buffer.Request.NewProtection = newProtection;
        buffer.Request.Acknowledge = KNDBG_WRITE_ACK_MAGIC;

        DWORD returned = 0;
        if (!Ioctl(
                IOCTL_KNDBG_SET_PROCESS_PROTECTION,
                &buffer,
                sizeof(KNDBG_SET_PROCESS_PROTECTION_REQUEST),
                sizeof(KNDBG_SET_PROCESS_PROTECTION_RESPONSE),
                &returned,
                error))
        {
            break;
        }

        if (returned < sizeof(KNDBG_SET_PROCESS_PROTECTION_RESPONSE))
        {
            if (error != nullptr)
            {
                *error = L"Short SetProcessProtection response";
            }
            break;
        }

        if (oldProtection != nullptr)
        {
            *oldProtection = buffer.Response.OldProtection;
        }
        if (readBackProtection != nullptr)
        {
            *readBackProtection = buffer.Response.ReadBackProtection;
        }
        if (eprocessAddress != nullptr)
        {
            *eprocessAddress = buffer.Response.EprocessAddress;
        }

        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::ControlIotrace(
    uint32_t mode,
    uint64_t driverObjectAddress,
    uint32_t* armed,
    uint64_t* eventsRecorded,
    uint64_t* eventsDropped,
    std::wstring* error,
    DWORD* deviceError)
{
    bool ok = false;

    do
    {
        if (armed != nullptr)
        {
            *armed = 0;
        }
        if (eventsRecorded != nullptr)
        {
            *eventsRecorded = 0;
        }
        if (eventsDropped != nullptr)
        {
            *eventsDropped = 0;
        }

        union
        {
            KNDBG_IOTRACE_CONTROL_REQUEST Request;
            KNDBG_IOTRACE_CONTROL_RESPONSE Response;
            unsigned char Padding[
                sizeof(KNDBG_IOTRACE_CONTROL_REQUEST) >= sizeof(KNDBG_IOTRACE_CONTROL_RESPONSE)
                    ? sizeof(KNDBG_IOTRACE_CONTROL_REQUEST)
                    : sizeof(KNDBG_IOTRACE_CONTROL_RESPONSE)];
        } buffer = {};

        buffer.Request.Size = sizeof(buffer.Request);
        buffer.Request.Flags = 0;
        buffer.Request.Mode = mode;
        buffer.Request.DriverObjectAddress = driverObjectAddress;
        buffer.Request.Acknowledge = KNDBG_WRITE_ACK_MAGIC;

        DWORD returned = 0;
        if (!Ioctl(
                IOCTL_KNDBG_IOTRACE_CONTROL,
                &buffer,
                sizeof(buffer.Request),
                sizeof(buffer.Response),
                &returned,
                error,
                deviceError))
        {
            break;
        }
        if (returned < sizeof(buffer.Response) || buffer.Response.Size != sizeof(buffer.Response))
        {
            if (error != nullptr)
            {
                *error = L"Short iotrace control response";
            }
            break;
        }

        if (buffer.Response.NtStatus != 0)
        {
            if (deviceError != nullptr)
            {
                *deviceError = buffer.Response.NtStatus;
            }
            if (error != nullptr)
            {
                std::wstringstream stream;
                stream << L"iotrace control failed: ntstatus=0x" << std::hex <<
                    buffer.Response.NtStatus;
                *error = stream.str();
            }
            break;
        }

        if (armed != nullptr)
        {
            *armed = buffer.Response.Armed;
        }
        if (eventsRecorded != nullptr)
        {
            *eventsRecorded = buffer.Response.EventsRecorded;
        }
        if (eventsDropped != nullptr)
        {
            *eventsDropped = buffer.Response.EventsDropped;
        }
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::DrainIotrace(
    std::vector<IotraceRecord>* records,
    uint64_t* totalDropped,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (records == nullptr)
        {
            break;
        }
        records->clear();
        if (totalDropped != nullptr)
        {
            *totalDropped = 0;
        }

        const uint32_t maxRecords = KNDBG_IOTRACE_DRAIN_MAX;
        const size_t bufferBytes =
            FIELD_OFFSET(KNDBG_IOTRACE_DRAIN_RESPONSE, Records) +
            static_cast<size_t>(maxRecords) * sizeof(KNDBG_IOTRACE_RECORD);
        std::vector<unsigned char> buffer(bufferBytes, 0);

        auto* request = reinterpret_cast<KNDBG_IOTRACE_DRAIN_REQUEST*>(buffer.data());
        request->Size = sizeof(*request);
        request->Flags = 0;
        request->MaxRecords = maxRecords;

        DWORD returned = 0;
        if (!Ioctl(
                IOCTL_KNDBG_IOTRACE_DRAIN,
                buffer.data(),
                static_cast<DWORD>(bufferBytes),
                static_cast<DWORD>(bufferBytes),
                &returned,
                error))
        {
            break;
        }

        const size_t headerBytes =
            FIELD_OFFSET(KNDBG_IOTRACE_DRAIN_RESPONSE, Records);
        if (returned < headerBytes)
        {
            if (error != nullptr)
            {
                *error = L"Short iotrace drain response";
            }
            break;
        }

        auto* response = reinterpret_cast<KNDBG_IOTRACE_DRAIN_RESPONSE*>(buffer.data());
        const size_t count = response->RecordCount;
        if (count > maxRecords ||
            returned < headerBytes + count * sizeof(KNDBG_IOTRACE_RECORD))
        {
            if (error != nullptr)
            {
                *error = L"Malformed iotrace drain response";
            }
            break;
        }

        records->reserve(count);
        for (size_t index = 0; index < count; ++index)
        {
            const KNDBG_IOTRACE_RECORD& src = response->Records[index];
            IotraceRecord record = {};
            record.Sequence = src.Sequence;
            record.Timestamp100ns = src.Timestamp100ns;
            record.IoctlCode = src.IoctlCode;
            record.ProcessId = src.ProcessId;
            record.InputLength = src.InputLength;
            record.OutputLength = src.OutputLength;
            records->push_back(record);
        }
        if (totalDropped != nullptr)
        {
            *totalDropped = response->TotalDropped;
        }
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::SetProcessLogging(
    uint32_t processId,
    uint32_t loggingFlags,
    uint32_t* appliedFlags,
    uint32_t* informationClassUsed,
    uint32_t* ntStatus,
    uint64_t* eprocessAddress,
    std::wstring* error,
    bool disable,
    ProcessLoggingAction* observation,
    uint64_t expectedDeviceEpoch)
{
    std::lock_guard<std::mutex> connection(managedCallbackMutex_);
    bool ok = false;
    ProcessLoggingAction result;
    result.Subject.Pid = processId;
    result.RequestedUtc = TimelineControlUtc();
    result.ExpectedDeviceEpoch = expectedDeviceEpoch;
    result.DeviceEpoch = ObservationEpoch();
    result.RequestedFlags = disable ? 0 : (loggingFlags ? loggingFlags : KNDBG_PROCESS_LOG_DEFAULT);
    result.Step = ProcessLoggingStep::DriverNotSubmitted;

    do
    {
        if (processId == 0)
        {
            result.Win32Status = ERROR_INVALID_PARAMETER;
            if (error != nullptr)
            {
                *error = L"Invalid SetProcessLogging request";
            }
            break;
        }

        if (!result.DeviceEpoch || (expectedDeviceEpoch && expectedDeviceEpoch != result.DeviceEpoch))
        {
            result.Win32Status = ERROR_INVALID_HANDLE;
            if (error) { *error = L"Process logging device connection unavailable or replaced"; }
            break;
        }
        union
        {
            KNDBG_SET_PROCESS_LOGGING_REQUEST Request;
            KNDBG_SET_PROCESS_LOGGING_RESPONSE Response;
            unsigned char Padding[
                sizeof(KNDBG_SET_PROCESS_LOGGING_REQUEST) >= sizeof(KNDBG_SET_PROCESS_LOGGING_RESPONSE)
                    ? sizeof(KNDBG_SET_PROCESS_LOGGING_REQUEST)
                    : sizeof(KNDBG_SET_PROCESS_LOGGING_RESPONSE)];
        } buffer = {};

        buffer.Request.Size = sizeof(KNDBG_SET_PROCESS_LOGGING_REQUEST);
        buffer.Request.ProcessId = processId;
        buffer.Request.Flags = disable ? KNDBG_SET_PROCESS_LOGGING_FLAG_DISABLE : 0;
        buffer.Request.LoggingFlags = result.RequestedFlags;
        buffer.Request.Acknowledge = KNDBG_WRITE_ACK_MAGIC;

        result.RequestedUtc = TimelineControlUtc();
        const bool delivered = Ioctl(IOCTL_KNDBG_SET_PROCESS_LOGGING, &buffer,
            sizeof(KNDBG_SET_PROCESS_LOGGING_REQUEST), sizeof(KNDBG_SET_PROCESS_LOGGING_RESPONSE),
            &result.ReturnedBytes, error, &result.Win32Status, true);
        result.ReturnedUtc = TimelineControlUtc();
        DecodeProcessLoggingReply(result, delivered, buffer.Response);
        if (result.Step != ProcessLoggingStep::DriverReturned)
        {
            if (delivered && error != nullptr)
            {
                *error = L"Invalid SetProcessLogging response, outcome unconfirmed";
            }
            break;
        }

        if (appliedFlags != nullptr)
        {
            *appliedFlags = buffer.Response.LoggingFlagsApplied;
        }
        if (informationClassUsed != nullptr)
        {
            *informationClassUsed = buffer.Response.InformationClassUsed;
        }
        if (ntStatus != nullptr)
        {
            *ntStatus = buffer.Response.NtStatus;
        }
        if (eprocessAddress != nullptr)
        {
            *eprocessAddress = buffer.Response.EprocessAddress;
        }

        ok = true;
    } while (false);

    if (!result.ReturnedUtc) { result.ReturnedUtc = TimelineControlUtc(); }
    if (observation) { *observation = result; }
    return ok;
}

bool DeviceClient::ReadPhysical(uint64_t physicalAddress, uint32_t length, std::vector<uint8_t>* bytes, std::wstring* error)
{
    bool ok = false;

    do
    {
        if (!commandinput::IsValidAddressRange(physicalAddress, length))
        {
            if (error != nullptr)
            {
                *error = L"Invalid memory range: zero length or address overflow";
            }
            break;
        }

        if (bytes == nullptr || length == 0 || length > KNDBG_MAX_TRANSFER_SIZE)
        {
            if (error != nullptr)
            {
                *error = L"Invalid physical read length";
            }
            break;
        }

        DWORD bufferLength = FIELD_OFFSET(KNDBG_PHYSICAL_READ_REQUEST, Data) + length;
        std::vector<uint8_t> buffer(bufferLength);
        KNDBG_PHYSICAL_READ_REQUEST* request = reinterpret_cast<KNDBG_PHYSICAL_READ_REQUEST*>(buffer.data());
        request->Size = FIELD_OFFSET(KNDBG_PHYSICAL_READ_REQUEST, Data);
        request->PhysicalAddress = physicalAddress;
        request->Length = length;

        DWORD returned = 0;
        if (!Ioctl(
                IOCTL_KNDBG_READ_PHYSICAL,
                buffer.data(),
                FIELD_OFFSET(KNDBG_PHYSICAL_READ_REQUEST, Data),
                bufferLength,
                &returned,
                error))
        {
            break;
        }

        if (returned < FIELD_OFFSET(KNDBG_PHYSICAL_READ_REQUEST, Data))
        {
            if (error != nullptr)
            {
                *error = L"Short physical read response";
            }
            break;
        }

        uint32_t copied = reinterpret_cast<KNDBG_PHYSICAL_READ_REQUEST*>(buffer.data())->Length;
        if (copied > length)
        {
            if (error != nullptr)
            {
                *error = L"Invalid physical copied length";
            }
            break;
        }

        if (returned < FIELD_OFFSET(KNDBG_PHYSICAL_READ_REQUEST, Data) + copied)
        {
            if (error != nullptr)
            {
                *error = L"Short physical read data response";
            }
            break;
        }

        bytes->assign(
            buffer.begin() + FIELD_OFFSET(KNDBG_PHYSICAL_READ_REQUEST, Data),
            buffer.begin() + FIELD_OFFSET(KNDBG_PHYSICAL_READ_REQUEST, Data) + copied);
        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::GetPhysicalMemoryRanges(
    std::vector<PhysicalMemoryRange>* ranges,
    uint64_t* totalBytes,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (ranges == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"Invalid physical-range output";
            }
            break;
        }

        ranges->clear();
        if (totalBytes != nullptr)
        {
            *totalBytes = 0;
        }

        KNDBG_PHYSICAL_RANGES_RESPONSE response = {};
        DWORD returned = 0;
        if (!Ioctl(
                IOCTL_KNDBG_GET_PHYSICAL_RANGES,
                &response,
                0,
                sizeof(response),
                &returned,
                error))
        {
            break;
        }

        if (returned < sizeof(response) ||
            response.RangeCount > KNDBG_MAX_PHYSICAL_RANGES)
        {
            if (error != nullptr)
            {
                *error = L"Short or invalid physical-range response";
            }
            break;
        }

        uint64_t summed = 0;
        bool overflow = false;
        ranges->reserve(response.RangeCount);
        for (uint32_t index = 0; index < response.RangeCount; ++index)
        {
            const KNDBG_PHYSICAL_RANGE& entry = response.Ranges[index];
            if (entry.ByteCount == 0)
            {
                continue;
            }

            if (summed > (std::numeric_limits<uint64_t>::max)() - entry.ByteCount)
            {
                overflow = true;
                break;
            }

            PhysicalMemoryRange range = {};
            range.BaseAddress = entry.BaseAddress;
            range.ByteCount = entry.ByteCount;
            ranges->push_back(range);
            summed += entry.ByteCount;
        }

        if (overflow)
        {
            ranges->clear();
            if (error != nullptr)
            {
                *error = L"Physical-range byte count overflow";
            }
            break;
        }

        if (totalBytes != nullptr)
        {
            *totalBytes = summed;
        }

        ok = true;
    } while (false);

    return ok;
}

bool DeviceClient::WritePhysical(uint64_t physicalAddress, const std::vector<uint8_t>& bytes, std::wstring* error)
{
    bool ok = false;

    do
    {
        if (!commandinput::IsValidAddressRange(physicalAddress, bytes.size()))
        {
            if (error != nullptr)
            {
                *error = L"Invalid memory range: zero length or address overflow";
            }
            break;
        }

        if (bytes.empty() || bytes.size() > KNDBG_MAX_TRANSFER_SIZE)
        {
            if (error != nullptr)
            {
                *error = L"Invalid physical write length";
            }
            break;
        }

        DWORD bufferLength = static_cast<DWORD>(FIELD_OFFSET(KNDBG_PHYSICAL_WRITE_REQUEST, Data) + bytes.size());
        std::vector<uint8_t> buffer(bufferLength);
        KNDBG_PHYSICAL_WRITE_REQUEST* request = reinterpret_cast<KNDBG_PHYSICAL_WRITE_REQUEST*>(buffer.data());
        request->Size = bufferLength;
        request->PhysicalAddress = physicalAddress;
        request->Length = static_cast<uint32_t>(bytes.size());
        request->Acknowledge = KNDBG_WRITE_ACK_MAGIC;
        memcpy(request->Data, bytes.data(), bytes.size());

        DWORD returned = 0;
        if (!Ioctl(IOCTL_KNDBG_WRITE_PHYSICAL, buffer.data(), bufferLength, bufferLength, &returned, error))
        {
            break;
        }

        if (returned < FIELD_OFFSET(KNDBG_PHYSICAL_WRITE_REQUEST, Data))
        {
            if (error != nullptr)
            {
                *error = L"Short physical write response header";
            }
            break;
        }

        if (request->Length != bytes.size())
        {
            if (error != nullptr)
            {
                *error = L"Short physical write: requested=" + std::to_wstring(bytes.size()) +
                         L" written=" + std::to_wstring(request->Length);
            }
            break;
        }

        ok = true;
    } while (false);

    return ok;
}
