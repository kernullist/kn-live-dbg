#pragma once

#include <Windows.h>
#include "AddressSpaceDescriptor.h"
#include "../shared/KnLiveDbgIoctl.h"
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>

struct ProcessAddressContext
{
    uint32_t Flags;
    uint32_t ProcessId;
    uint64_t Eprocess;
    uint64_t DirectoryTableBase;
    uint64_t UserDirectoryTableBase;
};

// ABI 17 returns a fixed control reply. Its length is never a count of
// process bytes read. Keep local validation separate from transport errors.
struct ProcessResolveObservation
{
    uint64_t Epoch = 0;
    uint32_t Abi = 0;
    bool Attempted = false;
    bool Succeeded = false;
    DWORD Win32 = ERROR_SUCCESS;
    DWORD Returned = 0;
    std::optional<uint32_t> ReportedSize;
    const wchar_t* Rejection = nullptr;
};

static_assert(sizeof(KNDBG_PROCESS_RESOLVE_REQUEST) == 24 && sizeof(KNDBG_PROCESS_RESOLVE_RESPONSE) == 40);

// The caller holds the device connection from sampling the epoch through
// publication. Only the successful, validated path updates the context.
template<class Send>
bool ObserveProcessResolve(uint32_t pid, uint32_t dtbOffset, uint32_t userOffset,
    ProcessAddressContext* context, std::wstring* error, DWORD* deviceError,
    ProcessResolveObservation& receipt, uint64_t expectedEpoch, uint64_t epoch,
    bool qualified, const AddressSpaceDescriptor& space, Send send)
{
    receipt = {};
    receipt.Epoch = epoch;
    receipt.Abi = qualified && epoch ? KNDBG_ABI_VERSION : 0;
    if (deviceError) { *deviceError = ERROR_SUCCESS; }
    const auto reject = [&](const wchar_t* reason, DWORD status, const wchar_t* message)
    {
        receipt.Rejection = reason;
        if (deviceError) { *deviceError = status; }
        if (error) { *error = message; }
        return false;
    };
    if (!context || !pid || !dtbOffset || dtbOffset > 0x4000 || userOffset > 0x4000)
    {
        return reject(L"lookup_request", ERROR_INVALID_PARAMETER, L"Invalid process resolve request");
    }
    if (!epoch)
    {
        return reject(L"lookup_closed", ERROR_INVALID_HANDLE, L"Device is not open");
    }
    if (expectedEpoch && expectedEpoch != epoch)
    {
        return reject(L"source_changed", ERROR_INVALID_HANDLE, L"Process lookup connection changed");
    }
    if (expectedEpoch && (!qualified || !space.Valid()))
    {
        return reject(L"lookup_unqualified", ERROR_INVALID_DATA, L"Process lookup source is not qualified");
    }

    KNDBG_PROCESS_RESOLVE_REQUEST request{};
    request.Size = sizeof(request);
    request.ProcessId = pid;
    request.DirectoryTableBaseOffset = dtbOffset;
    request.UserDirectoryTableBaseOffset = userOffset;
    KNDBG_PROCESS_RESOLVE_RESPONSE reply{};
    std::memcpy(&reply, &request, sizeof(request));
    receipt.Attempted = true;
    receipt.Succeeded = send(IOCTL_KNDBG_RESOLVE_PROCESS, &reply, sizeof(request), sizeof(reply),
        &receipt.Returned, &receipt.Win32);
    if (!receipt.Succeeded)
    {
        // The returned length is evidence even on failure. No contents of
        // the in/out buffer can then be attributed to a valid response.
        if (deviceError) { *deviceError = receipt.Win32; }
        return false;
    }
    if (receipt.Returned >= sizeof(reply.Size) && receipt.Returned <= sizeof(reply))
    {
        receipt.ReportedSize = reply.Size;
    }
    if (receipt.Returned < sizeof(reply))
    {
        return reject(L"lookup_reply_short", ERROR_INSUFFICIENT_BUFFER, L"Short process resolve response");
    }
    if (receipt.Returned != sizeof(reply))
    {
        return reject(L"lookup_reply_length", ERROR_INVALID_DATA, L"Invalid process resolve response length");
    }
    if (reply.Size != sizeof(reply))
    {
        return reject(L"lookup_reply_size", ERROR_INVALID_DATA, L"Invalid process resolve response size");
    }
    if (reply.Reserved || (reply.Flags & ~KNDBG_PROCESS_FLAG_USER_DTB_AVAILABLE))
    {
        return reject(L"lookup_reply_flags", ERROR_INVALID_DATA, L"Invalid process resolve flags or reserved field");
    }
    if (reply.ProcessId != pid || !reply.Eprocess || (reply.Eprocess & 7) ||
        (space.Valid() && !space.KernelRange(reply.Eprocess, sizeof(uint64_t))))
    {
        return reject(L"lookup_identity", ERROR_INVALID_DATA, L"Invalid process resolve identity");
    }
    constexpr uint64_t rootMask = 0x000ffffffffff000ull;
    const bool userRoot = reply.UserDirectoryTableBase != 0;
    if (!reply.DirectoryTableBase || ((reply.DirectoryTableBase | reply.UserDirectoryTableBase) & ~rootMask) ||
        (userRoot && !userOffset) || userRoot != ((reply.Flags & KNDBG_PROCESS_FLAG_USER_DTB_AVAILABLE) != 0))
    {
        return reject(L"lookup_root", ERROR_INVALID_DATA, L"Invalid process resolve directory bases");
    }
    *context = {reply.Flags, reply.ProcessId, reply.Eprocess, reply.DirectoryTableBase, reply.UserDirectoryTableBase};
    return true;
}
