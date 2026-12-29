#pragma once

#include "DeviceClient.h"
#include "../shared/KnLiveDbgPaging.h"
#include "../shared/KnLiveDbgTranslationObservation.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <optional>

// Evidence from a single ABI 17 control call. Transport, walk status and
// publication are independent. The walk is not an atomic snapshot.
struct NativeTranslationObservation
{
    uint64_t Epoch = 0;
    uint32_t Abi = 0;
    bool Attempted = false;
    bool Succeeded = false;
    DWORD Win32 = ERROR_SUCCESS;
    DWORD Returned = 0;
    std::optional<uint32_t> ReportedSize;
    const wchar_t* Rejection = nullptr;
    bool Accepted = false;
    uint32_t Levels = 0;
    uint32_t Entries = 0;
    uint64_t PageSize = 0;
    uint32_t Translated = 0;
    bool AllUser = false;
    bool AllWritable = false;
    bool AnyNx = false;
    bool ObservationRequested = false;
    std::optional<uint32_t> WalkStatus;
    uint32_t WalkLevels = 0;
    uint32_t ReadCount = 0;
    std::array<KNDBG_TRANSLATE_ENTRY_READ, KNDBG_TRANSLATE_MAX_ENTRY_READS> Reads{};
};

// Only trust a complete echo and a consecutive prefix of attempted levels.
// Never infer the status of an unread entry or another walk.
inline const wchar_t* ValidateNativeTranslationObservation(const KNDBG_TRANSLATE_OBSERVATION_REQUEST& q,
    const KNDBG_TRANSLATE_OBSERVATION_RESPONSE& r, const AddressSpaceDescriptor& space,
    NativeTranslationObservation& receipt)
{
    constexpr uint32_t accessViolation = 0xc0000005u;
    constexpr uint32_t invalidParameter = 0xc000000du;
    constexpr uint32_t partialCopy = 0x8000000du;
    constexpr uint64_t frameMask = 0x000ffffffffff000ull;
    const uint32_t levels = space.VirtualAddressBits == 57 ? 5u : 4u;
    if (!KnDbgTranslationObservationRequestValid(q) || r.Size != sizeof(r) ||
        r.Version != KNDBG_TRANSLATE_OBSERVATION_VERSION || r.DriverAbi != KNDBG_ABI_VERSION ||
        r.StatusDomain != KNDBG_STATUS_DOMAIN_NTSTATUS || r.Reserved ||
        std::memcmp(&r.Request, &q, sizeof(q)) != 0)
    {
        return L"translation_observation_header";
    }
    if (!space.Valid() || r.PagingLevels != levels || r.ReadCount > levels)
    {
        return L"translation_observation_levels";
    }
    const uint32_t initialFailure = !space.Canonical(q.Query.VirtualAddress) ? accessViolation :
        q.Query.DirectoryTableBase && !(q.Query.DirectoryTableBase & frameMask) ? invalidParameter : 0;
    if (initialFailure ? r.ReadCount != 0 || r.RawStatus != initialFailure : !r.ReadCount)
    {
        return L"translation_observation_start";
    }
    bool stopped = false;
    for (uint32_t i = 0; i < KNDBG_TRANSLATE_MAX_ENTRY_READS; ++i)
    {
        const auto& row = r.Reads[i];
        if (i >= r.ReadCount)
        {
            if (row.Level || row.CopyAttempted || row.RawStatus || row.Transferred)
            {
                return L"translation_unused_read";
            }
            continue;
        }
        if (row.Level != levels - i || row.CopyAttempted > 1 || row.Transferred > sizeof(uint64_t) ||
            (!row.CopyAttempted && (row.Transferred || row.RawStatus != invalidParameter)) ||
            (row.RawStatus && !(row.RawStatus & 0x80000000u)))
        {
            return L"translation_entry_read";
        }
        if (row.RawStatus || row.Transferred != sizeof(uint64_t))
        {
            const auto failure = row.RawStatus ? row.RawStatus : partialCopy;
            if (i + 1 != r.ReadCount || r.RawStatus != failure)
            {
                return L"translation_read_status";
            }
            stopped = true;
        }
    }
    if (r.RawStatus)
    {
        const KNDBG_TRANSLATE_VIRTUAL_RESPONSE empty{};
        if ((!initialFailure && !stopped && r.RawStatus != accessViolation) ||
            std::memcmp(&r.Translation, &empty, sizeof(empty)) != 0)
        {
            return L"translation_failure_payload";
        }
    }
    else
    {
        const auto leaf = r.Translation.PageSize == (1ull << 30) ? 3u :
            r.Translation.PageSize == (1ull << 21) ? 2u : 1u;
        if (r.ReadCount != levels - leaf + 1)
        {
            return L"translation_read_count";
        }
    }
    receipt.WalkStatus = r.RawStatus;
    receipt.WalkLevels = levels;
    receipt.ReadCount = r.ReadCount;
    std::copy_n(r.Reads, r.ReadCount, receipt.Reads.begin());
    return nullptr;
}

// Check only the supplied reply. Never issue a second walk to explain the
// first one. A rejected reply must leave the caller's prior output intact.
inline const wchar_t* ValidateNativeTranslationReply(const KNDBG_TRANSLATE_VIRTUAL_REQUEST& q,
    const KNDBG_TRANSLATE_VIRTUAL_RESPONSE& r, const AddressSpaceDescriptor& space,
    NativeTranslationObservation& observation)
{
    constexpr uint64_t frameMask = 0x000ffffffffff000ull;
    if (r.Size != sizeof(r)) { return L"translation_reply_size"; }
    if (r.Reserved2) { return L"translation_reserved"; }
    if (r.VirtualAddress != q.VirtualAddress || r.RequestedLength != q.Length)
    {
        return L"translation_request_mismatch";
    }
    const uint32_t levels = space.VirtualAddressBits == 57 ? 5u : 4u;
    if (!space.Valid() || !space.Canonical(r.VirtualAddress) || r.PagingLevels != levels)
    {
        return L"translation_address_space";
    }
    const bool current = q.DirectoryTableBase == 0;
    if (!r.DirectoryTableBase || (r.DirectoryTableBase & ~frameMask) ||
        (!current && r.DirectoryTableBase != (q.DirectoryTableBase & frameMask)))
    {
        return L"translation_root";
    }
    if (r.PageSize != 4096 && r.PageSize != (1ull << 21) && r.PageSize != (1ull << 30))
    {
        return L"translation_page_size";
    }
    const uint32_t flags = (current ? KNDBG_TRANSLATE_FLAG_CURRENT_CR3 : 0u) |
        (levels == 5 ? KNDBG_TRANSLATE_FLAG_LA57_ACTIVE : 0u) |
        (r.PageSize != 4096 ? KNDBG_TRANSLATE_FLAG_LARGE_PAGE : 0u);
    if (r.Flags != flags) { return L"translation_flags"; }
    const uint64_t offset = r.VirtualAddress & (r.PageSize - 1);
    const uint64_t remaining = r.PageSize - offset;
    if (r.PageOffset != offset || r.PageBytes != remaining ||
        r.TranslatedLength != (std::min<uint64_t>)(q.Length, remaining))
    {
        return L"translation_extent";
    }

    const uint64_t values[] = {0, r.Pte, r.Pde, r.Pdpte, r.Pml4e, r.Pml5e};
    const uint64_t locations[] = {0, r.PteAddress, r.PdeAddress, r.PdpteAddress, r.Pml4eAddress, r.Pml5eAddress};
    const uint32_t leaf = r.PageSize == 4096 ? 1u : r.PageSize == (1ull << 21) ? 2u : 3u;
    bool user = true, writable = true, nx = false;
    for (uint32_t level = 1; level <= 5; ++level)
    {
        if (level > levels || level < leaf)
        {
            if (values[level] || locations[level]) { return L"translation_unused_entry"; }
            continue;
        }
        const auto value = values[level];
        if (!KnDbgPresentPagingEntryValid(value, level) ||
            (level > 1 && ((value & 0x80) != 0) != (level == leaf)))
        {
            return L"translation_entry_shape";
        }
        const uint64_t parent = level == levels ? r.DirectoryTableBase : (values[level + 1] & frameMask);
        const auto index = (q.VirtualAddress >> (12 + 9 * (level - 1))) & 511;
        if (locations[level] != parent + index * sizeof(uint64_t)) { return L"translation_entry_location"; }
        user = user && (value & 4) != 0;
        writable = writable && (value & 2) != 0;
        nx = nx || (value >> 63) != 0;
    }
    if ((r.PhysicalAddress & (r.PageSize - 1)) != offset ||
        (r.PhysicalAddress & ~(r.PageSize - 1)) != (values[leaf] & frameMask & ~(r.PageSize - 1)))
    {
        return L"translation_physical_mismatch";
    }
    observation.Entries = levels - leaf + 1;
    observation.Levels = levels;
    observation.PageSize = r.PageSize;
    observation.Translated = r.TranslatedLength;
    observation.AllUser = user;
    observation.AllWritable = writable;
    observation.AnyNx = nx;
    return nullptr;
}

template<class Send>
bool ObserveNativeTranslation(uint64_t root, uint64_t address, uint32_t length, PhysicalTranslationInfo* info,
    std::wstring* error, NativeTranslationObservation& receipt, uint64_t expectedEpoch, uint64_t epoch,
    bool qualified, const AddressSpaceDescriptor& space, Send send, bool detailed = false)
{
    receipt = {};
    receipt.Epoch = epoch;
    receipt.Abi = qualified && epoch ? KNDBG_ABI_VERSION : 0;
    const auto reject = [&](const wchar_t* reason, const wchar_t* message)
    {
        receipt.Rejection = reason;
        if (error) { *error = message; }
        return false;
    };
    if (!length || address > UINT64_MAX - (length - 1))
    {
        return reject(L"translation_range", L"Invalid memory range: zero length or address overflow");
    }
    if (!info || length > KNDBG_MAX_TRANSFER_SIZE)
    {
        return reject(L"translation_request", L"Invalid translation request");
    }
    if (!epoch) { return reject(L"translation_closed", L"Device is not open"); }
    if (expectedEpoch && epoch != expectedEpoch)
    {
        return reject(L"source_changed", L"Translation connection changed");
    }
    if (!qualified || !space.Valid())
    {
        return reject(L"translation_unqualified", L"Translation source is not qualified");
    }
    KNDBG_TRANSLATE_OBSERVATION_REQUEST envelope{};
    auto& request = envelope.Query;
    request.Size = detailed ? sizeof(envelope) : sizeof(request);
    request.Flags = detailed ? KNDBG_TRANSLATE_REQUEST_OBSERVATION : 0;
    request.DirectoryTableBase = root;
    request.VirtualAddress = address;
    request.Length = length;
    envelope.Version = KNDBG_TRANSLATE_OBSERVATION_VERSION;
    envelope.SourceEpoch = epoch;
    KNDBG_TRANSLATE_OBSERVATION_RESPONSE observation{};
    auto& reply = observation.Translation;
    void* buffer = detailed ? static_cast<void*>(&observation) : static_cast<void*>(&reply);
    const DWORD output = detailed ? sizeof(observation) : sizeof(reply);
    std::memcpy(buffer, &envelope, request.Size);
    receipt.Attempted = true;
    receipt.ObservationRequested = detailed;
    receipt.Succeeded = send(IOCTL_KNDBG_TRANSLATE_VIRTUAL, buffer, request.Size, output,
        &receipt.Returned, &receipt.Win32);
    if (!receipt.Succeeded)
    {
        return false;
    }
    if (receipt.Returned < output)
    {
        if (receipt.Returned >= sizeof(reply.Size))
        {
            receipt.ReportedSize = detailed ? observation.Size : reply.Size;
        }
        return reject(L"translation_short", L"Short translation response");
    }
    if (receipt.Returned != output || receipt.Win32)
    {
        return reject(L"translation_transport_conflict", L"Inconsistent translation transport");
    }
    receipt.ReportedSize = detailed ? observation.Size : reply.Size;
    if (detailed)
    {
        if (const auto* reason = ValidateNativeTranslationObservation(envelope, observation, space, receipt))
        {
            return reject(reason, L"Invalid translation observation");
        }
        if (observation.RawStatus)
        {
            return reject(L"translation_failed", L"Translation failed in the driver");
        }
    }
    if (const auto* reason = ValidateNativeTranslationReply(request, reply, space, receipt))
    {
        return reject(reason, L"Invalid translation response");
    }

    info->Flags = reply.Flags;
    info->DirectoryTableBase = reply.DirectoryTableBase;
    info->VirtualAddress = reply.VirtualAddress;
    info->PhysicalAddress = reply.PhysicalAddress;
    info->PageSize = reply.PageSize;
    info->PageOffset = reply.PageOffset;
    info->PageBytes = reply.PageBytes;
    info->RequestedLength = reply.RequestedLength;
    info->TranslatedLength = reply.TranslatedLength;
    info->PagingLevels = reply.PagingLevels;
    info->Pml4e = reply.Pml4e;
    info->Pml5e = reply.Pml5e;
    info->Pdpte = reply.Pdpte;
    info->Pde = reply.Pde;
    info->Pte = reply.Pte;
    info->Pml5eAddress = reply.Pml5eAddress;
    info->Pml4eAddress = reply.Pml4eAddress;
    info->PdpteAddress = reply.PdpteAddress;
    info->PdeAddress = reply.PdeAddress;
    info->PteAddress = reply.PteAddress;
    receipt.Accepted = true;
    return true;
}
