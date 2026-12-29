#pragma once

#include "KnLiveDbgIoctl.h"
#include <stddef.h>

static_assert(sizeof(KNDBG_TRANSLATE_VIRTUAL_REQUEST) == 32, "legacy translation request ABI");
static_assert(sizeof(KNDBG_TRANSLATE_VIRTUAL_RESPONSE) == 152, "legacy translation response ABI");
static_assert(sizeof(KNDBG_TRANSLATE_OBSERVATION_REQUEST) == 48, "translation observation request ABI");
static_assert(offsetof(KNDBG_TRANSLATE_OBSERVATION_REQUEST, SourceEpoch) == 40, "translation epoch offset");
static_assert(sizeof(KNDBG_TRANSLATE_ENTRY_READ) == 16, "entry read ABI");
static_assert(sizeof(KNDBG_TRANSLATE_OBSERVATION_RESPONSE) == 312, "translation observation response ABI");
static_assert(offsetof(KNDBG_TRANSLATE_OBSERVATION_RESPONSE, Request) == 32, "translation echo offset");
static_assert(offsetof(KNDBG_TRANSLATE_OBSERVATION_RESPONSE, Reads) == 80, "entry read offset");
static_assert(offsetof(KNDBG_TRANSLATE_OBSERVATION_RESPONSE, Translation) == 160, "translation offset");

inline bool KnDbgTranslationObservationRequestValid(const KNDBG_TRANSLATE_OBSERVATION_REQUEST& request)
{
    const auto& query = request.Query;
    return query.Size == sizeof(request) && query.Flags == KNDBG_TRANSLATE_REQUEST_OBSERVATION &&
        !query.Reserved && request.Version == KNDBG_TRANSLATE_OBSERVATION_VERSION &&
        !request.Reserved && request.SourceEpoch && query.Length && query.Length <= KNDBG_MAX_TRANSFER_SIZE &&
        query.VirtualAddress <= ~KNDBG_UINT64{0} - (query.Length - 1);
}

// One slot per call in the existing walk. No retry, entry address or value.
inline bool KnDbgRecordTranslationRead(KNDBG_TRANSLATE_OBSERVATION_RESPONSE& response,
    KNDBG_UINT32 level, bool attempted, KNDBG_UINT32 status, size_t transferred)
{
    if (response.ReadCount >= KNDBG_TRANSLATE_MAX_ENTRY_READS ||
        response.ReadCount >= response.PagingLevels || level != response.PagingLevels - response.ReadCount ||
        transferred > sizeof(KNDBG_UINT64))
    {
        return false;
    }
    auto& row = response.Reads[response.ReadCount++];
    row.Level = level;
    row.CopyAttempted = attempted ? 1u : 0u;
    row.RawStatus = status;
    row.Transferred = static_cast<KNDBG_UINT32>(transferred);
    return true;
}
