#pragma once

#include "RebootEvent.h"
#include <DbgEng.h>

// These records are internal to one pinned, stopped AMD64 dump. Only the selected
// coordinates and read receipts are serialized, never a general register dump.
struct SavedExceptionTrace
{
    static constexpr ULONG FrameLimit = 32;
    struct Frame
    {
        uint64_t ip, sp, next;
        bool virtualFrame;
        std::optional<bool> reconstructed;
    };

    const wchar_t* status = L"unavailable";
    std::wstring contextRead = L"null", recordRead = L"null";
    std::wstring context = L"null", record = L"null";
    std::optional<HRESULT> dataInterface, controlInterface, processorQuery, walk;
    std::optional<ULONG> effectiveProcessor;
    std::optional<bool> contextAgrees, recordAgrees, firstAgrees;
    std::optional<uint64_t> ip, sp;
    std::vector<Frame> frames;
    bool walked = false;

    static bool Supported(ULONG code);
    void Read(IDebugClient4& client, const SavedCrashStop& stop);
    std::wstring Fields() const;
};
