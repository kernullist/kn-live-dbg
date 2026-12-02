#pragma once

#include "WaitMutexObservation.h"
#include <processsnapshot.h>

namespace wait_snapshot
{
    using Tick = std::optional<ULONGLONG>;
    using Error = std::optional<DWORD>;

    struct Result
    {
        Tick begin, end;
        ULONGLONG startMs = 0, endMs = 0;
        DWORD captureError = ERROR_PROC_NOT_FOUND;
        Error markerError, walkError, markerFree, snapshotFree;
    };

    struct PssApi
    {
        HMODULE module = GetModuleHandleW(L"kernel32.dll");
        decltype(&PssCaptureSnapshot) capture = reinterpret_cast<decltype(capture)>(GetProcAddress(module, "PssCaptureSnapshot"));
        decltype(&PssWalkMarkerCreate) marker = reinterpret_cast<decltype(marker)>(GetProcAddress(module, "PssWalkMarkerCreate"));
        decltype(&PssWalkSnapshot) walk = reinterpret_cast<decltype(walk)>(GetProcAddress(module, "PssWalkSnapshot"));
        decltype(&PssWalkMarkerFree) freeMarker = reinterpret_cast<decltype(freeMarker)>(GetProcAddress(module, "PssWalkMarkerFree"));
        decltype(&PssFreeSnapshot) freeSnapshot = reinterpret_cast<decltype(freeSnapshot)>(GetProcAddress(module, "PssFreeSnapshot"));
    };

    template<class Retain>
    void Walk(const std::vector<HANDLE>& selected, PSS_CAPTURE_FLAGS flags, Result& out, Retain retain)
    {
        static const PssApi api;
        out.startMs = GetTickCount64();
        out.begin = wait_mutex::Counter();
        HPSS snapshot = nullptr;
        if (api.capture && api.marker && api.walk && api.freeMarker && api.freeSnapshot)
        {
            out.captureError = api.capture(GetCurrentProcess(), flags, 0, &snapshot);
        }
        if (out.captureError == ERROR_SUCCESS)
        {
            HPSSWALK marker = nullptr;
            out.markerError = api.marker(nullptr, &marker);
            if (*out.markerError == ERROR_SUCCESS)
            {
                // ERROR_SUCCESS at the cap distinguishes a bounded walk from ERROR_NO_MORE_ITEMS.
                for (unsigned i = 0; i < 4096; ++i)
                {
                    PSS_HANDLE_ENTRY item{};
                    out.walkError = api.walk(snapshot, PSS_WALK_HANDLES, marker, &item, sizeof(item));
                    if (*out.walkError != ERROR_SUCCESS) { break; }
                    for (size_t j = 0; j < selected.size(); ++j)
                    {
                        if (selected[j] && selected[j] == item.Handle) { retain(j, item); }
                    }
                }
                out.markerFree = api.freeMarker(marker);
            }
            out.snapshotFree = api.freeSnapshot(GetCurrentProcess(), snapshot);
        }
        out.end = wait_mutex::Counter();
        out.endMs = GetTickCount64();
    }
}
