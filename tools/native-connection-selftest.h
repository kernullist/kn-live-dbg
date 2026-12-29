#pragma once

#include "../user/ImagePermissionObservations.h"
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <future>
#include <iostream>
#include <sstream>
#include <string_view>
#include <thread>

// Explicit lab mode only. The service must already be running. Only the
// caller's own allocation is translated, using the current root on each call.
namespace native_connection_tests
{
    constexpr uint32_t PageBytes = 4096;
    constexpr uint32_t RaceCount = 16;

    inline bool Open(DeviceClient& device, uint64_t previous)
    {
        std::wstring error;
        DriverSessionStatus status{};
        const bool ok = device.Open(&error) && device.QueryVersion(&error) &&
            device.ObservationEpoch() > previous && device.HasReadObservationContract() &&
            device.AddressSpace().Valid() && device.QuerySessionStatus(&status, &error) &&
            status.Flags == KNDBG_SESSION_FLAG_OWNER_ACTIVE && status.OpenHandleCount == 1 &&
            status.CurrentPid == GetCurrentProcessId() && status.OwnerPid == status.CurrentPid;
        if (!ok)
        {
            std::wcerr << L"Native connection qualification failed: " << error << L"\n";
        }
        return ok;
    }

    inline bool Close(DeviceClient& device)
    {
        DWORD error = ERROR_SUCCESS;
        return device.Close(error) && !error && !device.IsOpen() && !device.AddressSpace().Valid() &&
            !device.HasReadObservationContract() && !device.HasTranslationObservationContract();
    }

    inline bool MatchesDataPermissions(const NativeTranslationObservation& reply)
    {
        return reply.Attempted && reply.Succeeded && reply.Accepted && reply.AllUser &&
            (!reply.ObservationRequested || (reply.WalkStatus == 0u && reply.ReadCount == reply.Levels)) &&
            reply.AnyNx && reply.AllWritable && reply.PageSize == PageBytes && reply.Translated == 1;
    }

    struct Round
    {
        bool Completed = false;
        bool Overlap = false;
    };

    inline bool RaceClose(DeviceClient& device, uint64_t address, Round& round)
    {
        using Clock = std::chrono::steady_clock;
        const uint64_t epoch = device.ObservationEpoch();
        std::atomic<bool> ready{false};
        std::atomic<bool> go{false};
        Clock::time_point closing, closed;
        bool clean = false;
        NativeTranslationObservation reply;
        PhysicalTranslationInfo info{};
        info.PageSize = 37;
        // The future joins before any referenced state leaves scope, even
        // when the caller exits via an exception after releasing the worker.
        auto worker = std::async(std::launch::async, [&]()
        {
            ready.store(true);
            while (!go.load())
            {
                std::this_thread::yield();
            }
            closing = Clock::now();
            clean = Close(device);
            closed = Clock::now();
        });
        while (!ready.load())
        {
            std::this_thread::yield();
        }
        go.store(true);
        const auto start = Clock::now();
        const bool ok = device.TranslateVirtual(0, address, 1, &info, nullptr, &reply, epoch);
        const auto end = Clock::now();
        worker.get();
        round.Overlap = start < closed && closing < end;
        if (ok && reply.Epoch == epoch && MatchesDataPermissions(reply) && info.VirtualAddress == address)
        {
            round.Completed = true;
        }
        else if (ok || reply.Epoch || reply.Attempted || reply.Accepted || !reply.Rejection ||
            std::wstring_view(reply.Rejection) != L"translation_closed" || info.PageSize != 37)
        {
            return false;
        }
        return clean && Open(device, epoch);
    }

    inline bool Exercise(DeviceClient& device, uint64_t base, std::ostringstream& report)
    {
        const uint64_t epoch = device.ObservationEpoch();
        const bool detailed = device.HasTranslationObservationContract();
        const auto review = device.CaptureSession();
        const auto levels = device.AddressSpace().VirtualAddressBits == 57 ? 5u : 4u;
        unsigned queued = 0;
        bool cancelled = false;
        bool replaced = false;
        const auto scan = [&](ImagePermissionObservations& slice, bool reconnect, bool cancel)
        {
            slice.Scan(base, 3 * PageBytes, [](uint64_t)
            {
                return false;
            }, [&](uint64_t root, uint64_t address, NativeTranslationObservation& reply)
            {
                PhysicalTranslationInfo info{};
                const bool ok = device.TranslateVirtual(root, address, 1, &info, nullptr, &reply, slice.Epoch);
                if (reconnect && address == base + PageBytes)
                {
                    // Replace the actual connection after the call returns
                    // and before the scanner can consume the reply.
                    replaced = Close(device) && Open(device, epoch);
                }
                cancelled = cancel;
                return ok;
            }, [&](uint64_t)
            {
                ++queued;
            }, [&]() -> const wchar_t*
            {
                if (cancelled)
                {
                    return L"cancelled";
                }
                return slice.Epoch == device.ObservationEpoch() ? nullptr : L"source_changed";
            });
        };

        ImagePermissionObservations first(epoch, 0, false);
        scan(first, true, false);
        if (!replaced || !review || device.TryPinSession(review) || first.Checked != 2 ||
            !first.Pages[0].Used || first.Pages[1].Used || !MatchesDataPermissions(first.Pages[1].Reply) ||
            first.Cursor != PageBytes || first.Failed != 1)
        {
            std::cerr << "Connection change did not preserve the retry offset\n";
            return false;
        }
        NativeTranslationObservation stale;
        PhysicalTranslationInfo prior{};
        prior.PageSize = 37;
        const uint64_t next = device.ObservationEpoch();
        if (device.TranslateVirtual(0, base, 1, &prior, nullptr, &stale, epoch) ||
            stale.Attempted || stale.Epoch != next || !stale.Rejection ||
            std::wstring_view(stale.Rejection) != L"source_changed" || prior.PageSize != 37)
        {
            std::cerr << "Stale request was not refused locally\n";
            return false;
        }
        ImagePermissionObservations resumed(next, first.Cursor, false);
        scan(resumed, false, false);
        ImagePermissionObservations stopped(next, 0, false);
        scan(stopped, false, true);
        const auto& absent = resumed.Pages[1].Reply;
        const bool missing = detailed ?
            absent.ObservationRequested && absent.Succeeded && !absent.Win32 &&
                absent.Returned == sizeof(KNDBG_TRANSLATE_OBSERVATION_RESPONSE) &&
                absent.WalkStatus == 0xc0000005u && absent.ReadCount == levels :
            !absent.ObservationRequested && !absent.Succeeded && absent.Win32 == ERROR_NOACCESS && !absent.Returned;
        if (queued || !resumed.CycleFinished || resumed.Checked != 2 || !resumed.Pages[0].Used ||
            resumed.Failed != 1 || !absent.Attempted || absent.Accepted || !missing ||
            stopped.Checked != 1 || stopped.Cursor ||
            !MatchesDataPermissions(stopped.Pages[0].Reply) || stopped.Pages[0].Used)
        {
            std::cerr << "Unexpected resume, missing page or cancellation outcome\n";
            return false;
        }
        std::array<Round, RaceCount> rounds{};
        unsigned completed = 0;
        unsigned overlap = 0;
        for (unsigned i = 0; i < RaceCount; ++i)
        {
            if (!RaceClose(device, base, rounds[i]) || device.HasTranslationObservationContract() != detailed ||
                device.AddressSpace().VirtualAddressBits != (levels == 5 ? 57 : 48))
            {
                std::cerr << "Close and translation race failed at round " << i << "\n";
                return false;
            }
            completed += rounds[i].Completed;
            overlap += rounds[i].Overlap;
        }
        if (!Close(device))
        {
            std::cerr << "Final close failed\n";
            return false;
        }
        report << "{\"schema\":\"kn.native_connection_test." << (detailed ? "v2" : "v1") << "\",\"levels\":" << levels
            << ",\"rounds\":" << RaceCount << ",\"completed\":" << completed
            << ",\"closed_before_submission\":" << RaceCount - completed << ",\"call_intervals_overlap\":" << overlap
            << ",\"trials\":[";
        for (unsigned i = 0; i < RaceCount; ++i)
        {
            report << (i ? "," : "") << "{\"completed\":" << (rounds[i].Completed ? "true" : "false")
                << ",\"overlap\":" << (rounds[i].Overlap ? "true" : "false") << "}";
        }
        report << "],\"slices\":[" << mcpjson::WideToUtf8(first.Json()) << "," << mcpjson::WideToUtf8(resumed.Json())
            << "," << mcpjson::WideToUtf8(stopped.Json()) << "]}\n";
        return report.good();
    }

    inline int Run()
    {
        SYSTEM_INFO system{};
        GetNativeSystemInfo(&system);
        if (system.dwPageSize != PageBytes || system.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64)
        {
            std::cerr << "This test requires Windows AMD64 with 4 KiB pages\n";
            return 2;
        }
        DeviceClient device;
        std::ostringstream report;
        if (!Open(device, 0))
        {
            return 1;
        }
        // Keep a third, uncommitted page as a known translation failure.
        void* allocation = VirtualAlloc(nullptr, 3 * PageBytes, MEM_RESERVE, PAGE_READWRITE);
        bool locked = false;
        bool verified = false;
        if (allocation && VirtualAlloc(allocation, 2 * PageBytes, MEM_COMMIT, PAGE_READWRITE))
        {
            std::memset(allocation, 0x5a, 2 * PageBytes);
            locked = VirtualLock(allocation, 2 * PageBytes) != FALSE;
            if (locked)
            {
                try
                {
                    verified = Exercise(device, reinterpret_cast<uint64_t>(allocation), report);
                }
                catch (...)
                {
                    std::cerr << "Connection exercise raised an exception\n";
                }
            }
        }
        const bool unlocked = !locked || VirtualUnlock(allocation, 2 * PageBytes);
        const bool released = allocation && VirtualFree(allocation, 0, MEM_RELEASE);
        if (!verified || !unlocked || !released)
        {
            std::cerr << "Native connection test or page cleanup failed\n";
            return 1;
        }
        std::cout << report.str() << std::flush;
        return std::cout.good() ? 0 : 1;
    }
}
