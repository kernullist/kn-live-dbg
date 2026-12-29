#pragma once

#include "../user/RuntimeCapabilities.h"
#include <cstring>
#include <string_view>

namespace native_probe_tests
{
    constexpr uint32_t Pid = 701;
    constexpr uint32_t Required = KNDBG_VERSION_FLAG_DEFAULT_WRITE_DENIED | KNDBG_VERSION_FLAG_SINGLE_CONTROLLER;

    struct Trial
    {
        bool Open = true;
        DWORD OpenError = ERROR_SUCCESS;
        uint64_t Epoch = 17;
        DWORD CloseError = ERROR_SUCCESS;
        DWORD VersionError = ERROR_SUCCESS;
        DWORD SessionError = ERROR_SUCCESS;
        DWORD VersionBytes = sizeof(KNDBG_VERSION_RESPONSE);
        DWORD SessionBytes = sizeof(KNDBG_SESSION_STATUS_RESPONSE);
        KNDBG_VERSION_RESPONSE Version{sizeof(Version), KNDBG_ABI_VERSION, 0, 6, KNDBG_MAX_TRANSFER_SIZE, Required};
        KNDBG_SESSION_STATUS_RESPONSE Session{sizeof(Session), KNDBG_SESSION_FLAG_OWNER_ACTIVE, Pid, Pid, 1, 0};

        RuntimeCapabilityProbe Observe(unsigned& calls, bool& ordered) const
        {
            RuntimeCapabilityProbe probe;
            probe.ProcessId = Pid;
            auto& device = probe.Native;
            device.OpenAttempted = true;
            device.Opened = Open;
            device.OpenError = OpenError;
            device.Epoch = Open ? Epoch : 0;
            device.Query([&](DWORD code, void* output, DWORD size, DWORD* returned, DWORD* status)
            {
                ++calls;
                const bool first = calls == 1;
                const DWORD expected = first ? IOCTL_KNDBG_GET_VERSION : IOCTL_KNDBG_GET_SESSION_STATUS;
                if (calls > 2 || code != expected || size != (first ? sizeof(Version) : sizeof(Session)))
                {
                    ordered = false;
                    return false;
                }
                // Deliberately leave plausible output even on failure and truncation.
                if (first)
                {
                    std::memcpy(output, &Version, sizeof(Version));
                    *returned = VersionBytes;
                    *status = VersionError;
                }
                else
                {
                    std::memcpy(output, &Session, sizeof(Session));
                    *returned = SessionBytes;
                    *status = SessionError;
                }
                return *status == ERROR_SUCCESS;
            });
            device.CloseAttempted = Open;
            device.CloseError = CloseError;
            device.Closed = Open && CloseError == ERROR_SUCCESS;
            if (const auto failure = device.Failure(Pid))
            {
                probe.NativeReason = failure;
            }
            return probe;
        }
    };

    inline RuntimeCapabilityProbe Connected()
    {
        unsigned calls = 0;
        bool ordered = true;
        return Trial{}.Observe(calls, ordered);
    }

    template<typename Check>
    void Run(Check check, bool emit)
    {
        const auto test = [&](const wchar_t* name, const wchar_t* issue, unsigned expectedCalls, auto edit)
        {
            Trial trial;
            edit(trial);
            unsigned calls = 0;
            bool ordered = true;
            const auto probe = trial.Observe(calls, ordered);
            const auto& device = probe.Native;
            check(ordered && calls == expectedCalls, "fixed query order without retries");
            check(device.Version.Attempted == (expectedCalls > 0) && device.Session.Attempted == (expectedCalls == 2),
                "unissued calls have no status");
            const auto failure = device.Failure(Pid);
            check(issue ? failure && std::wstring_view(failure) == issue : !failure, "qualification reason");
            check(std::wstring_view(CapabilityAvailability(L"implemented", L"native", &probe)) ==
                (issue ? L"unavailable" : L"partial"), "native scope follows independent qualification");
            check(device.Version.Complete() || !device.Version.Value.Size, "failed version payload withheld");
            check(device.Session.Complete() || !device.Session.Value.Size, "failed session payload withheld");
            if (emit)
            {
                check(WriteCapabilityJson(L"{\"case\":" + mcpjson::Quote(name) + L",\"probe\":" +
                    RuntimeCapabilityProbeJson(probe) + L"}"), "probe fixture output");
            }
        };
        test(L"absent", L"open_failed", 0, [](Trial& t)
        {
            t.Open = false;
            t.OpenError = ERROR_FILE_NOT_FOUND;
        });
        test(L"busy", L"open_failed", 0, [](Trial& t)
        {
            t.Open = false;
            t.OpenError = ERROR_BUSY;
        });
        test(L"no_epoch", L"missing_connection_epoch", 0, [](Trial& t)
        {
            t.Epoch = 0;
        });
        test(L"version_failure", L"version_transport_failed", 1, [](Trial& t)
        {
            t.VersionError = ERROR_MORE_DATA;
            t.VersionBytes = 8;
        });
        test(L"short_version", L"version_size_mismatch", 1, [](Trial& t)
        {
            --t.VersionBytes;
        });
        test(L"excess_version", L"version_size_mismatch", 1, [](Trial& t)
        {
            ++t.VersionBytes;
        });
        test(L"version_size", L"version_size_mismatch", 1, [](Trial& t)
        {
            t.Version.Size = 0;
        });
        test(L"abi", L"version_abi_mismatch", 1, [](Trial& t)
        {
            --t.Version.AbiVersion;
        });
        test(L"no_denial", L"default_write_denial_missing", 1, [](Trial& t)
        {
            t.Version.Flags &= ~KNDBG_VERSION_FLAG_DEFAULT_WRITE_DENIED;
        });
        test(L"no_owner_contract", L"single_controller_missing", 1, [](Trial& t)
        {
            t.Version.Flags &= ~KNDBG_VERSION_FLAG_SINGLE_CONTROLLER;
        });
        test(L"session_failure", L"session_transport_failed", 2, [](Trial& t)
        {
            t.SessionError = ERROR_ACCESS_DENIED;
        });
        test(L"short_session", L"session_size_mismatch", 2, [](Trial& t)
        {
            --t.SessionBytes;
        });
        test(L"excess_session", L"session_size_mismatch", 2, [](Trial& t)
        {
            ++t.SessionBytes;
        });
        test(L"session_size", L"session_size_mismatch", 2, [](Trial& t)
        {
            t.Session.Size = 4;
        });
        test(L"reserved", L"session_unknown_fields", 2, [](Trial& t)
        {
            t.Session.Reserved = 1;
        });
        test(L"flags", L"session_unknown_fields", 2, [](Trial& t)
        {
            t.Session.Flags |= 4;
        });
        test(L"write", L"session_write_enabled", 2, [](Trial& t)
        {
            t.Session.Flags |= KNDBG_SESSION_FLAG_WRITE_ENABLED;
        });
        test(L"inactive", L"session_owner_inactive", 2, [](Trial& t)
        {
            t.Session.Flags = 0;
        });
        test(L"no_handle", L"session_owner_inactive", 2, [](Trial& t)
        {
            t.Session.OpenHandleCount = 0;
        });
        test(L"other_owner", L"session_process_mismatch", 2, [](Trial& t)
        {
            ++t.Session.OwnerPid;
        });
        test(L"other_caller", L"session_process_mismatch", 2, [](Trial& t)
        {
            ++t.Session.CurrentPid;
        });
        test(L"other_process", L"session_process_mismatch", 2, [](Trial& t)
        {
            ++t.Session.OwnerPid;
            ++t.Session.CurrentPid;
        });
        test(L"legacy", nullptr, 2, [](Trial&)
        {
        });
        test(L"extended", nullptr, 2, [](Trial& t)
        {
            t.Version.Flags |= KNDBG_VERSION_FLAG_READ_OBSERVATION | KNDBG_VERSION_FLAG_TRANSLATION_OBSERVATION |
                KNDBG_VERSION_FLAG_LA57_ACTIVE | 0x80000000u;
            t.Session.OpenHandleCount = 2;
        });
        test(L"close_failure", nullptr, 2, [](Trial& t)
        {
            t.CloseError = ERROR_INVALID_HANDLE;
        });
    }
}
