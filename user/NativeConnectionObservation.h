#pragma once

#include "../shared/KnLiveDbgIoctl.h"
#include "McpJson.h"
#include <Windows.h>
#include <cstdint>
#include <string>

// One synchronous, fixed-size reply. A transport failure may report a
// byte count but grants no access to the output buffer.
template<typename T>
struct NativeConnectionReply
{
    bool Attempted = false;
    bool Delivered = false;
    DWORD Win32 = ERROR_SUCCESS;
    DWORD Returned = 0;
    T Value{};

    bool Complete() const
    {
        return Attempted && Delivered && Win32 == ERROR_SUCCESS && Returned == sizeof(T);
    }

    void Record(bool delivered, DWORD status, DWORD returned, const T& value)
    {
        Attempted = true;
        Delivered = delivered;
        Win32 = status;
        Returned = returned;
        Value = Complete() ? value : T{};
    }
};

// This receipt belongs to one fresh probe client. It never grants access
// to a session, nor does it qualify any operation on the device.
struct NativeConnectionObservation
{
    bool OpenAttempted = false;
    bool Opened = false;
    DWORD OpenError = ERROR_SUCCESS;
    uint64_t Epoch = 0;
    NativeConnectionReply<KNDBG_VERSION_RESPONSE> Version;
    NativeConnectionReply<KNDBG_SESSION_STATUS_RESPONSE> Session;
    bool CloseAttempted = false;
    bool Closed = false;
    DWORD CloseError = ERROR_SUCCESS;

    template<typename Send>
    void Query(Send send)
    {
        Version = {};
        Session = {};
        if (!OpenAttempted || !Opened || OpenError != ERROR_SUCCESS || !Epoch)
        {
            return;
        }
        const auto request = [&](DWORD code, auto& call)
        {
            decltype(call.Value) output{};
            DWORD returned = 0;
            DWORD status = ERROR_SUCCESS;
            const bool delivered = send(code, &output, sizeof(output), &returned, &status);
            call.Record(delivered, status, returned, output);
        };
        request(IOCTL_KNDBG_GET_VERSION, Version);
        if (!VersionFailure())
        {
            request(IOCTL_KNDBG_GET_SESSION_STATUS, Session);
        }
    }

    const wchar_t* VersionFailure() const
    {
        if (!OpenAttempted)
        {
            return L"outside_owned_process_scope";
        }
        if (!Opened || OpenError != ERROR_SUCCESS)
        {
            return L"open_failed";
        }
        if (!Epoch)
        {
            return L"missing_connection_epoch";
        }
        if (!Version.Attempted)
        {
            return L"version_not_attempted";
        }
        if (!Version.Delivered || Version.Win32 != ERROR_SUCCESS)
        {
            return L"version_transport_failed";
        }
        if (!Version.Complete() || Version.Value.Size != sizeof(Version.Value))
        {
            return L"version_size_mismatch";
        }
        if (Version.Value.AbiVersion != KNDBG_ABI_VERSION)
        {
            return L"version_abi_mismatch";
        }
        if (!(Version.Value.Flags & KNDBG_VERSION_FLAG_DEFAULT_WRITE_DENIED))
        {
            return L"default_write_denial_missing";
        }
        if (!(Version.Value.Flags & KNDBG_VERSION_FLAG_SINGLE_CONTROLLER))
        {
            return L"single_controller_missing";
        }
        return nullptr;
    }

    const wchar_t* Failure(uint32_t pid) const
    {
        if (const auto failure = VersionFailure())
        {
            return failure;
        }
        if (!Session.Attempted)
        {
            return L"session_not_attempted";
        }
        if (!Session.Delivered || Session.Win32 != ERROR_SUCCESS)
        {
            return L"session_transport_failed";
        }
        const auto& reply = Session.Value;
        if (!Session.Complete() || reply.Size != sizeof(reply))
        {
            return L"session_size_mismatch";
        }
        if (reply.Reserved || (reply.Flags & ~(KNDBG_SESSION_FLAG_OWNER_ACTIVE | KNDBG_SESSION_FLAG_WRITE_ENABLED)))
        {
            return L"session_unknown_fields";
        }
        if (reply.Flags & KNDBG_SESSION_FLAG_WRITE_ENABLED)
        {
            return L"session_write_enabled";
        }
        if (!(reply.Flags & KNDBG_SESSION_FLAG_OWNER_ACTIVE) || !reply.OpenHandleCount)
        {
            return L"session_owner_inactive";
        }
        if (!pid || reply.CurrentPid != pid || reply.OwnerPid != pid)
        {
            return L"session_process_mismatch";
        }
        return nullptr;
    }

    std::wstring Json(uint32_t pid) const
    {
        if (!OpenAttempted)
        {
            return L"null";
        }
        const auto flag = [](bool value)
        {
            return value ? L"true" : L"false";
        };
        const auto query = [&](const auto& call, const auto& describe) -> std::wstring
        {
            if (!call.Attempted)
            {
                return L"null";
            }
            return std::wstring(L"{\"delivered\":") + flag(call.Delivered) +
                L",\"win32_status\":" + std::to_wstring(call.Win32) +
                L",\"returned_bytes\":" + std::to_wstring(call.Returned) +
                L",\"reply\":" + (call.Complete() ? describe(call.Value) : L"null") + L"}";
        };
        const auto version = query(Version, [](const KNDBG_VERSION_RESPONSE& value)
        {
            return L"{\"size\":" + std::to_wstring(value.Size) +
                L",\"abi\":" + std::to_wstring(value.AbiVersion) +
                L",\"major\":" + std::to_wstring(value.DriverMajor) +
                L",\"minor\":" + std::to_wstring(value.DriverMinor) +
                L",\"max_transfer_bytes\":" + std::to_wstring(value.MaxTransferSize) +
                L",\"flags\":" + std::to_wstring(value.Flags) + L"}";
        });
        const auto session = query(Session, [](const KNDBG_SESSION_STATUS_RESPONSE& value)
        {
            return L"{\"size\":" + std::to_wstring(value.Size) +
                L",\"flags\":" + std::to_wstring(value.Flags) +
                L",\"owner_pid\":" + std::to_wstring(value.OwnerPid) +
                L",\"current_pid\":" + std::to_wstring(value.CurrentPid) +
                L",\"open_handle_count\":" + std::to_wstring(value.OpenHandleCount) +
                L",\"reserved\":" + std::to_wstring(value.Reserved) + L"}";
        });
        const auto failure = Failure(pid);
        return L"{\"schema\":\"kn.native_connection_probe.v1\",\"open_win32_status\":" + std::to_wstring(OpenError) +
            L",\"version_query\":" + version + L",\"session_query\":" + session +
            L",\"rejection\":" + (failure ? mcpjson::Quote(failure) : L"null") + L"}";
    }
};
