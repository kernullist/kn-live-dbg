#pragma once

#include "IoEventWitness.h"
#include <winternl.h>

namespace io_directory
{
    // This port is private to the two directory requests. Only the worker removes packets.
    class CompletionPort
    {
        using Remove = NTSTATUS (NTAPI*)(HANDLE, PVOID*, PVOID*, PIO_STATUS_BLOCK, PLARGE_INTEGER);
        struct Packet
        {
            PVOID key = nullptr, context = nullptr;
            ULONG status = 0;
            ULONG_PTR information = 0;
            std::optional<ULONGLONG> begin, end;
        };
        Remove remove = nullptr;
        HANDLE port = nullptr, worker = nullptr;
        std::atomic<bool> finished{false};
        unsigned expected = 0, count = 0;
        DWORD setupError = 0, workerTid = 0;
        ULONG finalStatus = 0;
        bool overflow = false;
        std::array<Packet, 2> packets{};

        static DWORD WINAPI Receive(void* self)
        {
            static_cast<CompletionPort*>(self)->Read();
            return 0;
        }
        void Read()
        {
            constexpr ULONG TimedOut = 0x102; // STATUS_TIMEOUT is a successful NTSTATUS classification, but has no packet.
            ULONGLONG deadline = 0;
            for (;;)
            {
                const bool closing = finished.load();
                if (closing && !deadline) { deadline = GetTickCount64() + 1000; }
                LARGE_INTEGER timeout{};
                if (!closing || (count < expected && GetTickCount64() < deadline)) { timeout.QuadPart = -200000; }
                Packet packet;
                IO_STATUS_BLOCK io{};
                packet.begin = wait_mutex::Counter();
                finalStatus = static_cast<ULONG>(remove(port, &packet.key, &packet.context, &io, &timeout));
                packet.end = wait_mutex::Counter();
                if (finalStatus == TimedOut)
                {
                    if (closing && !timeout.QuadPart) { return; }
                    continue;
                }
                if (finalStatus != 0) { return; }
                if (count == packets.size()) { overflow = true; return; }
                packet.status = static_cast<ULONG>(io.Status);
                packet.information = io.Information;
                packets[count++] = packet;
            }
        }
    public:
        struct Association { HANDLE port, returned; DWORD error; };
        CompletionPort() = default;
        CompletionPort(const CompletionPort&) = delete;
        CompletionPort& operator=(const CompletionPort&) = delete;
        void Start()
        {
            remove = reinterpret_cast<Remove>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtRemoveIoCompletion"));
            if (!remove) { setupError = ERROR_PROC_NOT_FOUND; return; }
            port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
            if (!port) { setupError = GetLastError(); return; }
            worker = CreateThread(nullptr, 0, Receive, this, 0, &workerTid);
            if (!worker) { setupError = GetLastError(); }
        }
        Association Bind(HANDLE directory, unsigned generation) const
        {
            if (setupError) { return {port, nullptr, setupError}; }
            const HANDLE handle = CreateIoCompletionPort(directory, port, generation, 0);
            return {port, handle, handle ? ERROR_SUCCESS : GetLastError()};
        }
        void Finish(unsigned submissions)
        {
            if (!worker) { return; }
            expected = submissions;
            finished.store(true);
            WaitForSingleObject(worker, INFINITE);
            CloseHandle(worker);
            worker = nullptr;
        }
        ~CompletionPort()
        {
            Finish(0);
            if (port) { CloseHandle(port); }
        }
        void Write() const
        {
            std::cout << "{\"port\":"; io_event::Pointer(port);
            std::cout << ",\"setup_win32\":" << setupError << ",\"receiver_tid\":" << workerTid << ",\"last_remove_status\":";
            if (setupError) { std::cout << "null"; } else { std::cout << finalStatus; }
            std::cout << ",\"overflow\":" << (overflow ? "true" : "false") << ",\"packets\":[";
            for (unsigned i = 0; i < count; ++i)
            {
                const auto& p = packets[i];
                if (i) { std::cout << ','; }
                std::cout << "{\"key\":"; io_event::Pointer(p.key);
                std::cout << ",\"context\":"; io_event::Pointer(p.context);
                std::cout << ",\"begin_qpc\":"; wait_mutex::WriteTick(p.begin);
                std::cout << ",\"end_qpc\":"; wait_mutex::WriteTick(p.end);
                std::cout << ",\"status\":" << p.status << ",\"information\":\"" << p.information << "\"}";
            }
            std::cout << "]}";
        }
    };
}
