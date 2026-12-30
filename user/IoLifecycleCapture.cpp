#include "IoLifecycleCapture.h"
#include "IoEventWitness.h"
#include "IoDirectoryResults.h"
#include "CommandInput.h"
#include "ContentHash.h"
#include "McpJson.h"
#include "SymbolArtifactCache.h"

#include <Windows.h>
#include <objbase.h>
#include <algorithm>
#include <array>
#include <iostream>
#include <optional>

namespace
{
    constexpr size_t Limit = io_event::MaxEvents;
    constexpr DWORD BufferSize = 4096;
    constexpr DWORD Filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME;
    constexpr DWORD PortDrainMs = 1000;

    std::string Hex(const void* data, size_t bytes)
    {
        const auto* p = static_cast<const BYTE*>(data);
        constexpr char digits[] = "0123456789abcdef";
        std::string out;
        out.reserve(bytes * 2);
        for (size_t i = 0; i < bytes; ++i) { out += digits[p[i] >> 4]; out += digits[p[i] & 15]; }
        return out;
    }

    void Number(std::optional<DWORD> value)
    {
        if (value) { std::cout << *value; }
        else { std::cout << "null"; }
    }

    using io_event::Pointer;

    void OperationArguments(HANDLE directory, const OVERLAPPED* operation)
    {
        std::cout << ",\"directory_handle\":";
        Pointer(directory);
        std::cout << ",\"overlapped\":";
        Pointer(operation);
    }

    class Journal
    {
        std::string run;
        const char* schema;
        unsigned seq = 0;
    public:
        Journal(const GUID& id, const char* format) : run(Hex(&id, sizeof(id))), schema(format) {}
        const std::string& Run() const { return run; }
        void Begin(const char* kind, unsigned generation, ULONGLONG tick = GetTickCount64())
        {
            std::cout << "{\"schema\":\"" << schema << "\",\"run\":\"" << run << "\",\"seq\":" << seq++
                      << ",\"tick\":" << tick << ",\"kind\":\"" << kind << "\",\"generation\":" << generation;
        }
        void End() { std::cout << "}\n" << std::flush; }
    };

    struct NativeRequest
    {
        OVERLAPPED operation{};
        alignas(DWORD) std::array<BYTE, BufferSize> buffer{};
    };

    enum class ChangeBuffer { None, Basic, Extended };

    struct Request
    {
        HANDLE directory = INVALID_HANDLE_VALUE;
        HANDLE event = nullptr;
        std::unique_ptr<NativeRequest> native = std::make_unique<NativeRequest>();
        FILE_ID_INFO identity{};
        unsigned generation = 0;
        bool outstanding = false;
        bool usesPort = false;
        bool witnessEvents = false;
        bool timeSubmission = false;
        bool recordResult = false, submitted = false;
        ChangeBuffer changeBuffer = ChangeBuffer::None;

        Request() = default;
        Request(const Request&) = delete;
        Request& operator=(const Request&) = delete;
        void DeferToProcessExit() noexcept
        {
            // Private event failure leaves kernel ownership unknown. This one-shot process retains
            // at most eight buffers and handle pairs until Windows tears it down.
            (void)native.release();
            directory = INVALID_HANDLE_VALUE;
            event = nullptr;
            outstanding = false;
        }
        ~Request()
        {
            // An exception or output failure must not free storage for an in-flight request.
            if (outstanding)
            {
                CancelIoEx(directory, &native->operation);
                if (WaitForSingleObject(event, usesPort ? 0 : INFINITE) != WAIT_OBJECT_0) { DeferToProcessExit(); }
            }
            if (event) { CloseHandle(event); }
            if (directory != INVALID_HANDLE_VALUE) { CloseHandle(directory); }
        }
    };

    struct Admission
    {
        const char* stage;
        std::optional<DWORD> error;
    };

    Admission Open(const std::wstring& name, Request& r)
    {
        std::filesystem::path path;
        if (!symbol_artifacts::LocalRoot(name, &path)) { return {"path_policy", {}}; }
        // Hold the non-reparse ancestors through the open. Subsequent I/O uses only the retained handle.
        symbol_artifacts::Directories ancestors;
        if (!ancestors.Pin(path.parent_path(), false)) { return {"parent_unavailable", {}}; }
        r.directory = CreateFileW(path.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OVERLAPPED, nullptr);
        if (r.directory == INVALID_HANDLE_VALUE) { return {"open", GetLastError()}; }
        FILE_ATTRIBUTE_TAG_INFO info{};
        if (!GetFileInformationByHandleEx(r.directory, FileAttributeTagInfo, &info, sizeof(info)))
            { return {"attributes", GetLastError()}; }
        if (GetFileType(r.directory) != FILE_TYPE_DISK || !(info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) { return {"directory_policy", {}}; }
        std::wstring final(32768, L'\0');
        const DWORD n = GetFinalPathNameByHandleW(r.directory, final.data(), static_cast<DWORD>(final.size()),
            FILE_NAME_OPENED | VOLUME_NAME_GUID);
        if (!n) { return {"volume", GetLastError()}; }
        if (n >= final.size()) { return {"volume_policy", {}}; }
        final.resize(n);
        const auto end = final.find(L"}\\");
        if (final.rfind(L"\\\\?\\Volume{", 0) != 0 || end == std::wstring::npos ||
            GetDriveTypeW(final.substr(0, end + 2).c_str()) != DRIVE_FIXED) { return {"volume_policy", {}}; }
        if (!GetFileInformationByHandleEx(r.directory, FileIdInfo, &r.identity, sizeof(r.identity)))
            { return {"file_id", GetLastError()}; }
        r.event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!r.event) { return {"create_event", GetLastError()}; }
        r.native->operation.hEvent = r.event;
        return {"ready", {}};
    }

    void Release(Request& r, Journal& j)
    {
        std::optional<DWORD> quiesce, quiesceError, dirError, eventError;
        if (r.outstanding)
        {
            quiesce = WaitForSingleObject(r.event, r.usesPort ? 0 : INFINITE);
            if (*quiesce == WAIT_FAILED) { quiesceError = GetLastError(); }
        }
        const bool close = !quiesce || *quiesce == WAIT_OBJECT_0;
        const HANDLE originalDirectory = r.directory, originalEvent = r.event;
        const auto* originalOperation = &r.native->operation;
        if (close)
        {
            r.outstanding = false;
            if (CloseHandle(r.directory)) { r.directory = INVALID_HANDLE_VALUE; }
            else { dirError = GetLastError(); }
            if (CloseHandle(r.event)) { r.event = nullptr; }
            else { eventError = GetLastError(); }
        }
        else { r.DeferToProcessExit(); }
        j.Begin("release", r.generation);
        std::cout << ",\"quiesce_result\":";
        Number(quiesce);
        std::cout << ",\"quiesce_error\":";
        Number(quiesceError);
        std::cout << ",\"close_attempted\":" << (close ? "true" : "false") << ",\"directory_error\":";
        Number(dirError);
        std::cout << ",\"event_error\":";
        Number(eventError);
        if (r.witnessEvents)
        {
            OperationArguments(originalDirectory, originalOperation);
            std::cout << ",\"checked_event\":"; Pointer(originalEvent);
        }
        j.End();
    }

    enum class ResultPoint { Submission, AfterWait, Final };

    void GetResult(Request& r, Journal& j, ResultPoint point)
    {
        const bool final = point == ResultPoint::Final;
        const HANDLE directory = r.directory;
        auto* operation = &r.native->operation;
        const auto start = GetTickCount64();
        DWORD bytes = 0;
        const BOOL ok = GetOverlappedResult(directory, operation, &bytes, final && !r.usesPort);
        const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
        const DWORD signal = WaitForSingleObject(r.event, 0);
        const DWORD signalError = signal == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
        const bool sampleBlock = final && r.recordResult && signal == WAIT_OBJECT_0 && (ok || error == ERROR_OPERATION_ABORTED);
        std::array<ULONG_PTR, 2> words{};
        std::optional<ULONGLONG> blockQpc;
        if (sampleBlock)
        {
            words = {operation->Internal, operation->InternalHigh};
            blockQpc = wait_mutex::Counter();
        }
        j.Begin(final ? "result" : point == ResultPoint::AfterWait ? "wait_probe" : "probe", r.generation);
        std::cout << ",\"start\":" << start << ",\"ok\":" << (ok ? "true" : "false") << ",\"error\":";
        Number(ok ? std::optional<DWORD>{} : error);
        std::cout << ",\"bytes\":";
        Number(ok ? std::optional<DWORD>(bytes) : std::nullopt);
        std::cout << ",\"event_result\":" << signal << ",\"event_error\":";
        Number(signal == WAIT_FAILED ? std::optional<DWORD>(signalError) : std::nullopt);
        if (r.usesPort || r.witnessEvents) { OperationArguments(directory, operation); }
        if (r.witnessEvents)
        {
            std::cout << ",\"operation_event\":"; Pointer(operation->hEvent);
            std::cout << ",\"checked_event\":"; Pointer(r.event);
        }
        if (r.changeBuffer != ChangeBuffer::None && final)
        {
            std::cout << ",\"notification_buffer_hex\":";
            if (ok && bytes <= r.native->buffer.size()) { std::cout << '"' << Hex(r.native->buffer.data(), bytes) << '"'; }
            else { std::cout << "null"; }
        }
        if (r.recordResult && final)
        {
            std::cout << ",\"terminal_block\":";
            if (sampleBlock)
            {
                std::cout << "{\"words_hex\":\"" << Hex(words.data(), words.size() * sizeof(ULONG_PTR)) << "\",\"qpc\":";
                wait_mutex::WriteTick(blockQpc);
                std::cout << '}';
            }
            else { std::cout << "null"; }
        }
        j.End();
        if (final)
        {
            Release(r, j);
        }
    }

    void Submit(Request& r, const std::wstring& path, HANDLE port, Journal& j, io_directory::CompletionPort* receiver)
    {
        r.usesPort = port != nullptr;
        const auto admitted = Open(path, r);
        const bool ready = r.event != nullptr;
        std::optional<DWORD> closeError;
        if (!ready && r.directory != INVALID_HANDLE_VALUE)
        {
            if (CloseHandle(r.directory)) { r.directory = INVALID_HANDLE_VALUE; }
            else { closeError = GetLastError(); }
        }
        j.Begin("admit", r.generation);
        std::cout << ",\"stage\":\"" << admitted.stage << "\",\"error\":";
        Number(admitted.error);
        std::cout << ",\"rejected_close_error\":";
        Number(closeError);
        std::cout << ",\"volume\":";
        if (ready) { std::cout << '"' << r.identity.VolumeSerialNumber << '"'; } else { std::cout << "null"; }
        std::cout << ",\"file_id\":";
        if (ready) { std::cout << '"' << Hex(r.identity.FileId.Identifier, sizeof(r.identity.FileId.Identifier)) << '"'; }
        else { std::cout << "null"; }
        if (r.witnessEvents) { std::cout << ",\"created_event\":"; Pointer(r.event); }
        j.End();
        if (!ready) { return; }

        if (port)
        {
            const HANDLE directory = r.directory;
            const auto start = GetTickCount64();
            const HANDLE bound = CreateIoCompletionPort(directory, port, r.generation, 0);
            const DWORD error = bound ? ERROR_SUCCESS : GetLastError();
            j.Begin("associate", r.generation);
            std::cout << ",\"start\":" << start << ",\"ok\":" << (bound ? "true" : "false") << ",\"error\":";
            Number(bound ? std::optional<DWORD>{} : error);
            std::cout << ",\"port_handle\":"; Pointer(port);
            std::cout << ",\"returned_port\":"; Pointer(bound);
            std::cout << ",\"directory_handle\":"; Pointer(directory);
            std::cout << ",\"completion_key\":\"" << r.generation << '"';
            j.End();
            if (bound != port) { Release(r, j); return; }
        }
        std::optional<io_directory::CompletionPort::Association> association;
        if (receiver) { association = receiver->Bind(r.directory, r.generation); }
        j.Begin("issue", r.generation);
        j.End();
        const HANDLE directory = r.directory;
        auto* operation = &r.native->operation;
        const auto start = GetTickCount64();
        using Reader = decltype(&ReadDirectoryChangesExW);
        Reader read = nullptr;
        if (r.changeBuffer == ChangeBuffer::Extended)
        {
            static const auto extended = reinterpret_cast<Reader>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "ReadDirectoryChangesExW"));
            read = extended;
        }
        const auto begin = r.timeSubmission ? wait_mutex::Counter() : std::nullopt;
        BOOL ok;
        if (r.changeBuffer == ChangeBuffer::Extended)
        {
            if (read) { ok = read(directory, r.native->buffer.data(), BufferSize, FALSE, Filter, nullptr,
                operation, nullptr, ReadDirectoryNotifyExtendedInformation); }
            else { SetLastError(ERROR_PROC_NOT_FOUND); ok = FALSE; }
        }
        else { ok = ReadDirectoryChangesW(directory, r.native->buffer.data(), BufferSize, FALSE, Filter, nullptr, operation, nullptr); }
        const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
        const auto end = r.timeSubmission ? wait_mutex::Counter() : std::nullopt;
        r.outstanding = ok != FALSE;
        r.submitted = r.outstanding;
        j.Begin("submit", r.generation);
        std::cout << ",\"start\":" << start << ",\"ok\":" << (ok ? "true" : "false") << ",\"error\":";
        Number(ok ? std::optional<DWORD>{} : error);
        if (r.usesPort || r.witnessEvents) { OperationArguments(directory, operation); }
        if (r.witnessEvents) { std::cout << ",\"operation_event\":"; Pointer(operation->hEvent); }
        if (r.timeSubmission)
        {
            std::cout << ",\"submit_begin_qpc\":"; wait_mutex::WriteTick(begin);
            std::cout << ",\"submit_return_qpc\":"; wait_mutex::WriteTick(end);
        }
        if (r.recordResult)
        {
            std::cout << ",\"terminal_association\":";
            if (association)
            {
                std::cout << "{\"port\":"; Pointer(association->port);
                std::cout << ",\"returned\":"; Pointer(association->returned);
                std::cout << ",\"key\":\"" << r.generation << "\",\"win32\":" << association->error << '}';
            }
            else { std::cout << "null"; }
        }
        j.End();
        if (ok) { GetResult(r, j, ResultPoint::Submission); }
        else { Release(r, j); }
    }

    void CancelRemaining(std::array<Request, Limit>& requests, Journal& j)
    {
        // Submit all cancellations before collecting any final results.
        for (auto& r : requests)
        {
            if (!r.outstanding) { continue; }
            const HANDLE directory = r.directory;
            auto* operation = &r.native->operation;
            const auto start = GetTickCount64();
            const BOOL ok = CancelIoEx(directory, operation);
            const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
            j.Begin("cancel", r.generation);
            std::cout << ",\"start\":" << start << ",\"ok\":" << (ok ? "true" : "false") << ",\"error\":";
            Number(ok ? std::optional<DWORD>{} : error);
            if (r.usesPort || r.witnessEvents) { OperationArguments(directory, operation); }
            if (r.witnessEvents) { std::cout << ",\"operation_event\":"; Pointer(operation->hEvent); }
            j.End();
        }
    }

    void Monitor(std::array<Request, Limit>& requests, DWORD budget, BOOL waitAll, bool witnessEvents, bool notifyActor,
                 bool publishInputs, Journal& j)
    {
        const auto epoch = GetTickCount64();
        j.Begin("monitor", 0, epoch);
        j.End();
        while (std::cout)
        {
            std::array<HANDLE, Limit> events{};
            std::array<Request*, Limit> active{};
            DWORD count = 0;
            for (auto& r : requests)
            {
                if (r.outstanding) { events[count] = r.event; active[count++] = &r; }
            }
            if (!count) { break; }
            std::optional<io_event::Witness> witness;
            if (witnessEvents)
            {
                std::array<HANDLE, Limit> submitted{};
                for (DWORD i = 0; i < count; ++i) { submitted[i] = active[i]->native->operation.hEvent; }
                witness.emplace(events.data(), submitted.data(), count, notifyActor, publishInputs ? &j.Run() : nullptr);
                notifyActor = false;
            }
            const auto start = GetTickCount64();
            const auto elapsed = start - epoch;
            const DWORD timeout = elapsed >= budget ? 0 : budget - static_cast<DWORD>(elapsed);
            if (witness) { witness->Begin(); }
            const DWORD status = WaitForMultipleObjects(count, events.data(), waitAll, timeout);
            const DWORD error = status == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
            if (witness) { witness->end = wait_mutex::Counter(); }
            const auto returned = GetTickCount64();
            if (witness) { witness->Finish(); }
            j.Begin("wait", 0, returned);
            if (waitAll) { std::cout << ",\"wait_all\":true"; }
            std::cout << ",\"start\":" << start << ",\"timeout_ms\":" << timeout << ",\"generations\":[";
            for (DWORD i = 0; i < count; ++i) { if (i) { std::cout << ','; } std::cout << active[i]->generation; }
            std::cout << "],\"result\":" << status << ",\"error\":";
            Number(status == WAIT_FAILED ? std::optional<DWORD>(error) : std::nullopt);
            if (witness) { witness->Write(); }
            j.End();
            if (waitAll)
            {
                // Check every original operation before cancellation can change its outcome.
                for (DWORD i = 0; i < count; ++i) { GetResult(*active[i], j, ResultPoint::AfterWait); }
                if (status < WAIT_OBJECT_0 + count)
                {
                    for (DWORD i = 0; i < count; ++i) { GetResult(*active[i], j, ResultPoint::Final); }
                }
                break;
            }
            if (status >= WAIT_OBJECT_0 + count) { break; }
            GetResult(*active[status - WAIT_OBJECT_0], j, ResultPoint::Final);
        }
        CancelRemaining(requests, j);
        for (auto& r : requests) { if (r.outstanding) { GetResult(r, j, ResultPoint::Final); } }
    }

    void ReadPort(HANDLE port, std::array<Request, Limit>& requests, const char* phase, DWORD budget, Journal& j)
    {
        const auto epoch = GetTickCount64();
        j.Begin(phase, 0, epoch);
        j.End();
        while (std::cout && std::any_of(requests.begin(), requests.end(), [](const Request& r) { return r.outstanding; }))
        {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            OVERLAPPED* operation = nullptr;
            const auto start = GetTickCount64();
            const auto elapsed = start - epoch;
            const DWORD timeout = elapsed >= budget ? 0 : budget - static_cast<DWORD>(elapsed);
            const BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &operation, timeout);
            const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
            const auto end = GetTickCount64();
            const auto found = std::find_if(requests.begin(), requests.end(), [&](const Request& r) {
                return operation && r.outstanding && r.generation == key && &r.native->operation == operation;
            });
            j.Begin("dequeue", 0, end);
            std::cout << ",\"port_handle\":"; Pointer(port);
            std::cout << ",\"start\":" << start << ",\"timeout_ms\":" << timeout
                      << ",\"ok\":" << (ok ? "true" : "false") << ",\"error\":";
            Number(ok ? std::optional<DWORD>{} : error);
            // FALSE with no OVERLAPPED leaves both the byte count and key indeterminate.
            std::cout << ",\"bytes\":";
            Number(ok || operation ? std::optional<DWORD>(bytes) : std::nullopt);
            std::cout << ",\"completion_key\":";
            if (ok || operation) { std::cout << '"' << key << '"'; } else { std::cout << "null"; }
            std::cout << ",\"overlapped\":";
            Pointer(operation);
            std::cout << ",\"selected_generation\":";
            Number(found == requests.end() ? std::nullopt : std::optional<DWORD>(found->generation));
            j.End();
            if (found == requests.end()) { break; }
            GetResult(*found, j, ResultPoint::Final);
        }
    }

    struct OwnedPort
    {
        HANDLE value = nullptr;
        ~OwnedPort() { if (value) { CloseHandle(value); } }
    };

    ULONGLONG Birth(const FILETIME& time)
    {
        return (static_cast<ULONGLONG>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    }

    // Both inputs are query-only copies owned by the launcher and inherited by this process.
    void RenameReference(HANDLE thread, HANDLE file)
    {
        std::cout << ",\"rename_reference\":";
        if (!thread) { std::cout << "null"; return; }
        const auto begin = wait_mutex::Counter();
        DWORD error = ERROR_SUCCESS;
        for (HANDLE h : {thread, file})
        {
            DWORD flags = 0;
            if (!GetHandleInformation(h, &flags)) { error = GetLastError(); break; }
            if (!(flags & HANDLE_FLAG_INHERIT) || h == GetStdHandle(STD_INPUT_HANDLE) ||
                h == GetStdHandle(STD_OUTPUT_HANDLE) || h == GetStdHandle(STD_ERROR_HANDLE))
            { error = ERROR_INVALID_HANDLE; break; }
        }
        DWORD pid = 0, tid = 0, liveness = WAIT_FAILED;
        FILETIME tb{}, pb{}, exited{}, kernel{}, user{};
        FILE_ID_INFO id{};
        std::string digest;
        if (!error && !(tid = GetThreadId(thread))) { error = GetLastError(); }
        if (!error && !(pid = GetProcessIdOfThread(thread))) { error = GetLastError(); }
        if (!error && !GetThreadTimes(thread, &tb, &exited, &kernel, &user)) { error = GetLastError(); }
        if (!error)
        {
            wait_mutex::Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
            if (!process || !GetProcessTimes(process.get(), &pb, &exited, &kernel, &user)) { error = GetLastError(); }
        }
        if (!error && (liveness = WaitForSingleObject(thread, 0)) == WAIT_FAILED) { error = GetLastError(); }
        if (!error && GetFileType(file) != FILE_TYPE_DISK) { error = ERROR_INVALID_HANDLE; }
        if (!error && !GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id))) { error = GetLastError(); }
        if (!error)
        {
            std::wstring name(32768, L'\0');
            const DWORD n = GetFinalPathNameByHandleW(file, name.data(), static_cast<DWORD>(name.size()), 0);
            if (!n || n >= name.size()) { error = n ? ERROR_INSUFFICIENT_BUFFER : GetLastError(); }
            else
            {
                ContentHash hash;
                if (hash.Add(reinterpret_cast<const BYTE*>(name.data()), n * sizeof(WCHAR)))
                {
                    digest = mcpjson::WideToUtf8(hash.Finish());
                }
                if (digest.size() != 64 || digest.find_first_not_of("0123456789abcdef") != std::string::npos)
                {
                    error = ERROR_INVALID_DATA;
                }
            }
        }
        const auto end = wait_mutex::Counter();
        std::cout << "{\"thread_handle\":"; Pointer(thread);
        std::cout << ",\"file_handle\":"; Pointer(file);
        std::cout << ",\"begin_qpc\":"; wait_mutex::WriteTick(begin);
        std::cout << ",\"end_qpc\":"; wait_mutex::WriteTick(end);
        std::cout << ",\"win32\":" << error << ",\"identity\":";
        if (error) { std::cout << "null}"; return; }
        std::cout << "{\"pid\":" << pid << ",\"tid\":" << tid << ",\"process_created\":\"" << Birth(pb)
            << "\",\"thread_created\":\"" << Birth(tb) << "\",\"thread_wait\":" << liveness
            << ",\"file_id_info_hex\":\"" << Hex(&id, sizeof(id)) << "\",\"normalized_name_sha256\":\""
            << digest << "\"}}";
    }
}

int RunIoLifecycleCapture(const std::vector<std::wstring>& args)
{
    uint64_t budget = 0;
    const bool basic = !args.empty() && args.front() == L"--basic-change-witness";
    const bool timed = !args.empty() && args.front() == L"--timed-change-witness";
    const bool changes = basic || timed || (!args.empty() && args.front() == L"--change-witness");
    const bool witnessEvents = changes || (!args.empty() && args.front() == L"--event-witness");
    size_t mode = witnessEvents ? 1 : 0;
    const bool resultPort = (basic || timed) && args.size() > mode && args[mode] == L"--terminal-port";
    const bool recordResult = resultPort || ((basic || timed) && args.size() > mode && args[mode] == L"--terminal-event");
    if (recordResult) { ++mode; }
    const bool publishInputs = recordResult && args.size() > mode && args[mode] == L"--wait-objects";
    if (publishInputs) { ++mode; }
    HANDLE actorThread = nullptr, actorFile = nullptr;
    if (changes && args.size() > mode && args[mode] == L"--rename-handles")
    {
        uint64_t thread = 0, file = 0;
        if (args.size() < mode+3 || !commandinput::ParseDigits(args[mode+1], 10, &thread) ||
            !commandinput::ParseDigits(args[mode+2], 10, &file) || !thread || !file || thread == file ||
            thread > INTPTR_MAX || file > INTPTR_MAX) { return 2; }
        actorThread = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(thread));
        actorFile = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(file));
        mode += 3;
    }
    const bool usePort = !witnessEvents && !args.empty() && args.front() == L"--completion-port";
    const bool waitAll = args.size() > mode && args[mode] == L"--wait-all";
    const size_t offset = mode + (usePort || waitAll ? 1 : 0);
    if (args.size() < offset + 2 || args.size() > offset + Limit + 1 || !commandinput::ParseDigits(args[offset], 10, &budget) ||
        !budget || budget > 30000 || (timed && waitAll) || (recordResult && (waitAll || args.size() != offset + 3)) ||
        (publishInputs && !actorThread))
    {
        std::cerr << "usage: --io-lifecycle [[--event-witness|--change-witness|--basic-change-witness] [--wait-all] | --timed-change-witness | --completion-port] <wait-ms 1..30000> <local-directory> [up to 8 directories]\n"
                     "  --basic-change-witness and --timed-change-witness accept --terminal-event or --terminal-port for two directories with wait-any\n";
        return 2;
    }
    GUID run{};
    FILETIME process{}, thread{}, end{}, kernel{}, user{};
    if (FAILED(CoCreateGuid(&run)) || !GetProcessTimes(GetCurrentProcess(), &process, &end, &kernel, &user) ||
        !GetThreadTimes(GetCurrentThread(), &thread, &end, &kernel, &user) || !Birth(process) || !Birth(thread))
    { std::cerr << "I/O lifecycle collector identity unavailable\n"; return 1; }
    const char* schema = usePort ? "kn.io_lifetime_port.v1" : waitAll ? "kn.io_lifetime_wait_all.v1" : "kn.io_lifetime.v1";
    if (basic) { schema = waitAll ? "kn.io_basic_change_wait_all.v1" : "kn.io_basic_change_wait_any.v1"; }
    else if (timed) { schema = "kn.io_timed_change_wait_any.v1"; }
    else if (changes) { schema = waitAll ? "kn.io_change_wait_all.v1" : "kn.io_change_wait_any.v1"; }
    else if (witnessEvents) { schema = waitAll ? "kn.io_event_wait_all.v1" : "kn.io_event_wait_any.v1"; }
    if (recordResult) { schema = basic ? "kn.io_basic_result_wait_any.v1" : "kn.io_extended_result_wait_any.v1"; }
    Journal j(run, schema);
    j.Begin("plan", 0);
    std::cout << ",\"source\":\"win32_directory_changes\",\"clock\":\"GetTickCount64_ms\",\"pid\":" << GetCurrentProcessId()
              << ",\"process_created\":\"" << Birth(process) << "\",\"tid\":" << GetCurrentThreadId()
              << ",\"thread_created\":\"" << Birth(thread) << "\",\"requests\":" << args.size() - offset - 1
              << ",\"wait_ms\":" << budget << ",\"buffer_bytes\":" << BufferSize << ",\"notify_filter\":" << Filter
              << ",\"subtree\":false";
    if (changes)
    {
        if (recordResult)
        {
            std::cout << ",\"terminal_source\":\"" << (resultPort ? "port" : "event") << "\",\"terminal_word_bytes\":" << sizeof(ULONG_PTR);
        }
        if (basic) { std::cout << ",\"notification_api\":\"ReadDirectoryChangesW\",\"notify_information_class\":null"; }
        else { std::cout << ",\"notify_information_class\":" << ReadDirectoryNotifyExtendedInformation; }
        RenameReference(actorThread, actorFile);
    }
    if (witnessEvents)
    {
        LARGE_INTEGER hz{};
        const bool available = QueryPerformanceFrequency(&hz) && hz.QuadPart > 0;
        std::cout << ",\"event_qpc_frequency\":";
        if (available) { std::cout << '"' << hz.QuadPart << '"'; } else { std::cout << "null"; }
    }
    j.End();
    OwnedPort port;
    if (usePort)
    {
        const auto start = GetTickCount64();
        port.value = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
        const DWORD error = port.value ? ERROR_SUCCESS : GetLastError();
        j.Begin("port_open", 0);
        std::cout << ",\"port_handle\":"; Pointer(port.value);
        std::cout << ",\"start\":" << start << ",\"ok\":" << (port.value ? "true" : "false") << ",\"error\":";
        Number(port.value ? std::optional<DWORD>{} : error);
        j.End();
        if (!port.value)
        {
            j.Begin("end", 0);
            j.End();
            return 1;
        }
    }
    io_directory::CompletionPort receiver;
    if (resultPort) { receiver.Start(); }
    std::array<Request, Limit> requests;
    for (size_t i = offset + 1; i < args.size() && std::cout; ++i)
    {
        auto& r = requests[i - offset - 1];
        r.generation = static_cast<unsigned>(i - offset);
        r.witnessEvents = witnessEvents;
        r.timeSubmission = basic || timed;
        r.recordResult = recordResult;
        r.changeBuffer = basic ? ChangeBuffer::Basic : changes ? ChangeBuffer::Extended : ChangeBuffer::None;
        Submit(r, args[i], port.value, j, resultPort ? &receiver : nullptr);
    }
    if (port.value)
    {
        ReadPort(port.value, requests, "monitor", static_cast<DWORD>(budget), j);
        CancelRemaining(requests, j);
        ReadPort(port.value, requests, "drain", PortDrainMs, j);
        for (auto& r : requests) { if (r.outstanding) { GetResult(r, j, ResultPoint::Final); } }
        const auto start = GetTickCount64();
        const HANDLE original = port.value;
        const BOOL closed = CloseHandle(original);
        const DWORD error = closed ? ERROR_SUCCESS : GetLastError();
        if (closed) { port.value = nullptr; }
        j.Begin("port_close", 0);
        std::cout << ",\"port_handle\":"; Pointer(original);
        std::cout << ",\"start\":" << start << ",\"ok\":" << (closed ? "true" : "false") << ",\"error\":";
        Number(closed ? std::optional<DWORD>{} : error);
        j.End();
    }
    else { Monitor(requests, static_cast<DWORD>(budget), waitAll, witnessEvents, actorThread != nullptr, publishInputs, j); }
    if (resultPort)
    {
        const auto submitted = std::count_if(requests.begin(), requests.end(), [](const Request& r) { return r.submitted; });
        receiver.Finish(static_cast<unsigned>(submitted));
    }
    j.Begin("end", 0);
    if (changes) { RenameReference(actorThread, actorFile); }
    if (recordResult)
    {
        std::cout << ",\"terminal_port\":";
        if (resultPort) { receiver.Write(); } else { std::cout << "null"; }
    }
    j.End();
    return std::cout ? 0 : 1;
}
