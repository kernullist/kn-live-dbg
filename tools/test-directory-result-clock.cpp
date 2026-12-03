// Exercise the production result writer with a slow output stream and two real NTFS completions.
#include "IoLifecycleCapture.cpp"
#include <sstream>
#include <stdexcept>

namespace
{
    class DelayedOutput : public std::stringbuf
    {
        std::streambuf* previous;
        void OnWrite()
        {
            if (firstWrite) { return; }
            firstWrite = wait_mutex::Counter().value();
            Sleep(30);
            resumed = wait_mutex::Counter().value();
        }
        std::streamsize xsputn(const char* data, std::streamsize count) override
        {
            OnWrite();
            return std::stringbuf::xsputn(data, count);
        }
        int_type overflow(int_type ch) override
        {
            OnWrite();
            return std::stringbuf::overflow(ch);
        }
    public:
        ULONGLONG firstWrite = 0, resumed = 0;
        DelayedOutput() : previous(std::cout.rdbuf(this)) {}
        ~DelayedOutput() override { std::cout.rdbuf(previous); }
    };

    void Require(bool condition, const char* message)
    {
        if (!condition) { throw std::runtime_error(message); }
    }

    bool CheckClock(const std::filesystem::path& folder, bool cancel)
    {
        Request request;
        request.generation = 1;
        request.recordResult = true;
        request.directory = CreateFileW(folder.c_str(), FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
        Require(request.directory != INVALID_HANDLE_VALUE, "could not open the test directory");
        request.event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        Require(request.event != nullptr, "could not create the test event");
        auto& op = request.native->operation;
        op.hEvent = request.event;
        Require(ReadDirectoryChangesW(request.directory, request.native->buffer.data(), BufferSize, FALSE,
            FILE_NOTIFY_CHANGE_FILE_NAME, nullptr, &op, nullptr) != FALSE, "directory submission failed");
        request.outstanding = true;
        wait_mutex::Handle trigger;
        if (cancel)
        {
            Require(CancelIoEx(request.directory, &op) != FALSE, "directory cancellation failed");
        }
        else
        {
            const HANDLE file = CreateFileW((folder / L"result-clock.tmp").c_str(), GENERIC_WRITE | DELETE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, nullptr);
            Require(file != INVALID_HANDLE_VALUE, "could not create the test notification");
            trigger.reset(file);
        }
        Require(WaitForSingleObject(request.event, 5000) == WAIT_OBJECT_0, "directory result unavailable");
        const ULONG_PTR expected[] = {op.Internal, op.InternalHigh};
        Require(static_cast<ULONG>(expected[0]) == (cancel ? 0xc0000120U : 0U) && (cancel || expected[1] > 0),
                "unexpected result from the test operation");
        GUID id{};
        Journal journal(id, "clock-control");
        DelayedOutput output;
        GetResult(request, journal, ResultPoint::Final);
        const std::string line = output.str();
        const auto prefix = std::string("\"terminal_block\":{\"words_hex\":\"") + Hex(expected, sizeof(expected)) + "\",\"qpc\":\"";
        const auto pos = line.find(prefix);
        Require(pos != std::string::npos && output.resumed > output.firstWrite, "missing result words or output delay");
        const auto tick = std::stoull(line.substr(pos + prefix.size()));
        return tick > 0 && tick <= output.firstWrite;
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 2) { return 2; }
    try
    {
        const bool completed = CheckClock(argv[1], false);
        const bool cancelled = CheckClock(argv[1], true);
        std::cout << "Result sampled before first journal write: completed=" << completed << " cancelled=" << cancelled << '\n';
        return completed && cancelled ? 0 : 1;
    }
    catch (const std::exception& error)
    {
        std::cerr << error.what() << '\n';
        return 2;
    }
}
