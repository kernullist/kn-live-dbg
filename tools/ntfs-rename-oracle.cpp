// Independent SDK decoder and opposite-layout directory subscription for the live comparison.
#include <Windows.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <fcntl.h>
#include <io.h>
#include <iostream>
#include <memory>
#include <string>
#include <type_traits>

namespace
{
    struct Close { void operator()(void* value) const { CloseHandle(value); } };
    using Handle = std::unique_ptr<void, Close>;

    uint64_t Index(const BY_HANDLE_FILE_INFORMATION& info)
    {
        return (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
    }

    template<class Info>
    bool WriteRows(const BYTE* data, size_t size)
    {
        size_t at = 0;
        constexpr size_t prefix = offsetof(Info, FileName);
        while (at < size && size - at >= prefix)
        {
            Info row{};
            std::memcpy(&row, data+at, prefix);
            const auto length = row.FileNameLength;
            if (!length || length%2 || length > size-at-prefix) { return false; }
            const size_t extent = prefix+length;
            const size_t stride = row.NextEntryOffset ? row.NextEntryOffset : size-at;
            if (stride > size-at || stride < extent || (row.NextEntryOffset && (stride%4 || stride == size-at))) { return false; }
            uint64_t file = 0, parent = 0;
            if constexpr (std::is_same_v<Info, FILE_NOTIFY_EXTENDED_INFORMATION>)
            {
                file = static_cast<uint64_t>(row.FileId.QuadPart);
                parent = static_cast<uint64_t>(row.ParentFileId.QuadPart);
            }
            std::cout << at << ' ' << row.Action << ' ' << file << ' ' << parent << ' ';
            constexpr char hex[] = "0123456789abcdef";
            for (size_t i=0; i<length; ++i)
            {
                const BYTE byte = data[at+prefix+i];
                std::cout << hex[byte >> 4] << hex[byte & 15];
            }
            std::cout << '\n';
            if (!row.NextEntryOffset) { return true; }
            at += stride;
        }
        return false;
    }

    bool Watch(PCWSTR folder, HANDLE file, bool extended)
    {
        HANDLE opened = CreateFileW(folder, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (opened == INVALID_HANDLE_VALUE) { return false; }
        Handle directory(opened), event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        BY_HANDLE_FILE_INFORMATION f{}, d{};
        if (!event || !GetFileInformationByHandle(file,&f) || !GetFileInformationByHandle(opened,&d) ||
            f.dwVolumeSerialNumber != d.dwVolumeSerialNumber) { return false; }
        OVERLAPPED ov{};
        ov.hEvent = event.get();
        alignas(DWORD) std::array<BYTE,4096> data{};
        const DWORD capacity = static_cast<DWORD>(data.size());
        if (extended)
        {
            auto read = reinterpret_cast<decltype(&ReadDirectoryChangesExW)>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"ReadDirectoryChangesExW"));
            if (!read || !read(opened,data.data(),capacity,FALSE,FILE_NOTIFY_CHANGE_FILE_NAME,nullptr,&ov,nullptr,
                               ReadDirectoryNotifyExtendedInformation)) { return false; }
        }
        else if (!ReadDirectoryChangesW(opened,data.data(),capacity,FALSE,FILE_NOTIFY_CHANGE_FILE_NAME,nullptr,&ov,nullptr)) { return false; }
        DWORD size = 0;
        const bool pending = !GetOverlappedResult(opened,&ov,&size,FALSE) && GetLastError() == ERROR_IO_INCOMPLETE;
        if (pending) { std::cout << "armed " << Index(f) << ' ' << Index(d) << std::endl; }
        if (!pending || WaitForSingleObject(event.get(),10000) != WAIT_OBJECT_0)
        {
            CancelIoEx(opened,&ov);
            (void)GetOverlappedResult(opened,&ov,&size,TRUE);
            return false;
        }
        if (!GetOverlappedResult(opened,&ov,&size,TRUE) || size > capacity) { return false; }
        return extended ? WriteRows<FILE_NOTIFY_EXTENDED_INFORMATION>(data.data(),size) : WriteRows<FILE_NOTIFY_INFORMATION>(data.data(),size);
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 2 && (!std::wcscmp(argv[1],L"--decode") || !std::wcscmp(argv[1],L"--decode-basic")))
    {
        if (_setmode(_fileno(stdin),_O_BINARY) == -1) { return 1; }
        std::array<BYTE,4097> input{};
        std::cin.read(reinterpret_cast<char*>(input.data()),input.size());
        const auto bytes = static_cast<size_t>(std::cin.gcount());
        if (bytes >= input.size()) { return 1; }
        return (!std::wcscmp(argv[1],L"--decode-basic") ? WriteRows<FILE_NOTIFY_INFORMATION>(input.data(),bytes) :
                WriteRows<FILE_NOTIFY_EXTENDED_INFORMATION>(input.data(),bytes)) ? 0 : 1;
    }
    if (argc != 4 || (std::wcscmp(argv[1],L"--watch") && std::wcscmp(argv[1],L"--watch-extended"))) { return 2; }
    wchar_t* end = nullptr;
    const auto handle = std::wcstoull(argv[3],&end,10);
    if (!handle || *end || handle > INTPTR_MAX) { return 2; }
    return Watch(argv[2],reinterpret_cast<HANDLE>(static_cast<uintptr_t>(handle)),!std::wcscmp(argv[1],L"--watch-extended")) ? 0 : 1;
}
