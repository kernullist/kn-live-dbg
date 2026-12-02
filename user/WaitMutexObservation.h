#pragma once

#include "SnapshotModel.h"
#include <Windows.h>
#include <wct.h>
#include <winternl.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wait_mutex
{
    struct Close { void operator()(void* h) const { CloseHandle(h); } };
    using Handle = std::unique_ptr<void, Close>;

    inline std::optional<ULONGLONG> Counter()
    {
        LARGE_INTEGER tick{};
        if (QueryPerformanceCounter(&tick) && tick.QuadPart >= 0) { return static_cast<ULONGLONG>(tick.QuadPart); }
        return {};
    }

    inline void WriteTick(std::optional<ULONGLONG> tick)
    {
        if (tick) { std::cout << '"' << *tick << '"'; }
        else { std::cout << "null"; }
    }

    inline void WriteName(std::wstring_view name)
    {
        if (name.empty()) { std::cout << "null"; return; }
        static constexpr char hex[] = "0123456789abcdef";
        std::cout.put('"');
        const auto bytes = reinterpret_cast<const unsigned char*>(name.data());
        for (size_t i = 0; i < name.size() * sizeof(WCHAR); ++i)
        {
            std::cout.put(hex[bytes[i] >> 4]).put(hex[bytes[i] & 15]);
        }
        std::cout.put('"');
    }

    struct Collector
    {
        DWORD pid = GetCurrentProcessId();
        std::optional<ULONGLONG> created, frequency;
        std::wstring boot;

        explicit Collector(bool queryBoot)
        {
            FILETIME birth{}, exited{}, kernel{}, user{};
            LARGE_INTEGER hz{};
            if (GetProcessTimes(GetCurrentProcess(), &birth, &exited, &kernel, &user))
            {
                const auto generation = (static_cast<ULONGLONG>(birth.dwHighDateTime) << 32) | birth.dwLowDateTime;
                if (generation) { created = generation; }
            }
            if (QueryPerformanceFrequency(&hz) && hz.QuadPart > 0) { frequency = hz.QuadPart; }
            if (queryBoot) { boot = SnapshotCurrentBootId(); }
        }

        void WriteBoot() const
        {
            if (!SnapshotHasBootGuid(boot)) { std::cout << "null"; return; }
            std::cout.put('"');
            for (auto ch : boot) { std::cout.put(static_cast<char>(ch)); }
            std::cout.put('"');
        }
    };

    inline std::optional<bool> CompareHandles(HANDLE left, HANDLE right, std::optional<DWORD>& error)
    {
        using Compare = BOOL(WINAPI*)(HANDLE, HANDLE);
        static const auto compare = reinterpret_cast<Compare>(GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles"));
        if (!compare) { error = ERROR_PROC_NOT_FOUND; return {}; }
        SetLastError(ERROR_SUCCESS);
        const bool same = compare(left, right) != FALSE;
        error = same ? ERROR_SUCCESS : GetLastError();
        return same;
    }

    struct Object
    {
        std::wstring requested, canonical;
        Handle held;
        DWORD openError = 0;
        std::optional<ULONG> nameStatus;
        std::optional<DWORD> reopenError, compareError, closeError;
        std::optional<bool> same;

        explicit Object(const std::wstring& name)
            : requested(name), held(OpenMutexW(SYNCHRONIZE, FALSE, name.c_str()))
        {
            if (!held) { openError = GetLastError(); return; }
            const auto fn = reinterpret_cast<decltype(&NtQueryObject)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
            if (!fn) { return; }
            alignas(UNICODE_STRING) std::array<unsigned char, 2048> buffer{};
            ULONG used = 0;
            constexpr auto objectNameInformation = static_cast<OBJECT_INFORMATION_CLASS>(1);
            const auto status = fn(held.get(), objectNameInformation, buffer.data(),
                static_cast<ULONG>(buffer.size()), &used);
            nameStatus = static_cast<ULONG>(status);
            if (status < 0 || used < sizeof(UNICODE_STRING) || used > buffer.size()) { return; }
            UNICODE_STRING result{};
            std::memcpy(&result, buffer.data(), sizeof(result));
            const auto offset = reinterpret_cast<uintptr_t>(result.Buffer) - reinterpret_cast<uintptr_t>(buffer.data());
            if (!result.Length || result.Length % sizeof(WCHAR) || result.Length > result.MaximumLength ||
                offset < sizeof(result) || offset % alignof(WCHAR) || offset > used || result.Length > used - offset) { return; }
            canonical.assign(result.Buffer, result.Length / sizeof(WCHAR));
        }

        void VerifyAndClose()
        {
            if (!held) { return; }
            Handle reopened(OpenMutexW(SYNCHRONIZE, FALSE, requested.c_str()));
            reopenError = reopened ? ERROR_SUCCESS : GetLastError();
            if (reopened)
            {
                same = CompareHandles(held.get(), reopened.get(), compareError);
            }
            closeError = CloseHandle(held.get()) ? ERROR_SUCCESS : GetLastError();
            if (*closeError == ERROR_SUCCESS) { held.release(); }
        }
    };

    struct Node { DWORD index; std::wstring name; };
    struct Observation
    {
        std::optional<ULONGLONG> begin, end;
        std::vector<Node> nodes;
    };

    struct Capture
    {
        const Collector& collector;
        std::vector<Object> objects;
        std::vector<std::optional<Observation>> queries;
        std::optional<ULONGLONG> from;

        Capture(const Collector& source, const std::vector<std::wstring>& names) : collector(source)
        {
            objects.reserve(names.size());
            for (const auto& name : names) { objects.emplace_back(name); }
            from = Counter();
        }

        template<class Query>
        void Observe(const std::optional<Query>& query)
        {
            if (!query) { queries.emplace_back(std::nullopt); return; }
            Observation obs{query->beginQpc, query->endQpc, {}};
            for (DWORD i = 0; i < query->retained; ++i)
            {
                const auto& n = query->nodes[i];
                if (n.ObjectType != WctMutexType) { continue; }
                const auto* text = n.LockObject.ObjectName;
                const auto length = wcsnlen_s(text, WCT_OBJNAME_LENGTH);
                std::wstring retained;
                // A name filling the last usable character can be a clipped longer name.
                if (length && length < WCT_OBJNAME_LENGTH - 1)
                {
                    const std::wstring_view spelling(text, length);
                    if (std::any_of(objects.begin(), objects.end(), [&](const Object& o) { return o.canonical == spelling; }))
                    { retained.assign(spelling); }
                }
                obs.nodes.push_back({i, std::move(retained)});
            }
            queries.emplace_back(std::move(obs));
        }

        void WriteAndClose()
        {
            const auto through = Counter();
            for (auto& obj : objects) { obj.VerifyAndClose(); }
            std::cout << ",\"mutex_observation\":{\"boot_id\":";
            collector.WriteBoot();
            std::cout << ",\"collector_pid\":" << collector.pid << ",\"collector_created\":"; WriteTick(collector.created);
            std::cout << ",\"qpc_hz\":"; WriteTick(collector.frequency);
            std::cout << ",\"held_from_qpc\":"; WriteTick(from);
            std::cout << ",\"held_through_qpc\":"; WriteTick(through);
            std::cout << ",\"objects\":[";
            for (size_t i = 0; i < objects.size(); ++i)
            {
                const auto& obj = objects[i];
                if (i) { std::cout << ','; }
                std::cout << "{\"requested_utf16le\":"; WriteName(obj.requested);
                std::cout << ",\"open_win32\":" << obj.openError << ",\"name_ntstatus\":"
                          << (obj.nameStatus ? std::to_string(*obj.nameStatus) : "null") << ",\"native_name_utf16le\":";
                WriteName(obj.canonical);
                std::cout << ",\"reopen_win32\":" << (obj.reopenError ? std::to_string(*obj.reopenError) : "null")
                          << ",\"compare_win32\":" << (obj.compareError ? std::to_string(*obj.compareError) : "null")
                          << ",\"same_object\":" << (obj.same ? (*obj.same ? "true" : "false") : "null")
                          << ",\"close_win32\":" << (obj.closeError ? std::to_string(*obj.closeError) : "null") << '}';
            }
            std::cout << "],\"queries\":[";
            for (size_t i = 0; i < queries.size(); ++i)
            {
                if (i) { std::cout << ','; }
                if (!queries[i]) { std::cout << "null"; continue; }
                const auto& q = *queries[i];
                std::cout << "{\"begin_qpc\":"; WriteTick(q.begin);
                std::cout << ",\"end_qpc\":"; WriteTick(q.end);
                std::cout << ",\"mutex_nodes\":[";
                for (size_t j = 0; j < q.nodes.size(); ++j)
                {
                    if (j) { std::cout << ','; }
                    std::cout << "{\"node\":" << q.nodes[j].index << ",\"name_utf16le\":";
                    WriteName(q.nodes[j].name);
                    std::cout << '}';
                }
                std::cout << "]}";
            }
            std::cout << "]}";
        }
    };
}
