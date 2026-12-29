#include "ParserWorkerProcess.h"
#include "ParserWorkerSandbox.h"
#include <algorithm>
#include <array>
#include <objbase.h>
#include <sddl.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")

namespace
{
    constexpr SIZE_T MemoryLimit = 512ull * 1024 * 1024;
    constexpr DWORD JobFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

    class Handle
    {
    public:
        HANDLE Value = nullptr;
        Handle() = default;
        Handle(const Handle&) = delete;
        Handle& operator=(const Handle&) = delete;
        ~Handle()
        {
            Reset();
        }
        void Reset(HANDLE next = nullptr)
        {
            if (Valid())
            {
                CloseHandle(Value);
            }
            Value = next;
        }
        bool Valid() const
        {
            return Value != nullptr && Value != INVALID_HANDLE_VALUE;
        }
    };

    struct Attributes
    {
        std::vector<uint8_t> Storage;
        LPPROC_THREAD_ATTRIBUTE_LIST List = nullptr;
        ~Attributes()
        {
            if (List != nullptr)
            {
                DeleteProcThreadAttributeList(List);
            }
        }
    };

    struct Desktop
    {
        HDESK Value = nullptr;
        ~Desktop()
        {
            if (Value != nullptr)
            {
                CloseDesktop(Value);
            }
        }
    };

    struct LocalMemory
    {
        HLOCAL Value = nullptr;
        ~LocalMemory()
        {
            LocalFree(Value);
        }
    };

    struct Child
    {
        Handle Process;
        Handle Thread;
        ~Child()
        {
            if (Process.Valid() && WaitForSingleObject(Process.Value, 0) != WAIT_OBJECT_0)
            {
                TerminateProcess(Process.Value, ERROR_PROCESS_ABORTED);
                WaitForSingleObject(Process.Value, 5000);
            }
        }
    };

    bool TokenData(HANDLE token, TOKEN_INFORMATION_CLASS kind, std::vector<uint8_t>* data)
    {
        DWORD bytes = 0;
        GetTokenInformation(token, kind, nullptr, 0, &bytes);
        if (bytes == 0 || bytes > 65536)
        {
            return false;
        }
        data->resize(bytes);
        return GetTokenInformation(token, kind, data->data(), bytes, &bytes) != FALSE;
    }

    bool RestrictedToken(Handle* token, std::wstring* userSid)
    {
        Handle original;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &original.Value))
        {
            return false;
        }
        std::vector<uint8_t> user;
        if (!TokenData(original.Value, TokenUser, &user))
        {
            return false;
        }
        const auto sid = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
        LocalMemory text;
        if (!ConvertSidToStringSidW(sid, reinterpret_cast<LPWSTR*>(&text.Value)))
        {
            return false;
        }
        *userSid = static_cast<const wchar_t*>(text.Value);
        uint8_t admin[SECURITY_MAX_SID_SIZE]{}, world[SECURITY_MAX_SID_SIZE]{},
            users[SECURITY_MAX_SID_SIZE]{}, authenticated[SECURITY_MAX_SID_SIZE]{}, low[SECURITY_MAX_SID_SIZE]{};
        const auto create = [](WELL_KNOWN_SID_TYPE kind, PSID value)
        {
            DWORD length = SECURITY_MAX_SID_SIZE;
            return CreateWellKnownSid(kind, nullptr, value, &length) != FALSE;
        };
        if (!create(WinBuiltinAdministratorsSid, admin) || !create(WinWorldSid, world) ||
            !create(WinBuiltinUsersSid, users) || !create(WinAuthenticatedUserSid, authenticated) ||
            !create(WinLowLabelSid, low))
        {
            return false;
        }
        SID_AND_ATTRIBUTES disabled{admin, 0};
        std::vector<SID_AND_ATTRIBUTES> restricted{{sid, 0}, {world, 0}, {users, 0}, {authenticated, 0}};
        std::vector<uint8_t> groups;
        if (!TokenData(original.Value, TokenGroups, &groups))
        {
            return false;
        }
        const auto* groupList = reinterpret_cast<TOKEN_GROUPS*>(groups.data());
        for (DWORD i = 0; i < groupList->GroupCount; ++i)
        {
            if ((groupList->Groups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
            {
                restricted.push_back({groupList->Groups[i].Sid, 0});
            }
        }
        if (!CreateRestrictedToken(original.Value, DISABLE_MAX_PRIVILEGE, 1, &disabled, 0, nullptr,
            static_cast<DWORD>(restricted.size()), restricted.data(), &token->Value))
        {
            return false;
        }
        TOKEN_MANDATORY_LABEL label{{low, SE_GROUP_INTEGRITY}};
        TOKEN_MANDATORY_POLICY policy{};
        DWORD policyBytes = 0;
        return SetTokenInformation(token->Value, TokenIntegrityLevel, &label,
            static_cast<DWORD>(sizeof(label) + GetLengthSid(low))) != FALSE &&
            GetTokenInformation(token->Value, TokenMandatoryPolicy, &policy, sizeof(policy), &policyBytes) != FALSE &&
            (policy.Policy & TOKEN_MANDATORY_POLICY_NO_WRITE_UP) != 0;
    }

    bool PrivateDesktop(const std::wstring& userSid, PSID appSid, Desktop* desktop, std::wstring* fullName)
    {
        GUID guid{};
        wchar_t unique[40]{}, station[256]{};
        DWORD bytes = 0;
        if (FAILED(CoCreateGuid(&guid)) || StringFromGUID2(guid, unique, static_cast<int>(std::size(unique))) == 0 ||
            !GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, station, sizeof(station), &bytes))
        {
            return false;
        }
        const auto name = std::wstring(L"KnSchema-") + unique;
        LocalMemory appText;
        if (!ConvertSidToStringSidW(appSid, reinterpret_cast<LPWSTR*>(&appText.Value))) { return false; }
        const auto sddl = L"D:P(A;;GA;;;" + userSid + L")(A;;GA;;;" + static_cast<const wchar_t*>(appText.Value) +
            L")(A;;GA;;;SY)S:(ML;;NW;;;LW)";
        LocalMemory descriptor;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
            reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.Value), nullptr))
        {
            return false;
        }
        SECURITY_ATTRIBUTES security{sizeof(security), descriptor.Value, FALSE};
        desktop->Value = CreateDesktopW(name.c_str(), nullptr, nullptr, 0, DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS |
            DESKTOP_WRITEOBJECTS, &security);
        if (desktop->Value == nullptr)
        {
            return false;
        }
        *fullName = std::wstring(station) + L"\\" + name;
        return true;
    }

    std::wstring Quote(const std::wstring& value)
    {
        std::wstring result = L"\"";
        size_t slashes = 0;
        for (const auto c : value)
        {
            if (c == L'\\')
            {
                ++slashes;
                continue;
            }
            result.append(c == L'"' ? slashes * 2 + 1 : slashes, L'\\');
            result += c;
            slashes = 0;
        }
        result.append(slashes * 2, L'\\');
        return result + L"\"";
    }
}

static bool RestrictedTokenFacts(HANDLE token)
{
    std::vector<uint8_t> label, privileges, groups;
    TOKEN_MANDATORY_POLICY policy{};
    DWORD bytes = 0;
    if (!IsTokenRestricted(token) || !TokenData(token, TokenIntegrityLevel, &label) ||
        !TokenData(token, TokenPrivileges, &privileges) || !TokenData(token, TokenGroups, &groups) ||
        !GetTokenInformation(token, TokenMandatoryPolicy, &policy, sizeof(policy), &bytes) ||
        (policy.Policy & TOKEN_MANDATORY_POLICY_NO_WRITE_UP) == 0)
    {
        return false;
    }
    LUID traverse{};
    uint8_t admin[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof(admin);
    if (!LookupPrivilegeValueW(nullptr, L"SeChangeNotifyPrivilege", &traverse) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &size))
    {
        return false;
    }
    const auto* privilegeList = reinterpret_cast<TOKEN_PRIVILEGES*>(privileges.data());
    for (DWORD i = 0; i < privilegeList->PrivilegeCount; ++i)
    {
        const auto& luid = privilegeList->Privileges[i].Luid;
        if (luid.HighPart != traverse.HighPart || luid.LowPart != traverse.LowPart)
        {
            return false;
        }
    }
    const auto* groupList = reinterpret_cast<TOKEN_GROUPS*>(groups.data());
    for (DWORD i = 0; i < groupList->GroupCount; ++i)
    {
        if (EqualSid(groupList->Groups[i].Sid, admin) && (groupList->Groups[i].Attributes & SE_GROUP_ENABLED) != 0)
        {
            return false;
        }
    }
    const auto sid = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(label.data())->Label.Sid;
    return IsValidSid(sid) && *GetSidSubAuthorityCount(sid) != 0 &&
        *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1) <= SECURITY_MANDATORY_LOW_RID;
}

bool IsRestrictedParserWorker()
{
    Handle token; BOOL assigned = FALSE;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    wchar_t desktop[256]{}; DWORD bytes = 0;
    return OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.Value) && RestrictedTokenFacts(token.Value) &&
        parser_sandbox::TokenHasNoCapabilities(token.Value) &&
        IsProcessInJob(GetCurrentProcess(), nullptr, &assigned) && assigned &&
        QueryInformationJobObject(nullptr, JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr) &&
        (limits.BasicLimitInformation.LimitFlags & JobFlags) == JobFlags && limits.BasicLimitInformation.ActiveProcessLimit == 1 &&
        limits.ProcessMemoryLimit <= MemoryLimit && limits.ProcessMemoryLimit != 0 &&
        GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_NAME, desktop, sizeof(desktop), &bytes) &&
        std::wstring(desktop).rfind(L"KnSchema-", 0) == 0;
}

ParserWorkerResult RunParserWorker(const ParserWorkerRequest& request)
{
    ParserWorkerResult result;
    const auto started = GetTickCount64();
    Handle job, token, input, inputWrite, outputRead, outputWrite;
    Desktop desktop;
    std::vector<HANDLE> inherited;
    std::array<Handle, 3> files;
    HANDLE jobs[1]{};
    Attributes attributes;
    parser_sandbox::Runtime runtime;
    parser_sandbox::Profile profile;
    Child child;
    const auto cancelled = [&]()
    {
        return request.Cancellation != nullptr && request.Cancellation->load();
    };
    do
    {
        if (request.Executable.empty() || request.Executable.size() > 30000 ||
            request.Executable.find(L'\0') != std::wstring::npos || request.TimeoutMs > 60000 ||
            request.OutputLimit == 0 || request.OutputLimit > 32 * 1024 * 1024 || request.ReadOnlyFiles.size() > files.size() ||
            request.StandardInput.size() > ParserWorkerRequest::MaxInputBytes || (!request.StandardInput.empty() && request.ExpectedExecutableSha256.empty()) ||
            (!request.ExpectedExecutableSha256.empty() && request.ProviderFileIndex != SIZE_MAX) ||
            (request.ProviderFileIndex != SIZE_MAX && request.ProviderFileIndex >= request.ReadOnlyFiles.size()))
        {
            result.Status = L"invalid_request";
            break;
        }
        if (cancelled() || request.TimeoutMs == 0)
        {
            result.Status = cancelled() ? L"cancelled" : L"timeout";
            break;
        }
        std::wstring command = Quote(request.Executable);
        bool valid = true;
        for (const auto& arg : request.Arguments)
        {
            if (arg.size() > 30000 || arg.find(L'\0') != std::wstring::npos)
            {
                valid = false;
                break;
            }
            command += L" " + Quote(arg);
            if (command.size() > 32766)
            {
                valid = false;
                break;
            }
        }
        for (size_t i = 0; valid && i < request.ReadOnlyFiles.size(); ++i)
        {
            const auto source = request.ReadOnlyFiles[i];
            if (source == nullptr || source == INVALID_HANDLE_VALUE || GetFileType(source) != FILE_TYPE_DISK)
            {
                valid = false;
                break;
            }
            files[i].Reset(ReOpenFile(source, GENERIC_READ, FILE_SHARE_READ,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN));
            FILE_ATTRIBUTE_TAG_INFO info{};
            if (!files[i].Valid() || !GetFileInformationByHandleEx(files[i].Value, FileAttributeTagInfo, &info, sizeof(info)) ||
                (info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
                !SetHandleInformation(files[i].Value, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT))
            {
                valid = false;
                break;
            }
            inherited.push_back(files[i].Value);
        }
        if (!valid)
        {
            result.Status = L"invalid_request";
            break;
        }
        result.Status = L"token_configuration_failed";
        std::wstring userSid, desktopName;
        if (!RestrictedToken(&token, &userSid))
        {
            result.Error = GetLastError();
            break;
        }
        result.Status = L"runtime_configuration_failed";
        if (!runtime.Prepare(request.Executable, request.ProviderFileIndex == SIZE_MAX ? INVALID_HANDLE_VALUE :
            files[request.ProviderFileIndex].Value, userSid, request.ExpectedExecutableSha256)) { result.Error = GetLastError(); break; }
        if (request.ProviderFileIndex != SIZE_MAX)
        {
            const auto i = request.ProviderFileIndex;
            HANDLE copy = nullptr;
            if (!DuplicateHandle(GetCurrentProcess(), runtime.Provider, GetCurrentProcess(), &copy, GENERIC_READ, TRUE, 0))
            { result.Error = GetLastError(); break; }
            files[i].Reset(copy); inherited[i] = copy;
        }
        command = Quote(runtime.Executable);
        for (const auto& arg : request.Arguments) { command += L" " + Quote(arg); }
        for (size_t i = 0; i < request.ReadOnlyFiles.size(); ++i) { command += L" " + std::to_wstring(reinterpret_cast<uintptr_t>(files[i].Value)); }
        if (command.size() > 32766) { result.Status = L"invalid_request"; break; }
        if (cancelled() || GetTickCount64() - started >= request.TimeoutMs)
        { result.Status = cancelled() ? L"cancelled" : L"timeout"; break; }
        result.Status = L"sandbox_profile_failed";
        const bool profileReady = profile.Create(userSid);
        result.RecoveredProfileReceipts = profile.RecoveredCount;
        if (!profileReady) { result.ProfileError = profile.Error; break; }
        result.Status = L"network_configuration_failed";
        if (!parser_sandbox::NetworkPolicyAllowsIsolation(profile.Sid)) { result.Error = GetLastError(); break; }
        result.Status = L"desktop_configuration_failed";
        if (!PrivateDesktop(userSid, profile.Sid, &desktop, &desktopName))
        {
            result.Error = GetLastError();
            break;
        }
        result.Status = L"pipe_configuration_failed";
        SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
        if (!CreatePipe(&outputRead.Value, &outputWrite.Value, &security, 0) ||
            !SetHandleInformation(outputRead.Value, HANDLE_FLAG_INHERIT, 0))
        {
            result.Error = GetLastError();
            break;
        }
        if (request.StandardInput.empty())
        {
            input.Reset(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING, 0, nullptr));
        }
        else
        {
            DWORD mode = PIPE_NOWAIT;
            if (!CreatePipe(&input.Value, &inputWrite.Value, &security, ParserWorkerRequest::MaxInputBytes) ||
                !SetHandleInformation(inputWrite.Value, HANDLE_FLAG_INHERIT, 0) ||
                !SetNamedPipeHandleState(inputWrite.Value, &mode, nullptr, nullptr))
            { result.Error = GetLastError(); break; }
        }
        if (!input.Valid())
        {
            result.Error = GetLastError();
            break;
        }
        result.Status = L"job_configuration_failed";
        job.Reset(CreateJobObjectW(nullptr, nullptr));
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JobFlags;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.ProcessMemoryLimit = MemoryLimit;
        if (!job.Valid() || !SetInformationJobObject(job.Value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        {
            result.Error = GetLastError();
            break;
        }
        result.Status = L"attribute_configuration_failed";
        SIZE_T attributeBytes = 0;
        InitializeProcThreadAttributeList(nullptr, 3, 0, &attributeBytes);
        if (attributeBytes == 0 || attributeBytes > 65536)
        {
            break;
        }
        attributes.Storage.resize(attributeBytes);
        auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.Storage.data());
        if (!InitializeProcThreadAttributeList(list, 3, 0, &attributeBytes))
        {
            result.Error = GetLastError();
            break;
        }
        attributes.List = list;
        inherited.push_back(outputWrite.Value);
        inherited.push_back(input.Value);
        jobs[0] = job.Value;
        SECURITY_CAPABILITIES capabilities{}; capabilities.AppContainerSid = profile.Sid;
        if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited.data(),
            inherited.size() * sizeof(HANDLE), nullptr, nullptr) ||
            !UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs, sizeof(jobs), nullptr, nullptr) ||
            !UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities, sizeof(capabilities), nullptr, nullptr))
        {
            result.Error = GetLastError();
            break;
        }
        wchar_t windows[32768]{}, system[32768]{};
        const auto windowsLength = GetWindowsDirectoryW(windows, static_cast<UINT>(std::size(windows)));
        const auto systemLength = GetSystemDirectoryW(system, static_cast<UINT>(std::size(system)));
        if (windowsLength == 0 || windowsLength >= std::size(windows) || systemLength == 0 || systemLength >= std::size(system))
        {
            result.Status = L"environment_configuration_failed";
            break;
        }
        std::wstring environment = L"LOCALAPPDATA=" + profile.Folder + L'\0' +
            L"SystemRoot=" + std::wstring(windows) + L'\0' + L"WINDIR=" + windows + L'\0' + L'\0';
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        startup.StartupInfo.wShowWindow = SW_HIDE;
        startup.StartupInfo.lpDesktop = desktopName.data();
        startup.StartupInfo.hStdInput = input.Value;
        startup.StartupInfo.hStdOutput = outputWrite.Value;
        startup.StartupInfo.hStdError = outputWrite.Value;
        startup.lpAttributeList = list;
        PROCESS_INFORMATION info{};
        if (cancelled() || GetTickCount64() - started >= request.TimeoutMs)
        {
            result.Status = cancelled() ? L"cancelled" : L"timeout";
            break;
        }
        result.Status = L"spawn_failed";
        // Use the explicit standard handles without a console association.
        // CREATE_NO_WINDOW failed at startup with an elevated broker on Windows 11.
        if (!CreateProcessAsUserW(token.Value, runtime.Executable.c_str(), command.data(), nullptr, nullptr, TRUE,
            DETACHED_PROCESS | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.data(), system, &startup.StartupInfo, &info))
        {
            result.Error = GetLastError();
            break;
        }
        child.Process.Reset(info.hProcess);
        child.Thread.Reset(info.hThread);
        result.ProcessId = info.dwProcessId;
        outputWrite.Reset();
        input.Reset();
        if (request.WitnessProcess)
        {
            // The runtime keeps its digest-checked copy and the entire path
            // pinned until the child has stopped. Check before resuming it.
            result.Status = L"worker_image_unconfirmed";
            std::vector<wchar_t> name(32768);
            DWORD length = static_cast<DWORD>(name.size());
            if (!QueryFullProcessImageNameW(child.Process.Value, 0, name.data(), &length))
            { result.Error = GetLastError(); break; }
            auto local = [](std::wstring_view path)
            {
                return path.substr(0, 4) == L"\\\\?\\" ? path.substr(4) : path;
            };
            if (local({name.data(), length}) != local(runtime.Executable))
            { result.Error = ERROR_INVALID_DATA; break; }
        }
        Handle childToken; BOOL assigned = FALSE;
        result.Status = L"sandbox_token_failed";
        if (!OpenProcessToken(child.Process.Value, TOKEN_QUERY, &childToken.Value)) { result.Error = GetLastError(); break; }
        if (!RestrictedTokenFacts(childToken.Value)) { result.Error = ERROR_ACCESS_DENIED; break; }
        if (!parser_sandbox::TokenHasNoCapabilities(childToken.Value, profile.Sid) ||
            !IsProcessInJob(child.Process.Value, job.Value, &assigned)) { result.Error = GetLastError(); break; }
        if (!assigned) { result.Error = ERROR_ACCESS_DENIED; break; }
        if (!parser_sandbox::NetworkPolicyAllowsIsolation(profile.Sid)) { result.Error = GetLastError(); break; }
        result.Status = L"sandbox_profile_cleanup_failed";
        if (!profile.Remove()) { result.ProfileError = profile.Error; break; }
        result.SandboxVerified = true;
        if (cancelled() || GetTickCount64() - started >= request.TimeoutMs)
        {
            result.Status = cancelled() ? L"cancelled" : L"timeout";
            break;
        }
        result.Status = L"resume_failed";
        if (ResumeThread(child.Thread.Value) == MAXDWORD)
        {
            result.Error = GetLastError();
            break;
        }
        size_t delivered = 0;
        for (;;)
        {
            if (cancelled() || GetTickCount64() - started >= request.TimeoutMs)
            {
                result.Status = cancelled() ? L"cancelled" : L"timeout";
                break;
            }
            if (inputWrite.Valid())
            {
                DWORD written = 0;
                const auto count = static_cast<DWORD>((std::min)(request.StandardInput.size() - delivered, size_t{4096}));
                if (!WriteFile(inputWrite.Value, request.StandardInput.data() + delivered, count, &written, nullptr))
                { result.Status = L"input_delivery_failed"; result.Error = GetLastError(); break; }
                delivered += written;
                if (delivered == request.StandardInput.size()) { inputWrite.Reset(); }
            }
            DWORD available = 0;
            if (!PeekNamedPipe(outputRead.Value, nullptr, 0, nullptr, &available, nullptr) && GetLastError() != ERROR_BROKEN_PIPE)
            {
                result.Status = L"read_failed";
                result.Error = GetLastError();
                break;
            }
            if (available != 0)
            {
                if (result.Output.size() >= request.OutputLimit)
                {
                    result.Status = L"output_limit";
                    break;
                }
                char buffer[8192];
                const auto count = static_cast<DWORD>((std::min)({sizeof(buffer), static_cast<size_t>(available),
                    request.OutputLimit - result.Output.size()}));
                DWORD received = 0;
                if (!ReadFile(outputRead.Value, buffer, count, &received, nullptr) || received == 0)
                {
                    result.Status = L"read_failed";
                    result.Error = GetLastError();
                    break;
                }
                result.Output.append(buffer, received);
                continue;
            }
            const auto wait = WaitForSingleObject(child.Process.Value, 10);
            if (wait == WAIT_OBJECT_0)
            {
                DWORD remaining = 0;
                if (!PeekNamedPipe(outputRead.Value, nullptr, 0, nullptr, &remaining, nullptr) && GetLastError() != ERROR_BROKEN_PIPE)
                {
                    result.Status = L"read_failed";
                    result.Error = GetLastError();
                    break;
                }
                if (remaining != 0)
                {
                    continue;
                }
                if (delivered != request.StandardInput.size()) { result.Status = L"input_delivery_failed"; break; }
                result.Status = GetExitCodeProcess(child.Process.Value, &result.ExitCode) && result.ExitCode == ERROR_SUCCESS ?
                    L"exited" : L"worker_failed";
                if (request.WitnessProcess && result.Status == L"exited")
                {
                    FILETIME created{}, exited{}, kernel{}, user{};
                    if (!GetProcessTimes(child.Process.Value, &created, &exited, &kernel, &user))
                    { result.Error = GetLastError(); result.Status = L"worker_times_unavailable"; break; }
                    const auto ticks = [](FILETIME value)
                    { return (static_cast<uint64_t>(value.dwHighDateTime) << 32) | value.dwLowDateTime; };
                    result.Created100ns = ticks(created);
                    result.Exited100ns = ticks(exited);
                    result.Kernel100ns = ticks(kernel);
                    result.User100ns = ticks(user);
                    if (!result.Created100ns || result.Exited100ns < result.Created100ns)
                    { result.Error = ERROR_INVALID_DATA; result.Status = L"worker_times_unavailable"; }
                }
                break;
            }
            if (wait == WAIT_FAILED)
            {
                result.Status = L"wait_failed";
                result.Error = GetLastError();
                break;
            }
        }
    }
    while (false);
    if (child.Process.Valid() && WaitForSingleObject(child.Process.Value, 0) != WAIT_OBJECT_0)
    {
        TerminateJobObject(job.Value, ERROR_PROCESS_ABORTED);
        if (WaitForSingleObject(child.Process.Value, 5000) != WAIT_OBJECT_0)
        {
            result.Status = L"cleanup_pending";
        }
    }
    if (!profile.Remove()) { result.Status = L"sandbox_profile_cleanup_failed"; result.ProfileError = profile.Error; }
    if (result.Status != L"exited")
    {
        result.Output.clear();
    }
    result.ElapsedMs = GetTickCount64() - started;
    return result;
}
