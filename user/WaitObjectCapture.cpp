#include "WaitChainCapture.h"
#include "CommandInput.h"
#include "ReferenceArtifact.h"
#include "WaitObjectSnapshot.h"
#include <objbase.h>
#include <sstream>
#include <utility>

namespace
{
    using wait_mutex::Counter;
    using wait_mutex::WriteTick;
    using Error = std::optional<DWORD>;
    constexpr size_t MaxSlots = 16;
    constexpr DWORD QueryState = 1; // EVENT_QUERY_STATE and SEMAPHORE_QUERY_STATE.
    constexpr DWORD LabAccess = QueryState | SYNCHRONIZE;
    constexpr DWORD ApprovalTimeout = 5000;

    struct Slot
    {
        bool event;
        std::wstring name;
        HANDLE inherited = nullptr;
        wait_mutex::Handle held;
        const char* admission = "opened";
        DWORD error = ERROR_SUCCESS;
    };

    struct Plan
    {
        enum Mode { Sample, Any, All } mode = Sample;
        DWORD samples = 1, spacing = 0, timeout = 0;
        DWORD budget = 0; // Nonzero only on the restricted collect route.
        DWORD maxSatisfied = 0; // Nonzero only for an explicitly scoped lab wait.
        wait_snapshot::Tick preflightBegin, preflightEnd;
        std::vector<Slot> slots;
    };

    bool Number(const std::wstring& text, uint64_t limit, uint64_t& out)
    {
        return commandinput::ParseDigits(text, 10, &out) && out <= limit;
    }

    bool Parse(const std::vector<std::wstring>& args, Plan& p, std::optional<WaitObjectAuthority> authority = {})
    {
        if (args.size() < 4) { return false; }
        size_t pos = 1;
        uint64_t n = 0;
        if (args[0] == L"sample")
        {
            if (authority == WaitObjectAuthority::Lab) { return false; }
            if (!Number(args[pos++], 8, n) || !n) { return false; }
            p.samples = static_cast<DWORD>(n);
            if (!Number(args[pos++], 5000, n)) { return false; }
            p.spacing = static_cast<DWORD>(n);
            if (authority == WaitObjectAuthority::Collect)
            {
                if (args.size() < 8 || args[pos++] != L"--allow-capture" || args[pos++] != L"--max-observations" ||
                    !Number(args[pos++], 128, n) || !n) { return false; }
                p.budget = static_cast<DWORD>(n);
            }
        }
        else
        {
            if (authority == WaitObjectAuthority::Collect || (args[0] != L"any" && args[0] != L"all")) { return false; }
            p.mode = args[0] == L"any" ? Plan::Any : Plan::All;
            if (!Number(args[pos++], 30000, n)) { return false; }
            p.timeout = static_cast<DWORD>(n);
            if (authority == WaitObjectAuthority::Lab)
            {
                if (args.size() < 8 || args[pos++] != L"--allow-capture" || args[pos++] != L"--allow-consume" ||
                    args[pos++] != L"--max-satisfied" || !Number(args[pos++], MaxSlots, n) || !n) { return false; }
                p.maxSatisfied = static_cast<DWORD>(n);
            }
        }
        const auto remaining = args.size() - pos;
        if (!remaining || remaining % 2 || remaining > MaxSlots * 2) { return false; }
        for (; pos < args.size(); pos += 2)
        {
            const auto& opt = args[pos];
            const auto& value = args[pos+1];
            const bool event = opt == L"--event" || opt == L"--inherited-event";
            if (!event && opt != L"--semaphore" && opt != L"--inherited-semaphore") { return false; }
            Slot slot{};
            slot.event = event;
            if (opt == L"--event" || opt == L"--semaphore")
            {
                if (authority || value.empty() || value.size() > MAX_PATH) { return false; }
                slot.name = value;
            }
            else
            {
                if (!Number(value, INTPTR_MAX, n) || !n) { return false; }
                slot.inherited = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(n));
                if (authority && ((n & 3) || std::any_of(p.slots.begin(), p.slots.end(),
                    [&](const Slot& previous) { return previous.inherited == slot.inherited; }))) { return false; }
            }
            p.slots.push_back(std::move(slot));
        }
        return true;
    }

    auto ObjectQuery()
    {
        static const auto query = reinterpret_cast<decltype(&NtQueryObject)>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
        return query;
    }

    std::optional<DWORD> GrantedAccess(HANDLE handle)
    {
        const auto query = ObjectQuery();
        PUBLIC_OBJECT_BASIC_INFORMATION info{};
        if (!query || query(handle, ObjectBasicInformation, &info, sizeof(info), nullptr) != 0) { return {}; }
        return info.GrantedAccess;
    }

    // Check only the selected handles. A type-specific PSS snapshot here
    // would sample state before the complete selection was admitted.
    bool EligibleSelection(const Slot& slot, bool lab)
    {
        const HANDLE h = slot.inherited;
        DWORD flags = 0;
        if (!h || h == GetStdHandle(STD_INPUT_HANDLE) || h == GetStdHandle(STD_OUTPUT_HANDLE) ||
            h == GetStdHandle(STD_ERROR_HANDLE) || !GetHandleInformation(h, &flags) ||
            flags != HANDLE_FLAG_INHERIT || GrantedAccess(h) != (lab ? LabAccess : QueryState)) { return false; }
        const auto query = ObjectQuery();
        alignas(PUBLIC_OBJECT_TYPE_INFORMATION) unsigned char storage[1024]{};
        ULONG used = 0;
        if (!query || query(h, ObjectTypeInformation, storage, sizeof(storage), &used) != 0 ||
            used < sizeof(PUBLIC_OBJECT_TYPE_INFORMATION) || used > sizeof(storage)) { return false; }
        const auto& name = reinterpret_cast<PUBLIC_OBJECT_TYPE_INFORMATION*>(storage)->TypeName;
        const std::wstring_view expected = slot.event ? L"Event" : L"Semaphore";
        const auto start = reinterpret_cast<uintptr_t>(storage);
        const auto ptr = reinterpret_cast<uintptr_t>(name.Buffer);
        if (name.Length != expected.size() * sizeof(wchar_t) || name.Length > used || ptr < start ||
            ptr - start > used - name.Length || std::memcmp(name.Buffer, expected.data(), name.Length) != 0) { return false; }
        if (!lab) { return true; }
        // An unnamed event or semaphore needs only the empty name descriptor.
        // Fail closed if a name exists, or if the object cannot be classified.
        UNICODE_STRING objectName{};
        constexpr auto nameInfo = static_cast<OBJECT_INFORMATION_CLASS>(1);
        return query(h, nameInfo, &objectName, sizeof(objectName), &used) == 0 &&
            used == sizeof(objectName) && objectName.Length == 0;
    }

    bool FreshOutput(HANDLE output)
    {
        BY_HANDLE_FILE_INFORMATION info{};
        LARGE_INTEGER zero{}, offset{};
        return IsLocalReportOutput(output, GetStdHandle(STD_INPUT_HANDLE)) && (GrantedAccess(output).value_or(0) & FILE_WRITE_DATA) &&
            GetFileInformationByHandle(output, &info) && info.nNumberOfLinks == 1 && !info.nFileSizeHigh && !info.nFileSizeLow &&
            SetFilePointerEx(output, zero, &offset, FILE_CURRENT) && offset.QuadPart == 0;
    }

    void Open(Slot& s, bool wait)
    {
        if (!s.inherited)
        {
            const DWORD access = QueryState | (wait ? SYNCHRONIZE : 0);
            s.held.reset(s.event ? OpenEventW(access, FALSE, s.name.c_str()) : OpenSemaphoreW(access, FALSE, s.name.c_str()));
            if (!s.held) { s.error = GetLastError(); s.admission = "open_failed"; }
            return;
        }
        if (s.inherited == GetStdHandle(STD_INPUT_HANDLE) || s.inherited == GetStdHandle(STD_OUTPUT_HANDLE) ||
            s.inherited == GetStdHandle(STD_ERROR_HANDLE)) { s.admission = "standard_handle"; return; }
        DWORD flags = 0;
        if (!GetHandleInformation(s.inherited, &flags)) { s.error = GetLastError(); s.admission = "flags_failed"; return; }
        if (!(flags & HANDLE_FLAG_INHERIT)) { s.admission = "not_inheritable"; return; }
        HANDLE copy = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), s.inherited, GetCurrentProcess(), &copy, 0, FALSE, DUPLICATE_SAME_ACCESS))
        { s.error = GetLastError(); s.admission = "duplicate_failed"; return; }
        s.held.reset(copy);
    }

    void Dword(Error value)
    {
        if (value) { std::cout << *value; } else { std::cout << "null"; }
    }

    std::string GuidText(const GUID& guid)
    {
        std::string text;
        const auto* data = reinterpret_cast<const unsigned char*>(&guid);
        constexpr char digits[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof(guid); ++i) { text += digits[data[i] >> 4]; text += digits[data[i] & 15]; }
        return text;
    }

    struct Journal
    {
        std::string run;
        const char* version;
        unsigned seq = 0;
        Journal(const GUID& guid, const Plan& p) :
            run(GuidText(guid)), version(p.maxSatisfied ? "v3" : p.budget ? "v2" : "v1") {}
        void Begin(const char* kind)
        {
            std::cout << "{\"schema\":\"kn.wait_objects." << version << "\",\"run\":\"" << run << "\",\"seq\":" << seq++
                      << ",\"kind\":\"" << kind << "\",\"qpc\":";
            WriteTick(Counter());
        }
        void End() { std::cout << "}\n" << std::flush; }
    };

    void WritePlan(Journal& j, const Plan& p, const wait_mutex::Collector& collector, ULONGLONG threadBirth)
    {
        j.Begin("plan");
        const char* mode = p.mode == Plan::Sample ? "sample" : p.mode == Plan::Any ? "any" : "all";
        std::cout << ",\"mode\":\"" << mode << "\",\"samples\":" << p.samples << ",\"spacing_ms\":" << p.spacing
                  << ",\"timeout_ms\":" << p.timeout << ",\"pid\":" << collector.pid << ",\"process_created\":";
        WriteTick(collector.created);
        std::cout << ",\"tid\":" << GetCurrentThreadId() << ",\"thread_created\":"; WriteTick(threadBirth);
        std::cout << ",\"qpc_hz\":"; WriteTick(collector.frequency);
        std::cout << ",\"boot_id\":"; collector.WriteBoot();
        if (p.budget)
        {
            std::cout << ",\"collection\":{\"mode\":\"collect\",\"allow_capture\":true,\"query_access\":" << QueryState
                      << ",\"max_observations\":" << p.budget << ",\"requested_observations\":" << p.samples * p.slots.size()
                      << ",\"preflight_begin_qpc\":"; WriteTick(p.preflightBegin);
            std::cout << ",\"preflight_end_qpc\":"; WriteTick(p.preflightEnd);
            std::cout << ",\"observer_actions\":[\"check_inherited_type_and_access\",\"retain_and_compare_duplicates\","
                         "\"self_pss_handle_snapshot\",\"close_duplicates\"]"
                         ",\"observer_effects\":[\"handles_may_extend_object_lifetime\",\"self_snapshot_includes_other_handles\"]}";
        }
        if (p.maxSatisfied)
        {
            std::cout << ",\"lab\":{\"mode\":\"lab\",\"allow_capture\":true,\"allow_consume\":true,\"unnamed_only\":true"
                      << ",\"wait_access\":" << LabAccess << ",\"max_satisfied\":" << p.maxSatisfied
                      << ",\"max_observations\":" << 2 * p.slots.size() << ",\"approval_timeout_ms\":" << ApprovalTimeout
                      << ",\"preflight_begin_qpc\":"; WriteTick(p.preflightBegin);
            std::cout << ",\"preflight_end_qpc\":"; WriteTick(p.preflightEnd);
            std::cout << ",\"observer_actions\":[\"check_unnamed_type_and_access\",\"retain_and_compare_duplicates\","
                         "\"self_pss_handle_snapshot\",\"request_wait_approval\",\"one_conditional_wait\",\"close_duplicates\"]"
                         ",\"observer_effects\":[\"handles_may_extend_object_lifetime\",\"self_snapshot_includes_other_handles\","
                         "\"successful_wait_may_consume_signal_or_permit\"]}";
        }
        std::cout << ",\"selectors\":[";
        for (size_t i = 0; i < p.slots.size(); ++i)
        {
            if (i) { std::cout << ','; }
            const auto& s = p.slots[i];
            std::cout << "{\"type\":\"" << (s.event ? "event" : "semaphore") << "\",\"source\":\""
                      << (s.inherited ? "inherited" : "named") << "\",\"name_utf16le\":";
            wait_mutex::WriteName(s.name); std::cout << '}';
        }
        std::cout << ']'; j.End();
    }

    struct Comparisons { bool known = true, distinct = true; };

    Comparisons Bind(Journal& j, Plan& p, std::vector<HANDLE>& handles)
    {
        j.Begin("handles");
        std::cout << ",\"admissions\":[";
        for (auto& slot : p.slots)
        {
            if (!handles.empty()) { std::cout << ','; }
            Open(slot, p.mode != Plan::Sample);
            handles.push_back(slot.held.get());
            std::cout << "{\"status\":\"" << slot.admission << "\",\"win32\":" << slot.error << '}';
        }
        Comparisons pairs;
        std::cout << "],\"comparisons\":[";
        for (size_t i = 1; i < handles.size(); ++i)
        {
            for (size_t k = 0; k < i; ++k)
            {
                if (i != 1 || k) { std::cout << ','; }
                if (!handles[k] || !handles[i]) { std::cout << "null"; pairs.known = false; continue; }
                Error error;
                const auto same = wait_mutex::CompareHandles(handles[k], handles[i], error);
                std::cout << "{\"same\":" << (same ? (*same ? "true" : "false") : "null") << ",\"win32\":";
                Dword(error); std::cout << '}';
                if (same == true) { pairs.distinct = false; }
                else if (!same.has_value() || (error != DWORD{ERROR_NOT_SAME_OBJECT} && error != 0UL)) { pairs.known = false; }
            }
        }
        std::cout << ']'; j.End();
        return pairs;
    }

    struct State
    {
        DWORD flags, type;
        ULONGLONG captured;
        Error access;
        bool typed = false, manual = false, signaled = false;
        LONG count = 0, maximum = 0;
    };

    bool Observe(Journal& j, const Plan& p, const std::vector<HANDLE>& handles, const char* phase,
        std::vector<const char*>* effects = nullptr)
    {
        wait_snapshot::Result trace;
        std::vector<std::optional<State>> states(handles.size());
        wait_snapshot::Walk(handles, PSS_CAPTURE_HANDLES | PSS_CAPTURE_HANDLE_BASIC_INFORMATION |
            PSS_CAPTURE_HANDLE_TYPE_SPECIFIC_INFORMATION, trace, [&](size_t i, const PSS_HANDLE_ENTRY& row) {
                State s{static_cast<DWORD>(row.Flags), static_cast<DWORD>(row.ObjectType),
                    (static_cast<ULONGLONG>(row.CaptureTime.dwHighDateTime) << 32) | row.CaptureTime.dwLowDateTime, {}};
                if (row.Flags & PSS_HANDLE_HAVE_BASIC_INFORMATION) { s.access = row.GrantedAccess; }
                s.typed = (s.flags & PSS_HANDLE_HAVE_TYPE) && (s.flags & PSS_HANDLE_HAVE_TYPE_SPECIFIC_INFORMATION) &&
                    (s.access.value_or(0) & QueryState) && (!p.budget || s.access == QueryState) && (!p.maxSatisfied || s.access == LabAccess) &&
                    row.ObjectType == (p.slots[i].event ? PSS_OBJECT_TYPE_EVENT : PSS_OBJECT_TYPE_SEMAPHORE);
                if (s.typed && p.slots[i].event)
                {
                    s.manual = row.TypeSpecificInformation.Event.ManualReset != FALSE;
                    s.signaled = row.TypeSpecificInformation.Event.Signaled != FALSE;
                }
                else if (s.typed)
                {
                    s.count = row.TypeSpecificInformation.Semaphore.CurrentCount;
                    s.maximum = row.TypeSpecificInformation.Semaphore.MaximumCount;
                }
                states[i] = s;
            });
        j.Begin("snapshot");
        std::cout << ",\"phase\":\"" << phase << "\",\"begin_qpc\":"; WriteTick(trace.begin);
        std::cout << ",\"end_qpc\":"; WriteTick(trace.end);
        std::cout << ",\"capture_win32\":" << trace.captureError << ",\"marker_win32\":"; Dword(trace.markerError);
        std::cout << ",\"walk_win32\":"; Dword(trace.walkError);
        std::cout << ",\"marker_free_win32\":"; Dword(trace.markerFree);
        std::cout << ",\"snapshot_free_win32\":"; Dword(trace.snapshotFree);
        std::cout << ",\"objects\":[";
        bool ready = trace.captureError == 0 && trace.markerError == 0UL && trace.walkError == DWORD{ERROR_NO_MORE_ITEMS} &&
            trace.markerFree == 0UL && trace.snapshotFree == 0UL && trace.begin && trace.end;
        for (size_t i = 0; i < states.size(); ++i)
        {
            if (i) { std::cout << ','; }
            if (!states[i]) { std::cout << "null"; ready = false; continue; }
            const auto& s = *states[i];
            if (effects)
            {
                effects->push_back(!p.slots[i].event ? "semaphore_decrement" :
                    s.manual ? "manual_event_satisfied" : "auto_event_reset");
            }
            std::cout << "{\"pss_type\":" << s.type << ",\"pss_flags\":" << s.flags << ",\"capture_filetime\":";
            WriteTick(s.captured); std::cout << ",\"granted_access\":"; Dword(s.access);
            std::cout << ",\"state\":";
            if (!s.typed) { std::cout << "null"; }
            else if (p.slots[i].event)
            {
                std::cout << "{\"manual_reset\":" << (s.manual ? "true" : "false") << ",\"signaled\":" << (s.signaled ? "true" : "false") << '}';
            }
            else { std::cout << "{\"current_count\":" << s.count << ",\"maximum_count\":" << s.maximum << '}'; }
            std::cout << '}';
            if (!s.typed || !s.captured || (p.mode != Plan::Sample && !(s.access.value_or(0) & SYNCHRONIZE)) ||
                (!p.slots[i].event && (s.maximum <= 0 || s.count < 0 || s.count > s.maximum))) { ready = false; }
        }
        std::cout << ']'; j.End();
        return ready;
    }

    bool LabPipes(HANDLE input, HANDLE output)
    {
        constexpr DWORD dataRights = FILE_READ_DATA | FILE_WRITE_DATA;
        return IsLocalConsoleOrPipe(input) && IsLocalConsoleOrPipe(output) &&
            GetFileType(input) == FILE_TYPE_PIPE && GetFileType(output) == FILE_TYPE_PIPE &&
            (GrantedAccess(input).value_or(0) & dataRights) == FILE_READ_DATA &&
            (GrantedAccess(output).value_or(0) & dataRights) == FILE_WRITE_DATA;
    }

    bool ConfirmWait(Journal& j, const std::string& challenge, const std::vector<const char*>& effects)
    {
        j.Begin("wait_offer");
        std::cout << ",\"challenge\":\"" << challenge << "\",\"possible_effects\":[";
        for (size_t i = 0; i < effects.size(); ++i)
        {
            if (i) { std::cout << ','; }
            std::cout << '"' << effects[i] << '"';
        }
        std::cout << ']'; j.End();
        if (!std::cout) { return false; }

        // The parent dedicates a fresh pipe to one short reply. Inspect the
        // whole pending frame in place so a partial line cannot block a read.
        const std::string accept = "approve " + challenge + "\n";
        const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        const auto begin = Counter();
        const auto start = GetTickCount64();
        const char* status = "invalid_reply";
        DWORD error = 0;
        bool approved = false;
        for (;;)
        {
            char reply[64]{};
            DWORD copied = 0, available = 0;
            if (!PeekNamedPipe(input, reply, sizeof(reply), &copied, &available, nullptr))
            {
                error = GetLastError();
                status = "pipe_error";
                break;
            }
            const std::string_view received(reply, copied);
            if (available != copied || copied > accept.size()) { break; }
            if (received == accept) { status = "approved"; approved = true; break; }
            if (received == "decline\n") { status = "declined"; break; }
            if (std::string_view(accept).substr(0, copied) != received &&
                std::string_view("decline\n").substr(0, copied) != received) { break; }
            if (GetTickCount64() - start >= ApprovalTimeout) { break; }
            Sleep(5);
        }
        const auto elapsed = GetTickCount64() - start;
        const auto end = Counter();
        if (!error && elapsed >= ApprovalTimeout) { status = "expired"; approved = false; }
        if (!error && (!begin || !end || *end < *begin)) { status = "clock_unavailable"; approved = false; }
        j.Begin("wait_decision");
        std::cout << ",\"for_challenge\":\"" << challenge << "\",\"status\":\"" << status
                  << "\",\"elapsed_ms\":" << elapsed << ",\"win32\":" << error << ",\"begin_qpc\":";
        WriteTick(begin); std::cout << ",\"end_qpc\":"; WriteTick(end); j.End();
        return approved && std::cout;
    }

    bool Wait(Journal& j, const Plan& p, const std::vector<HANDLE>& handles)
    {
        const BOOL all = p.mode == Plan::All;
        j.Begin("wait_intent");
        std::cout << ",\"wait_all\":" << (all ? "true" : "false") << ",\"timeout_ms\":" << p.timeout << ",\"slots\":[";
        for (size_t i = 0; i < handles.size(); ++i) { if (i) { std::cout << ','; } std::cout << i; }
        std::cout << ']'; j.End();
        if (!std::cout) { return false; }
        const auto start = Counter();
        const DWORD result = WaitForMultipleObjects(static_cast<DWORD>(handles.size()), handles.data(), all, p.timeout);
        const Error error = result == WAIT_FAILED ? Error(GetLastError()) : std::nullopt;
        const auto end = Counter();
        j.Begin("wait_return");
        std::cout << ",\"begin_qpc\":"; WriteTick(start);
        std::cout << ",\"end_qpc\":"; WriteTick(end);
        std::cout << ",\"result\":" << result << ",\"win32\":"; Dword(error); j.End();
        return start && end && (result < handles.size() || result == WAIT_TIMEOUT);
    }
}

static int Capture(Plan& p)
{
    wait_mutex::Collector collector(true);
    FILETIME birth{}, exit{}, kernel{}, user{};
    GUID run{};
    if (FAILED(CoCreateGuid(&run)) || !collector.created || !collector.frequency ||
        !GetThreadTimes(GetCurrentThread(), &birth, &exit, &kernel, &user)) { return 1; }
    Journal journal(run, p);
    std::string challenge;
    if (p.maxSatisfied)
    {
        GUID id{};
        if (FAILED(CoCreateGuid(&id))) { return 1; }
        challenge = GuidText(id);
        if (challenge == journal.run) { return 1; }
    }
    WritePlan(journal, p, collector, (static_cast<ULONGLONG>(birth.dwHighDateTime) << 32) | birth.dwLowDateTime);
    if (!std::cout) { return 1; }
    std::vector<HANDLE> handles;
    const auto pairs = Bind(journal, p, handles);
    DWORD attempts = 0;
    std::vector<const char*> effects;
    bool complete = pairs.known;
    if (p.mode == Plan::Sample)
    {
        for (DWORD i = 0; i < p.samples && std::cout; ++i)
        {
            if (i && p.spacing) { Sleep(p.spacing); }
            ++attempts;
            if (!Observe(journal, p, handles, "sample")) { complete = false; }
        }
    }
    else
    {
        ++attempts;
        const bool ready = Observe(journal, p, handles, "before", p.maxSatisfied ? &effects : nullptr) &&
            pairs.known && pairs.distinct && std::cout;
        if (ready && (!p.maxSatisfied || ConfirmWait(journal, challenge, effects)))
        {
            complete = Wait(journal, p, handles);
            ++attempts;
            if (!Observe(journal, p, handles, "after")) { complete = false; }
        }
        else { journal.Begin("wait_skipped"); journal.End(); complete = false; }
    }
    journal.Begin("close");
    std::cout << ",\"close_win32\":[";
    for (size_t i = 0; i < p.slots.size(); ++i)
    {
        if (i) { std::cout << ','; }
        auto& held = p.slots[i].held;
        if (!held) { std::cout << "null"; }
        else if (CloseHandle(held.get())) { held.release(); std::cout << '0'; }
        else { const DWORD error = GetLastError(); std::cout << error; complete = false; }
    }
    std::cout << ']'; journal.End();
    journal.Begin("end");
    if (p.budget || p.maxSatisfied)
    {
        std::cout << ",\"snapshot_attempts\":" << attempts << ",\"observations_attempted\":" << attempts * p.slots.size();
    }
    journal.End();
    return std::cout && complete ? 0 : 1;
}

int RunWaitObjectCapture(const std::vector<std::wstring>& args)
{
    Plan p;
    if (!Parse(args, p))
    {
        std::cerr << "usage: --wait-objects sample <samples 1..8> <spacing-ms 0..5000> <selections>\n"
                     "       --wait-objects any|all <timeout-ms 0..30000> <selections>\n"
                     "       select 1..16 objects with --event|--semaphore <name> or --inherited-event|--inherited-semaphore <decimal child handle>\n";
        return 2;
    }
    return Capture(p);
}

namespace
{
    // The one-shot command has a single JSONL writer. Use the checked Win32
    // handle directly, including when the CRT inherited a different descriptor.
    // Stream committed records to pipes. Stage the bounded disk journal so
    // that an output changed during sampling can be refused before writing.
    class CollectionOutput final : public std::stringbuf
    {
        HANDLE output;
        bool disk;
        std::streambuf* previous;
        int sync() override { return (disk || Send()) ? 0 : -1; }

        bool Send()
        {
            const auto bytes = str();
            if (bytes.empty()) { return true; }
            DWORD sent = 0;
            if (bytes.size() > 128 * 1024 ||
                !WriteFile(output, bytes.data(), static_cast<DWORD>(bytes.size()), &sent, nullptr) ||
                sent != bytes.size()) { return false; }
            str({});
            return true;
        }

    public:
        CollectionOutput(HANDLE h, bool file) : output(h), disk(file), previous(std::cout.rdbuf(this)) {}
        ~CollectionOutput() override { std::cout.rdbuf(previous); }
        bool Finish() { return std::cout && (!disk || FreshOutput(output)) && Send(); }
    };
}

int RunRestrictedWaitObjectCapture(const std::vector<std::wstring>& args, WaitObjectAuthority authority, const wchar_t*& reason)
{
    Plan p;
    const bool lab = authority == WaitObjectAuthority::Lab;
    reason = lab ? L"lab_wait_requires_explicit_scope" : L"wait_capture_requires_explicit_scope";
    if (!Parse(args, p, authority)) { return ERROR_ACCESS_DENIED; }
    reason = lab ? L"wait_effect_limit_exceeded" : L"capture_budget_exceeded";
    if (lab ? (p.mode == Plan::All ? p.slots.size() : 1) > p.maxSatisfied :
        p.samples * p.slots.size() > p.budget) { return ERROR_ACCESS_DENIED; }
    const HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (lab && !LabPipes(GetStdHandle(STD_INPUT_HANDLE), output)) { return 3; }
    const bool disk = !IsLocalConsoleOrPipe(output);
    if (disk && !FreshOutput(output)) { return 3; }
    reason = lab ? L"unnamed_query_sync_handles_required" : L"inherited_query_handles_required";
    p.preflightBegin = Counter();
    for (const auto& slot : p.slots)
    {
        if (!EligibleSelection(slot, lab)) { return ERROR_ACCESS_DENIED; }
    }
    p.preflightEnd = Counter();
    if (!p.preflightBegin || !p.preflightEnd || *p.preflightBegin > *p.preflightEnd) { return 1; }
    CollectionOutput journal(output, disk);
    const int result = Capture(p);
    return journal.Finish() ? result : 3;
}
