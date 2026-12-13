#include "CrashExceptionContext.h"
#include "ContentHash.h"
#include "McpJson.h"
#include <wrl/client.h>
#include <algorithm>

namespace
{
    using mcpjson::Quote;
    using Microsoft::WRL::ComPtr;
    constexpr DWORD ControlAndInteger = CONTEXT_CONTROL | CONTEXT_INTEGER;
    static_assert(sizeof(CONTEXT) == 1232 && sizeof(EXCEPTION_RECORD64) == 152);

    std::wstring Hex(uint64_t value)
    {
        wchar_t text[24]{};
        swprintf_s(text, L"0x%llx", static_cast<unsigned long long>(value));
        return Quote(text);
    }

    std::wstring Result(std::optional<HRESULT> hr)
    {
        return hr ? Hex(static_cast<ULONG>(*hr)) : L"null";
    }

    const wchar_t* Truth(std::optional<bool> value)
    {
        return value ? (*value ? L"true" : L"false") : L"null";
    }

    bool KernelSpan(uint64_t address, size_t size)
    {
        return address >= 0xffff800000000000ull && size - 1 <= UINT64_MAX - address;
    }

    // Never follow ExceptionRecord or the arguments inside the exception payload.
    // At most two page pieces per fixed-size record. Keep the exact successful prefix.
    template<class T>
    bool Fixed(IDebugDataSpaces& spaces, uint64_t address, unsigned parameter, T& data, std::wstring& receipt)
    {
        static_assert(sizeof(T) < 4096);
        auto bytes = reinterpret_cast<uint8_t*>(&data);
        std::wstring reads;
        ULONG total = 0;
        while (total < sizeof(T))
        {
            const auto pos = address + total;
            const auto ask = static_cast<ULONG>((std::min)(sizeof(T) - total, size_t{4096} - (pos & 4095)));
            ULONG got = 0;
            const HRESULT hr = spaces.ReadVirtual(pos, bytes + total, ask, &got);
            if (!reads.empty()) { reads += L","; }
            reads += L"{\"exception_read_offset\":" + std::to_wstring(total) + L",\"requested\":" + std::to_wstring(ask) +
                L",\"returned\":" + std::to_wstring(got) + L",\"hr\":" + Hex(static_cast<ULONG>(hr)) + L"}";
            if (hr != S_OK || got > ask) { break; }
            total += got;
            if (got < ask) { break; }
        }
        ContentHash hash;
        const auto digest = total && hash.Add(bytes, total) ? hash.Finish() : L"";
        receipt = L"{\"stop_parameter\":" + std::to_wstring(parameter) + L",\"address\":" + Hex(address) +
            L",\"required_bytes\":" + std::to_wstring(sizeof(T)) + L",\"captured_bytes\":" + std::to_wstring(total) +
            L",\"exception_prefix_sha256\":" + (digest.empty() ? L"null" : Quote(digest)) +
            L",\"reads\":[" + reads + L"]}";
        return total == sizeof(T) && !digest.empty();
    }
}

bool SavedExceptionTrace::Supported(ULONG code)
{
    return code == 0x3b || code == 0x7e || code == 0x1000007e;
}

void SavedExceptionTrace::Read(IDebugClient4& client, const SavedCrashStop& stop)
{
    if (!Supported(stop.code)) { status = L"different_stop_code"; return; }
    const bool service = stop.code == 0x3b;
    const auto& args = stop.args;
    const auto code = static_cast<ULONG>(args[0]);
    const uint64_t extended = code & 0x80000000u ? 0xffffffff00000000ull | code : code;
    if (!code || (args[0] != code && args[0] != extended) || !KernelSpan(args[1], 1) || (service && args[3]))
    { status = L"unqualified_exception_parameters"; return; }

    const uint64_t at = args[service ? 2 : 3];
    if (!KernelSpan(at, sizeof(CONTEXT)) || (!service && !KernelSpan(args[2], sizeof(EXCEPTION_RECORD64))))
    { status = L"record_address_unavailable"; return; }
    if (!service && (at < args[2] ? args[2] - at < sizeof(CONTEXT) : at - args[2] < sizeof(EXCEPTION_RECORD64)))
    { status = L"overlapping_records"; return; }

    // DbgEng interprets the start and frame contexts using its effective processor.
    ComPtr<IDebugControl4> control;
    controlInterface = client.QueryInterface(IID_PPV_ARGS(control.GetAddressOf()));
    if (*controlInterface != S_OK) { status = L"stack_interface_unavailable"; return; }
    ULONG machine = 0;
    processorQuery = control->GetEffectiveProcessorType(&machine);
    if (*processorQuery != S_OK) { status = L"effective_processor_unavailable"; return; }
    effectiveProcessor = machine;
    if (machine != IMAGE_FILE_MACHINE_AMD64) { status = L"unsupported_effective_processor"; return; }

    ComPtr<IDebugDataSpaces> spaces;
    dataInterface = client.QueryInterface(IID_PPV_ARGS(spaces.GetAddressOf()));
    if (*dataInterface != S_OK) { status = L"data_spaces_unavailable"; return; }

    CONTEXT ctx{};
    const bool captured = Fixed(*spaces.Get(), at, service ? 3 : 4, ctx, contextRead);
    if (captured)
    {
        const bool usable = (ctx.ContextFlags & 0x00ff0003u) == ControlAndInteger &&
            KernelSpan(ctx.Rip, 1) && KernelSpan(ctx.Rsp, sizeof(uint64_t)) && ctx.SegCs && !(ctx.SegCs & 3);
        if (usable)
        {
            ip = ctx.Rip;
            sp = ctx.Rsp;
            contextAgrees = ctx.Rip == args[1];
        }
        context = L"{\"exception_context_flags\":" + Hex(ctx.ContextFlags) +
            L",\"ip\":" + (ip ? Hex(*ip) : L"null") + L",\"sp\":" + (sp ? Hex(*sp) : L"null") +
            L",\"matches_stop_instruction\":" + Truth(contextAgrees) + L"}";
    }
    if (!service)
    {
        EXCEPTION_RECORD64 entry{};
        if (Fixed(*spaces.Get(), args[2], 3, entry, recordRead))
        {
            const bool valid = entry.NumberParameters <= EXCEPTION_MAXIMUM_PARAMETERS;
            recordAgrees = valid && entry.ExceptionCode == code && entry.ExceptionAddress == args[1];
            record = L"{\"record_exception_code\":" + Hex(entry.ExceptionCode) +
                L",\"record_exception_address\":" + Hex(entry.ExceptionAddress) +
                L",\"information_count\":" + std::to_wstring(entry.NumberParameters) +
                L",\"matches_stop_exception\":" + Truth(recordAgrees) + L"}";
        }
    }
    if (contextAgrees == false || recordAgrees == false) { status = L"conflicting_exception_evidence"; return; }
    if (!captured) { status = L"context_incomplete"; return; }
    if (!contextAgrees) { status = L"unqualified_context"; return; }
    if (!service && !recordAgrees) { status = L"exception_record_incomplete"; return; }

    std::vector<DEBUG_STACK_FRAME> trace(FrameLimit);
    std::vector<CONTEXT> registers(FrameLimit);
    ULONG count = 0;
    // Use the fixed control and integer register groups only. Never change the selected context.
    ctx.ContextFlags = ControlAndInteger;
    walk = control->GetContextStackTrace(&ctx, sizeof(ctx), trace.data(), FrameLimit, registers.data(),
        FrameLimit * sizeof(CONTEXT), sizeof(CONTEXT), &count);
    if (*walk != S_OK || count > FrameLimit) { status = L"exception_stack_unavailable"; return; }
    walked = true;
    for (ULONG i = 0; i < count; ++i)
    {
        const auto& f = trace[i];
        const auto& c = registers[i];
        std::optional<bool> agrees;
        if ((c.ContextFlags & 0x00ff0001u) == CONTEXT_CONTROL && c.Rip && c.Rsp)
        { agrees = c.Rip == f.InstructionOffset && c.Rsp == f.StackOffset; }
        frames.push_back({f.InstructionOffset, f.StackOffset, f.ReturnOffset, f.Virtual != FALSE, agrees});
    }
    if (!count) { status = L"exception_stack_empty"; return; }
    firstAgrees = frames.front().ip == *ip && frames.front().sp == *sp && frames.front().reconstructed != false;
    status = *firstAgrees ? L"top_matches_context" : L"exception_stack_conflict";
}

std::wstring SavedExceptionTrace::Fields() const
{
    return L"\"exception_data_hr\":" + Result(dataInterface) + L",\"exception_control_hr\":" + Result(controlInterface) +
        L",\"effective_processor_hr\":" + Result(processorQuery) +
        L",\"effective_processor\":" + (effectiveProcessor ? Hex(*effectiveProcessor) : L"null") +
        L",\"context_record_read\":" + contextRead + L",\"exception_record_read\":" + recordRead +
        L",\"exception_control\":" + context + L",\"exception_record\":" + record +
        L",\"context_stack_hr\":" + Result(walk) + L",\"first_matches_exception\":" + Truth(firstAgrees) +
        L",\"exception_frame_limit\":" + std::to_wstring(FrameLimit) +
        L",\"exception_limit_reached\":" + (frames.size() == FrameLimit ? L"true" : L"false");
}
