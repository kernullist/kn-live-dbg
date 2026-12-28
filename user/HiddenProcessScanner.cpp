#include "HiddenProcessScanner.h"

#include "HandleTableScanner.h"
#include "ProcessHandleQuery.h"
#include "HiddenProcessInventory.h"
#include "NativeObservationSource.h"
#include "UserModeHunter.h"

#include <Windows.h>
#include <TlHelp32.h>

#include <cstring>
#include <cstddef>
#include <limits>
#include <map>
#include <new>
#include <string>
#include <vector>

namespace
{
    using namespace process_inventory;

    struct WindowsInventoryApi
    {
        HMODULE Library = nullptr;
        PfnNtQuerySystemInformation Function = nullptr;

        bool Module()
        {
            Library = GetModuleHandleW(L"ntdll.dll");
            return Library != nullptr;
        }
        bool Procedure()
        {
            Function = reinterpret_cast<PfnNtQuerySystemInformation>(
                GetProcAddress(Library, "NtQuerySystemInformation"));
            return Function != nullptr;
        }
        LONG Query(void* buffer, ULONG size, ULONG* needed)
        {
            return Function(kSystemProcessInformation, buffer, size, needed);
        }
        HANDLE Snapshot() { return CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); }
        bool Entry(HANDLE snap, PROCESSENTRY32W* entry, bool first)
        {
            return (first ? Process32FirstW(snap, entry) : Process32NextW(snap, entry)) != FALSE;
        }
        bool Close(HANDLE snap) { return CloseHandle(snap) != FALSE; }
    };

    bool HiddenProcessSpiParseSelfTest()
    {
        bool ok = false;

        do
        {
            std::vector<uint8_t> wellFormed(kSystemProcessInfoPrefix, 0);
            const uint32_t pid = 1234;
            HANDLE pidHandle = ULongToHandle(pid);
            memcpy(
                wellFormed.data() + offsetof(SystemProcessInfoHeader, UniqueProcessId),
                &pidHandle,
                sizeof(pidHandle));
            UserInventory inventory = {};
            std::wstring warning;
            if (!ParseSystemProcessInformationBuffer(
                    wellFormed.data(),
                    wellFormed.size(),
                    &inventory,
                    &warning) ||
                inventory.Count != 1 ||
                inventory.Images.find(pid) == inventory.Images.end())
            {
                break;
            }

            std::vector<uint8_t> named(kSystemProcessInfoPrefix, 0);
            const uint32_t namedPid = 4321;
            HANDLE namedHandle = ULongToHandle(namedPid);
            memcpy(
                named.data() + offsetof(SystemProcessInfoHeader, UniqueProcessId),
                &namedHandle,
                sizeof(namedHandle));
            const wchar_t imageChars[] = { L'f', L'o', L'o', L'.', L'e', L'x', L'e' };
            const size_t imageBytes = sizeof(imageChars);
            const size_t imageOffset = 0xC0;
            memcpy(named.data() + imageOffset, imageChars, imageBytes);
            SystemProcessInfoHeader* header =
                reinterpret_cast<SystemProcessInfoHeader*>(named.data());
            header->ImageName.Length = static_cast<USHORT>(imageBytes);
            header->ImageName.MaximumLength = static_cast<USHORT>(imageBytes);
            header->ImageName.Buffer = reinterpret_cast<PWSTR>(named.data() + imageOffset);
            warning.clear();
            if (!ParseSystemProcessInformationBuffer(
                    named.data(),
                    named.size(),
                    &inventory,
                    &warning) ||
                inventory.Images[namedPid] != std::wstring(imageChars, imageChars + (imageBytes / sizeof(wchar_t))))
            {
                break;
            }

            std::vector<uint8_t> outsideName = wellFormed;
            header = reinterpret_cast<SystemProcessInfoHeader*>(outsideName.data());
            header->ImageName.Length = sizeof(wchar_t);
            header->ImageName.MaximumLength = sizeof(wchar_t);
            header->ImageName.Buffer = reinterpret_cast<PWSTR>(static_cast<uintptr_t>(0xffff800000001000ull));
            warning.clear();
            if (ParseSystemProcessInformationBuffer(
                    outsideName.data(),
                    outsideName.size(),
                    &inventory,
                    &warning))
            {
                break;
            }

            std::vector<uint8_t> maxBelowLength = named;
            header = reinterpret_cast<SystemProcessInfoHeader*>(maxBelowLength.data());
            header->ImageName.MaximumLength = 2;
            header->ImageName.Length = 8;
            warning.clear();
            if (ParseSystemProcessInformationBuffer(
                    maxBelowLength.data(),
                    maxBelowLength.size(),
                    &inventory,
                    &warning))
            {
                break;
            }

            std::vector<uint8_t> oddLength = wellFormed;
            header = reinterpret_cast<SystemProcessInfoHeader*>(oddLength.data());
            header->ImageName.Length = 1;
            header->ImageName.MaximumLength = 2;
            header->ImageName.Buffer =
                reinterpret_cast<PWSTR>(oddLength.data() + 0x60);
            warning.clear();
            if (ParseSystemProcessInformationBuffer(
                    oddLength.data(),
                    oddLength.size(),
                    &inventory,
                    &warning))
            {
                break;
            }

            std::vector<uint8_t> shortPrefix(sizeof(SystemProcessInfoHeader) + 8, 0);
            memcpy(
                shortPrefix.data() + offsetof(SystemProcessInfoHeader, UniqueProcessId),
                &pidHandle,
                sizeof(pidHandle));
            warning.clear();
            if (ParseSystemProcessInformationBuffer(
                    shortPrefix.data(),
                    shortPrefix.size(),
                    &inventory,
                    &warning))
            {
                break;
            }

            std::vector<uint8_t> shortNext = wellFormed;
            header = reinterpret_cast<SystemProcessInfoHeader*>(shortNext.data());
            header->NextEntryOffset = static_cast<ULONG>(sizeof(SystemProcessInfoHeader));
            warning.clear();
            if (ParseSystemProcessInformationBuffer(
                    shortNext.data(),
                    shortNext.size(),
                    &inventory,
                    &warning))
            {
                break;
            }

            ok = true;
        } while (false);

        return ok;
    }

    class DeviceProcessReader final : public HiddenProcessObservedReader
    {
    public:
        DeviceProcessReader(DeviceClient& device, uint32_t dtbOffset, const std::atomic<bool>* cancelled,
            IObservationSource& source, HiddenProcessReadLog& log) :
            // This existing live scanner permits reads that can affect residency.
            HiddenProcessObservedReader(source, log, cancelled),
            Device(device), DtbOffset(dtbOffset), Epoch(log.Epoch), Cancellation(cancelled) {}

        uint64_t Deadline = 0;

        const wchar_t* StopReason() const override
        {
            if (!Epoch || Device.ObservationEpoch() != Epoch) { return L"source_changed"; }
            if (Cancellation && Cancellation->load()) { return L"cancelled"; }
            if (Deadline && GetTickCount64() >= Deadline) { return L"deadline"; }
            return nullptr;
        }

    private:
        void Lookup(uint32_t pid, uint64_t& object, ProcessReadOutcome& out) override
        {
            if (!DtbOffset) { out.Rejection = L"layout_unavailable"; return; }
            ProcessAddressContext context = {};
            DWORD status = ERROR_SUCCESS;
            const bool ok = Device.ResolveProcess(pid, DtbOffset, 0, &context, nullptr, &status);
            CompleteLookup(pid, ok, status, context.ProcessId, context.Eprocess, object, out);
        }

        DeviceClient& Device;
        uint32_t DtbOffset;
        uint64_t Epoch;
        const std::atomic<bool>* Cancellation;
    };

    class DeviceQualificationSource final : public HiddenProcessQualificationSource
    {
    public:
        DeviceQualificationSource(DeviceClient& device, DeviceProcessReader& reader, HiddenProcessReadLog& log,
            const AddressSpaceDescriptor& space, const HiddenProcessLayout& layout,
            const std::atomic<bool>* cancelled) :
            Device(device), Reader(reader), Log(log), Space(space), Layout(layout), Cancellation(cancelled)
        {
        }

        uint64_t NowMs() const override { return GetTickCount64(); }
        uint64_t Epoch() const override { return Device.ObservationEpoch(); }
        bool Cancelled() const override
        {
            return (Cancellation && Cancellation->load()) ||
                (Log.Budget.Reason && std::wcscmp(Log.Budget.Reason, L"cancelled") == 0);
        }
        bool BudgetExhausted() const override
        {
            return Log.Budget.Check() != nullptr && !Cancelled();
        }

        HiddenProcessLifetime ReadLifetime(uint32_t pid, uint64_t deadline) override
        {
            Reader.Deadline = deadline;
            Reader.Enter(Compared ? ProcessReadPhase::After : ProcessReadPhase::Before, pid);
            return ReadHiddenProcessLifetime(Reader, Space, Layout, pid);
        }

        HiddenProcessComparison Compare(uint64_t deadline) override
        {
            Reader.Deadline = deadline;
            Compared = true;
            Reader.Enter(ProcessReadPhase::Comparison);
            HiddenProcessComparison result;
            result.StartedMs = NowMs();
            result.Kernel = ReadHiddenProcessKernelView(Reader, Space, Layout);
            if (!result.Kernel.Complete)
            {
                result.Warnings.push_back(L"comparison: " + result.Kernel.Reason);
            }
            UserInventory spi;
            UserInventory toolhelp;
            std::wstring warning;
            WindowsInventoryApi api;
            const auto stop = [&]() { return Reader.ScanStop(); };
            result.SpiComplete = CollectSystemProcessInformation(api, Log, ProcessReadPhase::Comparison,
                stop, spi, warning);
            if (!result.SpiComplete && !warning.empty())
            {
                result.Warnings.push_back(L"comparison: " + warning);
            }
            warning.clear();
            result.ToolhelpComplete = CollectToolhelpProcesses(api, Log, ProcessReadPhase::Comparison,
                stop, toolhelp, warning);
            if (!result.ToolhelpComplete && !warning.empty())
            {
                result.Warnings.push_back(L"comparison: " + warning);
            }
            for (const auto& item : spi.Images)
            {
                result.Spi.insert(item.first);
            }
            for (const auto& item : toolhelp.Images)
            {
                result.Toolhelp.insert(item.first);
            }
            result.FinishedMs = NowMs();
            return result;
        }

    private:
        DeviceClient& Device;
        DeviceProcessReader& Reader;
        HiddenProcessReadLog& Log;
        const AddressSpaceDescriptor& Space;
        const HiddenProcessLayout& Layout;
        bool Compared = false;
        const std::atomic<bool>* Cancellation;
    };

    HiddenProcessField ResolveProcessField(SymbolEngine& symbols, const wchar_t* name)
    {
        TypeFieldInfo field;
        HiddenProcessField result;
        if (!symbols.FindField(L"nt!_EPROCESS", name, &field, nullptr) || field.Offset > 0x10000)
        {
            return result;
        }
        result.Offset = field.Offset;
        if (field.IsBitField)
        {
            if (field.Length == 0 || field.Length > 64 || field.BitPosition >= 64 ||
                field.Length > 64 - field.BitPosition)
            {
                return result;
            }
            const uint64_t end = field.BitPosition + field.Length;
            result.Bytes = end <= 8 ? 1 : end <= 16 ? 2 : end <= 32 ? 4 : 8;
            result.BitPosition = static_cast<uint8_t>(field.BitPosition);
            result.BitCount = static_cast<uint8_t>(field.Length);
        }
        else
        {
            if (field.Length != 1 && field.Length != 2 && field.Length != 4 && field.Length != 8)
            {
                return result;
            }
            result.Bytes = static_cast<uint8_t>(field.Length);
        }
        result.Available = true;
        return result;
    }

    void MergeUserInventory(std::map<uint32_t, HiddenProcessRecord>& views,
        const UserInventory& inventory, bool spi)
    {
        for (const auto& item : inventory.Images)
        {
            auto& view = views[item.first];
            view.ProcessId = item.first;
            if (spi)
            {
                view.InSystemProcessInfo = true;
            }
            else
            {
                view.InToolhelp = true;
            }
            if (view.ImageName.empty())
            {
                view.ImageName = item.second;
            }
        }
    }
}

HiddenProcessScanner::HiddenProcessScanner(DeviceClient& device, SymbolEngine& symbols,
    HiddenProcessScheduler& scheduler, const std::atomic<bool>* cancelled) :
    device_(device), symbols_(symbols), scheduler_(scheduler), cancelled_(cancelled)
{
}

bool HiddenProcessScanner::Scan(HiddenProcessScanResult* result, std::wstring* error)
{
    return Scan(result, {}, error);
}

bool HiddenProcessScanner::Scan(HiddenProcessScanResult* result,
    const std::vector<uint32_t>& extraCandidatePids, std::wstring* error, HiddenProcessHints* hints,
    std::optional<uint64_t> due, std::optional<uint64_t> dispatched)
{
    if (result == nullptr)
    {
        if (error != nullptr)
        {
            *error = L"invalid hidden-process result output";
        }
        return false;
    }
    *result = HiddenProcessScanResult{};
    try
    {
        const auto epoch = device_.ObservationEpoch();
        NativeObservationSource native(device_);
        auto reads = std::make_shared<HiddenProcessReadLog>(native.Capabilities(), epoch, true);
        result->ReadLog = reads;
        const auto addressSpace = native.Capabilities().AddressSpace;
        reads->Budget.Begin([]() { return GetTickCount64(); }, cancelled_, due, dispatched);
        if (reads->Budget.Check())
        {
            reads->Budget.Finish();
            scheduler_.NoteMiss(HiddenProcessHintScan::NoInventory);
            result->InventoryComplete = result->CoverageComplete = false;
            result->Warnings.push_back(std::wstring(L"process scan not started: ") + reads->Budget.Reason);
            return true;
        }
        HiddenProcessLayout layout;
        layout.Pid = ResolveProcessField(symbols_, L"UniqueProcessId");
        layout.CreateTime = ResolveProcessField(symbols_, L"CreateTime");
        layout.ActiveThreads = ResolveProcessField(symbols_, L"ActiveThreads");
        layout.ExitTime = ResolveProcessField(symbols_, L"ExitTime");
        layout.Auxiliary = ResolveProcessField(symbols_, L"AuxiliaryProcess");
        layout.ProcessExiting = ResolveProcessField(symbols_, L"ProcessExiting");
        layout.ProcessDelete = ResolveProcessField(symbols_, L"ProcessDelete");
        layout.ProcessRundown = ResolveProcessField(symbols_, L"ProcessRundown");
        TypeFieldInfo links = {};
        layout.LinksAvailable = symbols_.FindField(L"nt!_EPROCESS", L"ActiveProcessLinks", &links, nullptr) &&
            !links.IsBitField && links.Length == 16 && links.Offset <= 0x10000 &&
            symbols_.ResolveSymbol(L"nt!PsActiveProcessHead", &layout.ListHead, nullptr);
        layout.LinksOffset = links.Offset;
        TypeFieldInfo dtb = {};
        const bool hasDtb =
            (symbols_.FindField(L"nt!_KPROCESS", L"DirectoryTableBase", &dtb, nullptr) ||
                symbols_.FindField(L"nt!_EPROCESS", L"Pcb.DirectoryTableBase", &dtb, nullptr) ||
                symbols_.FindField(L"nt!_EPROCESS", L"DirectoryTableBase", &dtb, nullptr)) &&
            !dtb.IsBitField && dtb.Length == 8 && dtb.Offset > 0 && dtb.Offset <= 0x4000;
        DeviceProcessReader reader(device_, hasDtb ? dtb.Offset : 0, cancelled_, native, *reads);
        if (!layout.CreateTime.Available || !layout.ExitTime.Available ||
            !layout.ActiveThreads.Available || !layout.Auxiliary.Available || !hasDtb ||
            !layout.ProcessExiting.Available || !layout.ProcessDelete.Available || !layout.ProcessRundown.Available)
        {
            result->Warnings.push_back(L"process identity or lifecycle layout was incomplete; affected candidates remain unverified");
        }

        std::map<uint32_t, HiddenProcessRecord> views;
        UserInventory spi;
        UserInventory toolhelp;
        std::wstring warning;
        WindowsInventoryApi api;
        const auto stop = [&]() { return reader.ScanStop(); };
        const bool spiOk = CollectSystemProcessInformation(api, *reads, ProcessReadPhase::Discovery,
            stop, spi, warning);
        if (!spiOk)
        {
            result->Warnings.push_back(warning);
        }
        MergeUserInventory(views, spi, true);
        result->SystemProcessInfoCount = spi.Count;
        warning.clear();
        const bool toolhelpOk = CollectToolhelpProcesses(api, *reads, ProcessReadPhase::Discovery,
            stop, toolhelp, warning);
        if (!toolhelpOk)
        {
            result->Warnings.push_back(warning);
        }
        MergeUserInventory(views, toolhelp, false);
        result->ToolhelpCount = toolhelp.Count;
        const auto kernel = ReadHiddenProcessKernelView(reader, addressSpace, layout);
        result->KernelListCount = static_cast<uint32_t>(kernel.Entries.size());
        if (!kernel.Complete)
        {
            result->Warnings.push_back(kernel.Reason);
        }
        for (const auto& item : kernel.Entries)
        {
            auto& view = views[item.first];
            view.ProcessId = item.first;
            view.InKernelList = true;
            view.Eprocess = item.second.Eprocess;
            view.DiscoveryCreateTime = item.second.HasCreateTime ? item.second.CreateTime : 0;
        }

        HandleTableScanner handles(device_, symbols_);
        HandleTableScanOptions handleOptions;
        handleOptions.CollectRecords = false;
        HandleTableScanResult handleResult;
        warning.clear();
        const auto inventoryStop = [&]() { return reader.SupplementStop(); };
        const bool handlesOk = CollectSupplement(*reads, ProcessInventoryKind::HandleOwners, inventoryStop, [&]()
        {
            reader.Enter(ProcessReadPhase::HandleOwners);
            ProcessHandleQuery trace{reads->Inventories.back(), reads->Budget, inventoryStop};
            const bool ok = handles.Scan(handleOptions, &handleResult, &warning, reader, &trace);
            return SupplementResult{ok, handleResult.CoverageComplete && !handleResult.Truncated,
                handleResult.OwnerPids.size()};
        });
        if (!reads->Inventories.back().Stopped.empty())
        {
            handleResult.OwnerPids.clear();
            warning = reads->Inventories.back().Stopped;
        }
        if (!handlesOk)
        {
            result->Warnings.push_back(L"handle-owner discovery was incomplete: " + warning);
        }
        for (const auto& handleWarning : handleResult.Warnings)
        {
            result->Warnings.push_back(L"handle-owner view: " + handleWarning);
        }
        for (uint32_t pid : handleResult.OwnerPids)
        {
            auto& view = views[pid];
            view.ProcessId = pid;
            view.InHandleOwners = true;
        }
        result->HandleOwnerCount = static_cast<uint32_t>(handleResult.OwnerPids.size());

        std::vector<uint32_t> cidPids;
        warning.clear();
        const bool cidComplete = CollectSupplement(*reads, ProcessInventoryKind::Cid, inventoryStop, [&]()
        {
            reader.Enter(ProcessReadPhase::Cid);
            bool complete = false;
            const bool ok = EnumerateCidProcessIds(reader, symbols_, &cidPids, &warning, &complete);
            return SupplementResult{ok, complete, cidPids.size()};
        });
        if (!reads->Inventories.back().Stopped.empty())
        {
            cidPids.clear();
            warning = reads->Inventories.back().Stopped;
        }
        if (!cidComplete)
        {
            result->Warnings.push_back(L"CID discovery was incomplete: " + warning);
        }
        for (uint32_t pid : cidPids)
        {
            auto& view = views[pid];
            view.ProcessId = pid;
            view.InCidTable = true;
        }
        reader.Enter(ProcessReadPhase::Hint);
        for (uint32_t pid : extraCandidatePids)
        {
            if (reader.Stopped()) { break; }
            if (pid <= 4) { continue; }
            uint64_t object = 0;
            const bool resolved = hints ? hints->Resolve(reader, pid, &object, GetTickCount64()) :
                reader.Resolve(pid, &object);
            if (resolved)
            {
                auto& view = views[pid];
                view.ProcessId = pid;
                view.InCidTable = true;
                if (view.Eprocess == 0)
                {
                    view.Eprocess = object;
                }
            }
        }
        std::vector<HiddenProcessRecord*> candidates;
        for (auto& item : views)
        {
            auto& view = item.second;
            result->CidTableCount += view.InCidTable ? 1 : 0;
            if (IsHiddenProcessCandidate(view.ProcessId, view.Discovery()))
            {
                candidates.push_back(&view);
            }
        }

        result->InventoryComplete = kernel.Complete && spiOk && toolhelpOk && cidComplete &&
            handlesOk && !reads->Refused && !reads->Budget.Check();
        result->CoverageComplete = result->InventoryComplete;
        // Discovery is only a PID-based hint. Bind fresh observations to a
        // sampled lifetime before drawing any absence conclusion.
        DeviceQualificationSource source(device_, reader, *reads, addressSpace, layout, cancelled_);
        const auto remaining = reads->Budget.QualificationMs();
        if (remaining)
        {
            scheduler_.Qualify(source, candidates, *result, remaining);
        }
        else
        {
            // An aborted discovery must not evict the preceding candidate set.
            scheduler_.NoteMiss(HiddenProcessHintScan::NoInventory);
            result->InventoryComplete = result->CoverageComplete = false;
            result->Scheduling.Candidates = static_cast<uint32_t>(candidates.size());
            result->Scheduling.Deferred = result->Scheduling.Candidates;
            const bool cancelled = source.Cancelled();
            for (auto* candidate : candidates)
            {
                candidate->Qualification.Cancelled = cancelled;
                candidate->Qualification.BudgetExceeded = !cancelled;
            }
        }
        for (auto* candidate : candidates)
        {
            AddHiddenProcessDecision(*result, std::move(*candidate));
        }
        reads->Budget.Finish();
        if (reads->Budget.Reason)
        {
            result->CoverageComplete = false;
            result->Warnings.push_back(std::wstring(L"process scan stopped: ") + reads->Budget.Reason);
        }
        if (reads->Refused)
        {
            result->CoverageComplete = false;
            result->Warnings.push_back(L"process read receipt limit reached; further requests were refused");
        }
        if (result->UnverifiedCount != 0)
        {
            result->Warnings.push_back(L"unverified cross-view candidates remain; zero suspicious records is not a clean result");
        }
    }
    catch (const std::bad_alloc&)
    {
        *result = HiddenProcessScanResult{};
        if (error != nullptr)
        {
            *error = L"out of memory during hidden-process scan";
        }
        return false;
    }
    return true;
}

bool HiddenProcessViewSelfTest()
{
    return ToolhelpProcessWalkComplete(20, false, ERROR_NO_MORE_FILES) &&
        !ToolhelpProcessWalkComplete(20, false, ERROR_SUCCESS) &&
        !ToolhelpProcessWalkComplete(20, false, ERROR_ACCESS_DENIED) &&
        !ToolhelpProcessWalkComplete(20, true, ERROR_NO_MORE_FILES) &&
        !ToolhelpProcessWalkComplete(0, false, ERROR_NO_MORE_FILES) &&
        !ToolhelpProcessWalkComplete(kMaxProcesses, false, ERROR_NO_MORE_FILES) &&
        HiddenProcessSpiParseSelfTest() && HiddenProcessPolicySelfTest() && HiddenProcessSchedulerSelfTest();
}
