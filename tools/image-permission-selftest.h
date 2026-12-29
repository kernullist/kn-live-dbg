#pragma once

#include "../user/ImagePermissionObservations.h"
#include "../user/KmonExecutablePages.h"

// Fixed, owned ABI-shaped replies. No driver access or reads of real mappings.
namespace image_permission_tests
{
    constexpr uint64_t Base = 0x8040201000ull;
    constexpr uint64_t Object = 0xffff800000010000ull;
    constexpr uint64_t Creation = 1234567891011ull;
    using Reply = KNDBG_TRANSLATE_VIRTUAL_RESPONSE;

    inline Reply Sample(bool five, uint64_t size, bool current, uint32_t index = 0, uint32_t offset = 0)
    {
        Reply r{};
        r.Size = 152;
        r.PagingLevels = five ? 5 : 4;
        r.Flags = (five ? 4u : 0u) | (current ? 1u : 0u) | (size == 4096 ? 0u : 2u);
        r.RequestedLength = offset ? 8 : 1;
        r.VirtualAddress = Base + 4096ull * index + offset + (five ? 1ull << 48 : 0);
        r.DirectoryTableBase = five ? 0x5000 : 0x1000;
        if (five) { r.Pml5eAddress = 0x5008; r.Pml5e = 0x1007; }
        r.Pml4eAddress = 0x1008;
        r.Pml4e = 0x2007;
        r.PdpteAddress = 0x2008;
        r.Pdpte = 0x3007;
        r.PageSize = size;
        if (size == (1ull << 30))
        {
            r.Pdpte = 0x40001087;
            r.PageOffset = 0x201000 + offset;
            r.PhysicalAddress = 0x40201000 + offset;
        }
        else
        {
            r.PdeAddress = 0x3008;
            r.Pde = 0x4007;
            if (size == (1ull << 21))
            {
                r.Pde = 0x601087;
                r.PageOffset = 0x1000 + offset;
                r.PhysicalAddress = 0x601000 + offset;
            }
            else
            {
                r.PteAddress = 0x4008 + index * 8;
                r.Pte = 0x87654087;
                r.PageOffset = offset;
                r.PhysicalAddress = 0x87654000ull + offset;
            }
        }
        r.PageBytes = size - r.PageOffset;
        r.TranslatedLength = offset && size == 4096 ? 2u : r.RequestedLength;
        return r;
    }

    struct Responder
    {
        Reply Value{};
        DWORD Returned = 152;
        DWORD Status = ERROR_SUCCESS;
        bool Successful = true;
        unsigned Calls = 0;
        bool Invoke(uint64_t root, uint64_t va, uint32_t length, uint32_t levels, NativeTranslationObservation& receipt)
        {
            PhysicalTranslationInfo info{};
            info.PageSize = 43;
            info.PhysicalAddress = 97;
            const bool ok = ObserveNativeTranslation(root, va, length, &info, nullptr, receipt,
                9, 9, true, AddressSpaceDescriptor::FromPagingLevels(levels),
                [&](DWORD code, void* buffer, DWORD input, DWORD output, DWORD* returned, DWORD* error)
            {
                ++Calls;
                KNDBG_TRANSLATE_VIRTUAL_REQUEST q{};
                std::memcpy(&q, buffer, sizeof(q));
                Check(code == IOCTL_KNDBG_TRANSLATE_VIRTUAL && input == 32 && output == 152 && q.Size == 32 &&
                    !q.Flags && !q.Reserved && q.VirtualAddress == va && q.DirectoryTableBase == root &&
                    q.Length == length && !*error && !*returned, "control-request");
                *static_cast<Reply*>(buffer) = Value;
                *returned = Returned;
                *error = Status;
                return Successful;
            });
            Check(ok == receipt.Accepted && receipt.Epoch == 9 && receipt.Abi == 17, "control-outcome");
            if (!ok)
            {
                Check(info.PageSize == 43 && info.PhysicalAddress == 97 && !receipt.Entries && !receipt.PageSize,
                    "no-output-after-rejection");
            }
            else
            {
                Check(info.PageSize == Value.PageSize && info.PhysicalAddress == Value.PhysicalAddress &&
                    info.VirtualAddress == va && info.RequestedLength == length && info.PagingLevels == levels &&
                    info.TranslatedLength == Value.TranslatedLength && info.PteAddress == Value.PteAddress &&
                    info.Pml5e == Value.Pml5e && info.Pml5eAddress == Value.Pml5eAddress, "published-context");
                for (const bool user : {false, true})
                {
                    Check(KmonHardwareExecutable(info.Pml5e, info.Pml4e, info.Pdpte, info.Pde, info.Pte,
                        info.PageSize, levels, user) == (!receipt.AnyNx && (!user || receipt.AllUser)),
                        "original-permission-predicate");
                }
            }
            return ok;
        }
    };

    inline void CheckReplies()
    {
        NativeTranslationObservation receipt;
        for (bool five : {false, true})
        {
            for (bool current : {false, true})
            {
                for (uint64_t size : {4096ull, 1ull << 21, 1ull << 30})
                {
                    const auto valid = Sample(five, size, current, 0, 4094);
                    Responder fake{valid};
                    const auto root = current ? 0 : valid.DirectoryTableBase | 0x43;
                    Check(fake.Invoke(root, valid.VirtualAddress, 8, valid.PagingLevels, receipt) && fake.Calls == 1 &&
                        receipt.Translated == (size == 4096 ? 2u : 8u) && receipt.AllWritable && receipt.AllUser &&
                        !receipt.AnyNx && receipt.Entries == valid.PagingLevels - (size == 4096 ? 0 : size == 2097152 ? 1 : 2),
                        "page-shape-and-boundary");
                }
            }
        }
        const auto reject = [&](auto change, const wchar_t* reason)
        {
            Responder fake{Sample(false, 4096, false)};
            change(fake.Value);
            Check(!fake.Invoke(0x1000, Base, 1, 4, receipt) && fake.Calls == 1 && receipt.Succeeded &&
                !receipt.Win32 && receipt.Rejection && std::wstring(receipt.Rejection) == reason, "reject-bad-reply");
        };
        reject([](Reply& r) { r.Size = 32; }, L"translation_reply_size");
        reject([](Reply& r) { r.Reserved2 = 1; }, L"translation_reserved");
        reject([](Reply& r) { ++r.VirtualAddress; }, L"translation_request_mismatch");
        reject([](Reply& r) { ++r.RequestedLength; }, L"translation_request_mismatch");
        reject([](Reply& r) { r.PagingLevels = 5; }, L"translation_address_space");
        reject([](Reply& r) { r.DirectoryTableBase = 0x9000; }, L"translation_root");
        reject([](Reply& r) { ++r.DirectoryTableBase; }, L"translation_root");
        reject([](Reply& r) { r.PageSize = 8192; }, L"translation_page_size");
        reject([](Reply& r) { r.Flags = 1; }, L"translation_flags");
        reject([](Reply& r) { r.Flags = 8; }, L"translation_flags");
        reject([](Reply& r) { ++r.PageOffset; }, L"translation_extent");
        reject([](Reply& r) { --r.PageBytes; }, L"translation_extent");
        reject([](Reply& r) { r.TranslatedLength = 0; }, L"translation_extent");
        reject([](Reply& r) { r.Pml5eAddress = 8; }, L"translation_unused_entry");
        reject([](Reply& r) { r.Pml4e |= 0x80; }, L"translation_entry_shape");
        reject([](Reply& r) { r.Pte &= ~1ull; }, L"translation_entry_shape");
        reject([](Reply& r) { r.Pdpte |= 0x80; }, L"translation_entry_shape");
        reject([](Reply& r) { r.Pml4eAddress += 8; }, L"translation_entry_location");
        reject([](Reply& r) { r.PteAddress += 8; }, L"translation_entry_location");
        reject([](Reply& r) { ++r.PhysicalAddress; }, L"translation_physical_mismatch");
        reject([](Reply& r) { r.PhysicalAddress += 4096; }, L"translation_physical_mismatch");
        Responder fake{Sample(false, 4096, false)};
        for (const DWORD returned : {0u, 3u, 4u, 151u, 153u})
        {
            fake.Returned = returned;
            Check(!fake.Invoke(0x1000, Base, 1, 4, receipt) && receipt.Returned == returned &&
                receipt.ReportedSize.has_value() == (returned >= 4 && returned < 152), "control-size");
        }
        fake.Returned = 152;
        fake.Status = ERROR_ACCESS_DENIED;
        Check(!fake.Invoke(0x1000, Base, 1, 4, receipt) && receipt.Succeeded && !receipt.ReportedSize,
            "unexpected-status-on-success");
        const unsigned sent = fake.Calls;
        Check(!fake.Invoke(0x1000, Base, 0, 4, receipt) && !receipt.Attempted &&
            !fake.Invoke(0x1000, UINT64_MAX, 2, 4, receipt) && !receipt.Attempted &&
            !fake.Invoke(0x1000, Base, KNDBG_MAX_TRANSFER_SIZE + 1, 4, receipt) && !receipt.Attempted &&
            !fake.Invoke(0x1000, Base, 1, 0, receipt) && !receipt.Attempted && fake.Calls == sent,
            "invalid-local-request-no-device-call");
    }

    enum class Case { Mixed, User, Denied, Mismatch, Partial, Replaced, Cancelled, Overflow, Next, Limit, Empty, Count };

    struct CreationSource final : IObservationSource
    {
        Case Test;
        ObservationSourceCapabilities Caps;
        unsigned Calls = 0;
        std::function<void(NativeReadObservation&)> OnRead;
        explicit CreationSource(Case test) : Test(test)
        {
            Caps.SourceId = L"owned-permission-test";
            Caps.KernelOnly = Caps.MayChangeResidency = true;
        }
        const ObservationSourceCapabilities& Capabilities() const override { return Caps; }
        ObservationReadResult ReadSpans(const ObservationReadRequest& request) override
        {
            ++Calls;
            Check(request.Address == Object + 0x40 && request.Length == 8, "creation-range");
            NativeReadObservation native;
            native.SourceEpoch = 9;
            native.DriverAbi = 17;
            native.Requested = 8;
            native.Kind = KNDBG_READ_OBSERVATION_KERNEL;
            native.Contract = L"abi17_read_observation_v1";
            native.StatusDomain = L"ntstatus";
            native.TransportAttempted = native.TransportSucceeded = native.ResponseValidated = true;
            native.CopyAttempted = native.TransferredKnown = true;
            native.Transferred = Test == Case::Partial ? 4u : 8u;
            native.RawStatus = Test == Case::Partial ? 0x8000000du : 0;
            native.Bytes.resize(native.Transferred);
            std::memcpy(native.Bytes.data(), &Creation, native.Transferred);
            if (OnRead)
            {
                OnRead(native);
            }
            return NativeObservationReadResult(request.Address, request.Length, native);
        }
    };

    // Expectations are independent of the counters in the evidence map.
    inline void CheckSummary(Case test, const std::wstring& json)
    {
        struct Expected
        {
            unsigned Visited, Checked, Failed, Candidates, Cursor;
            bool Finished;
            const wchar_t* Stop;
        };
        static constexpr Expected cases[] = {
            {5, 4, 2, 1, 20480, false, L""},
            {4, 4, 1, 1, 16384, false, L""},
            {0, 0, 0, 0, 0, false, L"lookup_failed"},
            {0, 0, 0, 0, 0, false, L"creation_mismatch"},
            {0, 0, 0, 0, 0, false, L"creation_unavailable"},
            {2, 2, 1, 1, 4096, false, L"source_changed"},
            {1, 1, 1, 0, 0, false, L"cancelled"},
            {1, 0, 0, 0, 4096, false, L"range_overflow"},
            {1, 1, 0, 1, 0, true, L""},
            {4096, 0, 0, 0, 16777216, false, L""},
            {0, 0, 0, 0, 0, true, L""},
        };
        static_assert(std::size(cases) == static_cast<size_t>(Case::Count));
        const auto& want = cases[static_cast<size_t>(test)];
        const auto field = [&](const wchar_t* key, const std::wstring& expected)
        {
            std::wstring raw;
            return mcpjson::FindRawValue(json, key, &raw) && raw == expected;
        };
        Check(mcpjson::ValidateDocument(json) && field(L"stopped", mcpjson::Quote(want.Stop)) &&
            field(L"visited", std::to_wstring(want.Visited)) &&
            field(L"pages_checked", std::to_wstring(want.Checked)) &&
            field(L"translations_unavailable", std::to_wstring(want.Failed)) &&
            field(L"candidates", std::to_wstring(want.Candidates)) &&
            field(L"cursor_rva", std::to_wstring(want.Cursor)) &&
            field(L"cycle_finished", want.Finished ? L"true" : L"false"), "permission-json-summary");
    }

    inline void Exercise(Case test, bool emitJson)
    {
        const bool user = test == Case::User || test == Case::Denied ||
            test == Case::Mismatch || test == Case::Partial;
        CreationSource source(test);
        const auto cursor = test == Case::Next ? 4096ull : 0ull;
        ImagePermissionObservations scan(9, cursor, user);
        const wchar_t* stopped = nullptr;
        const auto stop = [&]() { return stopped; };
        std::optional<ImagePermissionObservations::Process> process;
        if (user)
        {
            process.emplace(ImagePermissionObservations::Process
            {
                100, Object, test == Case::Mismatch ? Creation - 1 : Creation, 0x40,
                source, nullptr, [&](ProcessAddressContext& context, ProcessResolveObservation& lookup)
                {
                    return ObserveProcessResolve(100, 0x28, 0, &context, nullptr, nullptr, lookup, 9, 9,
                        true, AddressSpaceDescriptor::FromPagingLevels(4),
                        [&](DWORD, void* data, DWORD, DWORD, DWORD* returned, DWORD* status)
                    {
                        if (test == Case::Denied)
                        {
                            *status = ERROR_ACCESS_DENIED;
                            return false;
                        }
                        *static_cast<KNDBG_PROCESS_RESOLVE_RESPONSE*>(data) = {40, 0, 100, 0, Object, 0x1000, 0};
                        *returned = 40;
                        return true;
                    });
                }
            });
        }
        const uint64_t size = test == Case::Limit ? 4097ull * 4096 : test == Case::Empty ? 0ull :
            test == Case::User ? 4ull * 4096 : test == Case::Next ? 8192ull : 5ull * 4096;
        std::vector<uint64_t> queued;
        unsigned translations = 0;
        const uint64_t base = test == Case::Overflow ? UINT64_MAX : Base;
        scan.Scan(base, size, [&](uint64_t rva)
        {
            return test == Case::Limit || test == Case::Overflow || (test == Case::Mixed && rva == 0);
        }, [&](uint64_t root, uint64_t address, NativeTranslationObservation& reply)
        {
            Check(root == (user ? 0x1000ull : 0ull), "lookup-root-routed");
            const auto index = static_cast<uint32_t>((address - Base) / 4096);
            Responder fake{Sample(false, 4096, !user, index)};
            if (test == Case::Mixed)
            {
                if (index == 1) { fake.Successful = false; fake.Status = ERROR_ACCESS_DENIED; fake.Returned = 12; }
                if (index == 2) { ++fake.Value.PhysicalAddress; }
                if (index == 3) { fake.Value.Pml4e |= 1ull << 63; }
            }
            if (test == Case::User)
            {
                if (index == 0) { fake.Value.Pdpte &= ~4ull; }
                if (index == 1) { fake.Value.Pde &= ~2ull; }
                if (index == 2) { fake.Returned = 151; }
                if (index == 3) { fake.Value.Pte |= 1ull << 63; }
            }
            ++translations;
            const bool ok = fake.Invoke(root, address, 1, 4, reply);
            if (test == Case::Cancelled) { stopped = L"cancelled"; }
            if (test == Case::Replaced && index == 1) { stopped = L"source_changed"; }
            return ok;
        }, [&](uint64_t target)
        {
            queued.push_back(target);
        }, stop, process ? &*process : nullptr);
        Check(translations == scan.Checked && queued.size() == scan.Candidates && scan.Checked <= 4 &&
            source.Calls == (test == Case::User ? 4u : user && test != Case::Denied ? 1u : 0u), "exact-work-counts");
        switch (test)
        {
        case Case::Mixed: Check(queued == std::vector<uint64_t>{Base + 16384}, "only-valid-kernel-page"); break;
        case Case::User:
        case Case::Next: Check(queued == std::vector<uint64_t>{Base + 4096}, "one-user-or-resumed-page"); break;
        case Case::Replaced: Check(queued == std::vector<uint64_t>{Base} && scan.Cursor == 4096, "retain-first-page"); break;
        default: Check(queued.empty(), "no-candidate"); break;
        }
        std::map<std::wstring, std::wstring> evidence;
        scan.Attach(evidence);
        const auto& json = evidence.at(L"image_permission_queries_json");
        Check(evidence.at(L"translations_unavailable") == std::to_wstring(scan.Failed) &&
            evidence.at(L"pages_checked") == std::to_wstring(scan.Checked) &&
            evidence.at(L"cursor_rva") == std::to_wstring(scan.Cursor) &&
            evidence.at(L"cycle_finished") == (scan.CycleFinished ? L"true" : L"false") &&
            evidence.at(L"candidates") == std::to_wstring(scan.Candidates), "outer-summary-join");
        CheckSummary(test, json);
        if (emitJson) { std::cout << mcpjson::WideToUtf8(json) << "\n"; }
    }
}

inline void ImagePermissionSelfTest(bool emitJson)
{
    image_permission_tests::CheckReplies();
    for (unsigned i = 0; i < static_cast<unsigned>(image_permission_tests::Case::Count); ++i)
    {
        image_permission_tests::Exercise(static_cast<image_permission_tests::Case>(i), emitJson);
    }
}
