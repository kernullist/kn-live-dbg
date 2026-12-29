#pragma once

#include "translation-observation-selftest.h"

namespace image_permission_tests
{
    enum class PairCase
    {
        Stable, Upper, CurrentRoot, Partial, FirstFailure, Cancelled, Epoch, Interrupted,
        FiveLarge, FiveHuge, Legacy, Process, ProcessRoot, MissingOutputs, ConflictingFlags, Count
    };

    inline void EntrySlice(PairCase mode, bool emit)
    {
        const bool process = mode == PairCase::Process || mode == PairCase::ProcessRoot;
        const bool five = mode == PairCase::FiveLarge || mode == PairCase::FiveHuge;
        const uint64_t bytes = five ? (mode == PairCase::FiveLarge ? 1ull << 21 : 1ull << 30) : 4096;
        const auto base = Sample(five, bytes, !process).VirtualAddress;
        const bool several = mode == PairCase::Stable || mode == PairCase::Upper ||
            mode == PairCase::FirstFailure || process;
        unsigned calls = 0;
        unsigned lookups = 0;
        std::vector<uint64_t> queued;
        const wchar_t* stop = nullptr;
        CreationSource source(Case::User);
        ImagePermissionObservations::Process binding
        {
            100, 0, Creation, 0x40, source, nullptr,
            [&](ProcessAddressContext& context, ProcessResolveObservation& receipt)
            {
                ++lookups;
                Check(calls == 2 * (lookups - 1), "process-check-after-pair");
                return ObserveProcessResolve(100, 0x28, 0, &context, nullptr, nullptr, receipt,
                    9, 9, true, AddressSpaceDescriptor::FromPagingLevels(4),
                    [&](DWORD, void* buffer, DWORD, DWORD, DWORD* returned, DWORD*)
                {
                    const bool changed = mode == PairCase::ProcessRoot && lookups == 3;
                    *static_cast<KNDBG_PROCESS_RESOLVE_RESPONSE*>(buffer) =
                    {
                        40, 0, 100, 0, Object, changed ? 0x2000ull : 0x1000ull, 0
                    };
                    *returned = 40;
                    return true;
                });
            }
        };
        ImagePermissionObservations scan(9, 0, process);
        const auto run = [&]()
        {
            scan.ScanPaired(base, several ? 3 * 4096 : 4096, [](uint64_t)
            {
                return false;
            }, [&](uint64_t root, uint64_t address, PhysicalTranslationInfo& mapping, NativeTranslationObservation& receipt)
            {
                ++calls;
                const uint32_t index = mode == PairCase::FirstFailure ?
                    (calls == 1 ? 0u : 1u) : (calls - 1) / 2;
                Check(address == base + index * 4096ull && root == (process ? 0x1000u : 0u), "entry-pair-query");
                auto value = Sample(five, bytes, !process, index);
                if (mode == PairCase::Upper && calls == 2)
                {
                    value.Pte ^= 0x20;
                }
                if (mode == PairCase::Upper && calls == 4)
                {
                    value.Pml4e |= 1ull << 63;
                }
                if (mode == PairCase::CurrentRoot && calls == 2)
                {
                    value.DirectoryTableBase += 0x8000;
                    value.Pml4eAddress += 0x8000;
                }
                if (mode == PairCase::FiveHuge && calls == 2)
                {
                    value.Pml5e &= ~2ull;
                }
                auto response = Walk(value);
                if (mode == PairCase::FirstFailure && calls == 1)
                {
                    WalkFailure(response, 4, AccessViolation);
                }
                if (mode == PairCase::Partial && calls == 2)
                {
                    WalkFailure(response, 2, PartialCopy, PartialCopy, 3);
                }
                const bool detailed = mode != PairCase::Legacy;
                const auto ok = ObserveNativeTranslation(root, address, 1, &mapping, nullptr, receipt, 9, 9, true,
                    AddressSpaceDescriptor::FromPagingLevels(value.PagingLevels),
                    [&](DWORD, void* buffer, DWORD, DWORD output, DWORD* returned, DWORD*)
                {
                    if (detailed)
                    {
                        *static_cast<WalkReply*>(buffer) = response;
                    }
                    else
                    {
                        *static_cast<Reply*>(buffer) = value;
                    }
                    *returned = output;
                    return true;
                }, detailed);
                if ((mode == PairCase::Cancelled && calls == 2) || mode == PairCase::Interrupted)
                {
                    stop = L"cancelled";
                }
                if (mode == PairCase::Epoch && calls == 2)
                {
                    ++receipt.Epoch;
                }
                if (mode == PairCase::MissingOutputs)
                {
                    mapping = {};
                }
                if (mode == PairCase::ConflictingFlags && calls == 2)
                {
                    receipt.AllUser = !receipt.AllUser;
                }
                return ok;
            }, [&](uint64_t address)
            {
                queued.push_back(address);
            }, [&]() -> const wchar_t*
            {
                return stop;
            }, process ? &binding : nullptr);
        };
        run();
        const auto report = scan.Json();
        run();
        Check(scan.Paired && calls == scan.TranslationCalls && calls <= 4 && report == scan.Json() &&
            mcpjson::ValidateDocument(report), "entry-pair-once-and-bounded");
        std::vector<uint64_t> expected;
        if (mode == PairCase::Stable || mode == PairCase::Process)
        {
            expected = {base, base + 4096};
        }
        else if (mode == PairCase::FirstFailure)
        {
            expected = {base + 4096};
        }
        else if (mode == PairCase::Legacy || mode == PairCase::FiveLarge || mode == PairCase::ProcessRoot)
        {
            expected = {base};
        }
        Check(queued == expected && scan.Candidates == expected.size(), "entry-pair-queue");
        if (emit)
        {
            std::cout << mcpjson::WideToUtf8(report) << "\n";
        }
    }
}

inline void ImageEntrySelfTest(bool emit)
{
    using image_permission_tests::PairCase;
    for (unsigned i = 0; i < static_cast<unsigned>(PairCase::Count); ++i)
    {
        image_permission_tests::EntrySlice(static_cast<PairCase>(i), emit);
    }
}
