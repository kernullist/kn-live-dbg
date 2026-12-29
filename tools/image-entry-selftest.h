#pragma once

#include "translation-observation-selftest.h"

namespace image_permission_tests
{
    enum class PairCase
    {
        Stable, Upper, CurrentRoot, Partial, FirstFailure, Cancelled, Epoch, Interrupted,
        FiveLarge, FiveHuge, Legacy, Process, ProcessRoot, MissingOutputs, ConflictingFlags,
        PartialTail, FinalConflict, FinalStop, FailedThenMatched, Mixed, Count
    };

    inline void EntrySlice(PairCase mode, bool emit)
    {
        const bool process = mode == PairCase::Process || mode == PairCase::ProcessRoot;
        const bool five = mode == PairCase::FiveLarge || mode == PairCase::FiveHuge;
        const uint64_t bytes = five ? (mode == PairCase::FiveLarge ? 1ull << 21 : 1ull << 30) : 4096;
        const auto base = Sample(five, bytes, !process).VirtualAddress;
        const bool several = mode == PairCase::Stable || mode == PairCase::Upper ||
            mode == PairCase::FirstFailure || process || mode == PairCase::Mixed;
        const bool endPair = mode == PairCase::FinalConflict || mode == PairCase::FinalStop ||
            mode == PairCase::FailedThenMatched;
        const bool missFirst = mode == PairCase::FirstFailure || mode == PairCase::FailedThenMatched;
        const auto extent = several ? 12288u : endPair ? 8192u : mode == PairCase::PartialTail ? 4097u : 4096u;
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
            scan.ScanPaired(base, extent, [&](uint64_t offset)
            {
                return mode == PairCase::Mixed && !offset;
            }, [&](uint64_t root, uint64_t address, PhysicalTranslationInfo& mapping, NativeTranslationObservation& receipt)
            {
                ++calls;
                const uint32_t index = missFirst ? (calls == 1 ? 0u : 1u) :
                    (calls - 1) / 2 + (mode == PairCase::Mixed ? 1u : 0u);
                Check(address == base + index * 4096ull && root == (process ? 0x1000u : 0u), "entry-pair-query");
                auto value = Sample(five, bytes, !process, index);
                if ((mode == PairCase::Upper && calls == 2) || (mode == PairCase::FinalConflict && calls == 4))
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
                if (missFirst && calls == 1)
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
                if ((mode == PairCase::Cancelled && calls == 2) || mode == PairCase::Interrupted ||
                    (mode == PairCase::FinalStop && calls == 4))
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
        if (mode == PairCase::Stable || mode == PairCase::Process || mode == PairCase::PartialTail)
        {
            expected = {base, base + 4096};
        }
        else if (mode == PairCase::Mixed)
        {
            expected = {base + 4096, base + 8192};
        }
        else if (missFirst)
        {
            expected = {base + 4096};
        }
        else if (mode == PairCase::Legacy || mode == PairCase::FiveLarge || mode == PairCase::ProcessRoot ||
            mode == PairCase::FinalConflict || mode == PairCase::FinalStop)
        {
            expected = {base};
        }
        Check(queued == expected && scan.Candidates == expected.size(), "entry-pair-queue");
        if (emit)
        {
            std::cout << mcpjson::WideToUtf8(report) << "\n";
        }
    }

    inline void VisitBounds(bool emit)
    {
        constexpr uint64_t extent = 4096ull * 4096;
        for (unsigned i = 0; i < 7; ++i)
        {
            const uint64_t bytes[] = {extent, extent + 1, 4096, extent, UINT64_MAX, UINT64_MAX, 0};
            const uint64_t start = i == 4 ? UINT64_MAX - 4095 : 0;
            bool cancel = i == 5;
            ImagePermissionObservations scan(9, start, false);
            scan.ScanPaired(0, bytes[i], [&](uint64_t offset)
            {
                cancel = i == 2 || (i == 3 && offset + 4096 == extent);
                return i != 2;
            }, [](uint64_t, uint64_t, PhysicalTranslationInfo&, NativeTranslationObservation&)
            {
                Check(false, "unexpected-boundary-call");
                return false;
            }, [](uint64_t)
            {
                Check(false, "unexpected-boundary-candidate");
            }, [&]() -> const wchar_t*
            {
                return cancel ? L"cancelled" : nullptr;
            });
            Check(!scan.TranslationCalls && !scan.Checked && scan.RetryPage == (i == 2) &&
                scan.CycleFinished == (i == 0 || i == 6), "image-visit-bounds");
            if (emit)
            {
                std::cout << mcpjson::WideToUtf8(scan.Json()) << "\n";
            }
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
    image_permission_tests::VisitBounds(emit);
}

// Four simulated image pages. Preserve the scanner's own cursor across
// slices including the final wrap and two interrupted rechecks.
inline void ImageEntrySeriesSelfTest()
{
    using namespace image_permission_tests;
    enum class Stop
    {
        None, Cancel, Replace
    };
    uint64_t cursor = 0;
    uint64_t connection = 1;
    unsigned slices = 0;
    const auto pass = [&](bool paired, Stop action)
    {
        const auto epoch = connection;
        unsigned lookups = 0;
        unsigned translations = 0;
        unsigned queued = 0;
        bool cancelled = false;
        CreationSource source(Case::User);
        source.OnRead = [&](NativeReadObservation& read)
        {
            read.SourceEpoch = epoch;
        };
        ImagePermissionObservations::Process target
        {
            100, 0, Creation, 0x40, source, nullptr,
            [&](ProcessAddressContext& context, ProcessResolveObservation& lookup)
            {
                const bool ok = ObserveProcessResolve(100, 0x28, 0, &context, nullptr, nullptr, lookup,
                    epoch, epoch, true, AddressSpaceDescriptor::FromPagingLevels(4),
                    [&](DWORD, void* buffer, DWORD, DWORD, DWORD* returned, DWORD*)
                {
                    *static_cast<KNDBG_PROCESS_RESOLVE_RESPONSE*>(buffer) = {40, 0, 100, 0, Object, 0x1000, 0};
                    *returned = 40;
                    return true;
                });
                if (++lookups == 2)
                {
                    if (action == Stop::Replace)
                    {
                        ++connection;
                    }
                    cancelled = action == Stop::Cancel;
                }
                return ok;
            }
        };
        const auto translate = [&](uint64_t root, uint64_t address, PhysicalTranslationInfo& mapping,
            NativeTranslationObservation& receipt)
        {
            ++translations;
            Check(root == 0x1000 && address >= Base && address < Base + 16384 && address % 4096 == 0,
                "image-series-range");
            auto page = Sample(false, 4096, false, static_cast<uint32_t>((address - Base) / 4096));
            page.Pte = (page.Pte & ~2ull) | (1ull << 63);
            auto response = Walk(page);
            response.Request.SourceEpoch = epoch;
            return ObserveNativeTranslation(root, address, 1, &mapping, nullptr, receipt,
                epoch, connection, true, AddressSpaceDescriptor::FromPagingLevels(4),
                [&](DWORD, void* buffer, DWORD input, DWORD output, DWORD* returned, DWORD*)
            {
                Check(input == sizeof(response.Request) && output == sizeof(response) &&
                    std::memcmp(buffer, &response.Request, sizeof(response.Request)) == 0, "image-series-request");
                *static_cast<WalkReply*>(buffer) = response;
                *returned = output;
                return true;
            }, true);
        };
        const auto declared = [](uint64_t)
        {
            return false;
        };
        const auto queue = [&](uint64_t)
        {
            ++queued;
        };
        const auto stop = [&]() -> const wchar_t*
        {
            if (cancelled)
            {
                return L"cancelled";
            }
            return epoch == connection ? nullptr : L"source_changed";
        };
        ImagePermissionObservations scan(epoch, cursor, true);
        if (paired)
        {
            scan.ScanPaired(Base, 16384, declared, translate, queue, stop, &target);
        }
        else
        {
            scan.Scan(Base, 16384, declared, [&](uint64_t root, uint64_t address, NativeTranslationObservation& receipt)
            {
                PhysicalTranslationInfo mapping{};
                return translate(root, address, mapping, receipt);
            }, queue, stop, &target);
        }
        Check(!queued && translations <= 4 && scan.TranslationCalls == translations &&
            lookups == scan.Checked + 1 && source.Calls == lookups - (action == Stop::None ? 0u : 1u),
            "image-series-calls");
        cursor = scan.Cursor;
        ++slices;
        std::cout << "{\"ns\":null,\"lookups\":" << lookups << ",\"translations\":" << translations
            << ",\"slice\":" << mcpjson::WideToUtf8(scan.Json()) << "}\n";
        return scan.CycleFinished;
    };
    for (unsigned group = 0; group < 32; ++group)
    {
        for (bool paired : {false, true, true, false})
        {
            bool wrapped = false;
            for (unsigned i = 0; i < 3 && !wrapped; ++i)
            {
                wrapped = pass(paired, Stop::None);
            }
            Check(wrapped && !cursor, "image-series-wrap");
        }
    }
    for (const auto action : {Stop::Cancel, Stop::None, Stop::Replace, Stop::None})
    {
        pass(true, action);
    }
    Check(slices == 260 && !cursor && connection == 2 && std::cout.good(), "image-series-finish");
}
