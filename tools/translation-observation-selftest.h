#pragma once

#include "image-permission-selftest.h"

namespace image_permission_tests
{
    using WalkReply = KNDBG_TRANSLATE_OBSERVATION_RESPONSE;
    using WalkRequest = KNDBG_TRANSLATE_OBSERVATION_REQUEST;
    constexpr uint32_t AccessViolation = 0xc0000005u;
    constexpr uint32_t PartialCopy = 0x8000000du;

    inline WalkReply Walk(const Reply& mapping)
    {
        WalkReply r{};
        r.Size = 312;
        r.Version = 1;
        r.DriverAbi = 17;
        r.StatusDomain = 1;
        r.PagingLevels = mapping.PagingLevels;
        r.Request.Query.Size = 48;
        r.Request.Query.Flags = 16;
        r.Request.Query.Length = mapping.RequestedLength;
        r.Request.Query.VirtualAddress = mapping.VirtualAddress;
        r.Request.Query.DirectoryTableBase = (mapping.Flags & 1) ? 0 : mapping.DirectoryTableBase;
        r.Request.Version = 1;
        r.Request.SourceEpoch = 9;
        const uint32_t leaf = mapping.PageSize == 4096 ? 1u : mapping.PageSize == (1ull << 21) ? 2u : 3u;
        for (uint32_t i = mapping.PagingLevels; i >= leaf; --i)
        {
            Check(KnDbgRecordTranslationRead(r, i, true, 0, 8), "walk-record");
        }
        r.Translation = mapping;
        return r;
    }

    inline void WalkFailure(WalkReply& response, uint32_t count, uint32_t status,
        uint32_t lastStatus = 0, uint32_t bytes = 8)
    {
        response.Translation = {};
        response.RawStatus = status;
        response.ReadCount = count;
        if (count)
        {
            response.Reads[count - 1].RawStatus = lastStatus;
            response.Reads[count - 1].Transferred = bytes;
        }
        for (uint32_t i = count; i < KNDBG_TRANSLATE_MAX_ENTRY_READS; ++i)
        {
            response.Reads[i] = {};
        }
    }

    inline bool DeliverWalk(const WalkRequest& expected, const WalkReply& response, uint32_t levels,
        NativeTranslationObservation& receipt, DWORD returnedBytes = 312, DWORD win32 = 0, bool sent = true)
    {
        unsigned calls = 0;
        PhysicalTranslationInfo info{};
        info.PageSize = 73;
        info.PhysicalAddress = 97;
        std::array<unsigned char, sizeof(info)> prior{};
        std::memcpy(prior.data(), &info, sizeof(info));
        const auto& q = expected.Query;
        const bool ok = ObserveNativeTranslation(q.DirectoryTableBase, q.VirtualAddress, q.Length, &info,
            nullptr, receipt, 9, 9, true, AddressSpaceDescriptor::FromPagingLevels(levels),
            [&](DWORD code, void* buffer, DWORD input, DWORD output, DWORD* returned, DWORD* error)
        {
            ++calls;
            Check(code == IOCTL_KNDBG_TRANSLATE_VIRTUAL && input == 48 && output == 312 &&
                !std::memcmp(buffer, &expected, 48) && KnDbgTranslationObservationRequestValid(expected),
                "walk-request");
            std::memcpy(buffer, &response, sizeof(response));
            *returned = returnedBytes;
            *error = win32;
            return sent;
        }, true);
        Check(calls == 1 && receipt.Attempted && receipt.Succeeded == sent &&
            receipt.ObservationRequested && receipt.Accepted == ok && receipt.Epoch == 9 &&
            receipt.Returned == returnedBytes && receipt.Win32 == win32, "walk-once");
        if (ok)
        {
            Check(receipt.WalkStatus == 0u && receipt.ReadCount == receipt.Entries &&
                info.PhysicalAddress == response.Translation.PhysicalAddress &&
                info.PageSize == response.Translation.PageSize, "walk-output");
        }
        else
        {
            Check(!std::memcmp(prior.data(), &info, sizeof(info)) && !receipt.Entries &&
                !receipt.PageSize && !receipt.Translated, "walk-no-output");
        }
        return ok;
    }

    inline void CheckWalkReplies()
    {
        NativeTranslationObservation receipt;
        for (const bool five : {false, true})
        {
            for (const bool current : {false, true})
            {
                for (const auto size : {4096ull, 1ull << 21, 1ull << 30})
                {
                    const auto r = Walk(Sample(five, size, current, 0, 4094));
                    NativeTranslationObservation complete;
                    Check(DeliverWalk(r.Request, r, r.PagingLevels, complete) &&
                        complete.WalkLevels == r.PagingLevels && complete.ReadCount == r.ReadCount, "walk-leaf");
                    for (uint32_t i = 0; i < r.ReadCount; ++i)
                    {
                        const auto& row = complete.Reads[i];
                        Check(row.Level == r.PagingLevels - i && row.CopyAttempted == 1 &&
                            !row.RawStatus && row.Transferred == 8, "walk-entry");
                        auto failed = r;
                        WalkFailure(failed, i + 1, PartialCopy, PartialCopy, 3);
                        Check(!DeliverWalk(r.Request, failed, r.PagingLevels, receipt) &&
                            receipt.WalkStatus == PartialCopy && receipt.ReadCount == i + 1 &&
                            receipt.Reads[i].RawStatus == PartialCopy && receipt.Reads[i].Transferred == 3 &&
                            receipt.Rejection && std::wstring(receipt.Rejection) == L"translation_failed",
                            "walk-retain-failure");
                    }
                }
            }
        }
        const auto good = Walk(Sample(false, 4096, true));
        const auto badRequest = [&](auto edit)
        {
            auto request = good.Request;
            edit(request);
            Check(!KnDbgTranslationObservationRequestValid(request), "walk-request-shape");
        };
        badRequest([](WalkRequest& request)
        {
            request.Query.Size = sizeof(request.Query);
        });
        badRequest([](WalkRequest& request)
        {
            request.Query.Flags = 0;
        });
        badRequest([](WalkRequest& request)
        {
            request.Query.Flags |= KNDBG_TRANSLATE_FLAG_LARGE_PAGE;
        });
        badRequest([](WalkRequest& request)
        {
            request.Query.Length = 0;
        });
        badRequest([](WalkRequest& request)
        {
            request.Query.Length = KNDBG_MAX_TRANSFER_SIZE + 1;
        });
        badRequest([](WalkRequest& request)
        {
            request.Query.Length = 2;
            request.Query.VirtualAddress = UINT64_MAX;
        });
        badRequest([](WalkRequest& request)
        {
            ++request.Query.Reserved;
        });
        badRequest([](WalkRequest& request)
        {
            ++request.Reserved;
        });
        badRequest([](WalkRequest& request)
        {
            ++request.Version;
        });
        badRequest([](WalkRequest& request)
        {
            request.SourceEpoch = 0;
        });
        auto noRoot = good;
        noRoot.Request.Query.DirectoryTableBase = 1;
        WalkFailure(noRoot, 0, 0xc000000du);
        Check(!DeliverWalk(noRoot.Request, noRoot, 4, receipt) && receipt.WalkStatus == 0xc000000du &&
            !receipt.ReadCount, "walk-rejected-root");
        auto bogus = noRoot;
        bogus.RawStatus = AccessViolation;
        Check(!DeliverWalk(noRoot.Request, bogus, 4, receipt) && !receipt.WalkStatus,
            "walk-unrelated-initial-status");
        const auto reject = [&](const WalkReply& r, DWORD bytes = 312, DWORD code = 0, bool sent = true)
        {
            Check(!DeliverWalk(good.Request, r, 4, receipt, bytes, code, sent) &&
                !receipt.WalkStatus && !receipt.ReadCount && !receipt.WalkLevels &&
                (receipt.Rejection || !sent), "walk-malformed");
        };
        for (const DWORD count : {0u, 3u, 4u, 152u, 311u, 313u})
        {
            reject(good, count);
        }
        reject(good, 312, ERROR_ACCESS_DENIED);
        reject(good, 312, ERROR_ACCESS_DENIED, false);
        // Independently corrupt every 32-bit header and request word.
        for (size_t offset = 0; offset < offsetof(WalkReply, Reads); offset += 4)
        {
            auto bad = good;
            reinterpret_cast<unsigned char*>(&bad)[offset] ^= 1;
            reject(bad);
        }
        for (uint32_t i = 0; i < KNDBG_TRANSLATE_MAX_ENTRY_READS; ++i)
        {
            for (size_t offset = 0; offset < sizeof(KNDBG_TRANSLATE_ENTRY_READ); offset += 4)
            {
                auto bad = good;
                reinterpret_cast<unsigned char*>(&bad.Reads[i])[offset] ^= 1;
                reject(bad);
            }
        }
        auto missing = good;
        WalkFailure(missing, 4, AccessViolation);
        Check(!DeliverWalk(good.Request, missing, 4, receipt) && receipt.WalkStatus == AccessViolation &&
            receipt.ReadCount == 4 && receipt.Reads[3].RawStatus == 0, "walk-absent-after-read");
        auto invalid = missing;
        invalid.RawStatus = PartialCopy;
        reject(invalid);
        invalid = missing;
        invalid.Reads[1].RawStatus = AccessViolation;
        reject(invalid);
        invalid = missing;
        invalid.Reads[3].RawStatus = 0x40000001u;
        reject(invalid);
        invalid = missing;
        invalid.Reads[3].CopyAttempted = 2;
        reject(invalid);
        invalid = missing;
        invalid.ReadCount = UINT32_MAX;
        reject(invalid);
        for (size_t offset = 0; offset < sizeof(Reply); ++offset)
        {
            auto bad = missing;
            reinterpret_cast<unsigned char*>(&bad.Translation)[offset] = 1;
            reject(bad);
        }
        auto partial = good;
        WalkFailure(partial, 1, PartialCopy, 0, 7);
        Check(!DeliverWalk(good.Request, partial, 4, receipt) && receipt.WalkStatus == PartialCopy &&
            receipt.Reads[0].RawStatus == 0 && receipt.Reads[0].Transferred == 7, "walk-short-success");
        partial.RawStatus = AccessViolation;
        reject(partial);
        WalkFailure(partial, 1, PartialCopy, PartialCopy, 0);
        partial.Reads[0].CopyAttempted = 0;
        reject(partial);
        partial.Reads[0].RawStatus = partial.RawStatus = 0xc000000du;
        Check(!DeliverWalk(good.Request, partial, 4, receipt) && receipt.WalkStatus == 0xc000000du &&
            !receipt.Reads[0].CopyAttempted, "walk-before-copy");
        auto tooMany = good;
        Check(!KnDbgRecordTranslationRead(tooMany, 1, true, 0, 8) && tooMany.ReadCount == 4,
            "walk-overflow");
        tooMany = {};
        tooMany.PagingLevels = 4;
        Check(!KnDbgRecordTranslationRead(tooMany, 3, true, 0, 8) &&
            !KnDbgRecordTranslationRead(tooMany, 4, true, 0, 9) && !tooMany.ReadCount, "walk-order-and-size");
    }

    enum class WalkCase
    {
        Status, Rejected, NoRead, FiveLarge, FiveHuge
    };

    inline void WalkSlice(WalkCase mode, bool emit)
    {
        const bool five = mode == WalkCase::FiveLarge || mode == WalkCase::FiveHuge;
        const uint32_t levels = five ? 5u : 4u;
        const auto size = mode == WalkCase::FiveLarge ? 1ull << 21 : mode == WalkCase::FiveHuge ? 1ull << 30 : 4096ull;
        const uint64_t base = mode == WalkCase::NoRead ? 0x800000001000ull :
            Sample(five, size, true).VirtualAddress;
        const unsigned pages = five || mode == WalkCase::NoRead ? 1u : 4u;
        unsigned calls = 0;
        unsigned queued = 0;
        ImagePermissionObservations scan(9, 0, false);
        scan.Scan(base, pages * 4096, [](uint64_t)
        {
            return false;
        }, [&](uint64_t root, uint64_t address, NativeTranslationObservation& receipt)
        {
            const auto index = calls++;
            auto response = Walk(Sample(five, size, true, index));
            response.Request.Query.VirtualAddress = address;
            const auto expected = response.Request;
            Check(!root && address == base + 4096ull * index, "walk-range");
            if (mode == WalkCase::NoRead)
            {
                WalkFailure(response, 0, AccessViolation);
            }
            if (mode == WalkCase::Status)
            {
                if (index == 1)
                {
                    WalkFailure(response, levels, AccessViolation);
                }
                else if (index == 2)
                {
                    WalkFailure(response, 2, PartialCopy, PartialCopy, 3);
                }
                else if (index == 3)
                {
                    WalkFailure(response, 1, PartialCopy, 0, 4);
                }
            }
            if (mode == WalkCase::Rejected)
            {
                if (index == 0)
                {
                    ++response.Request.SourceEpoch;
                }
                else if (index == 1)
                {
                    return DeliverWalk(expected, response, levels, receipt, 311);
                }
                else if (index == 2)
                {
                    return DeliverWalk(expected, response, levels, receipt, 0, ERROR_ACCESS_DENIED, false);
                }
                else
                {
                    ++response.Translation.PhysicalAddress;
                }
            }
            return DeliverWalk(expected, response, levels, receipt);
        }, [&](uint64_t address)
        {
            Check(address == base, "walk-candidate-address");
            ++queued;
        }, []() -> const wchar_t*
        {
            return nullptr;
        });
        const unsigned accepted = five || mode == WalkCase::Status ? 1u : 0u;
        Check(calls == pages && queued == accepted && scan.Checked == pages &&
            scan.Failed == pages - accepted && scan.Candidates == accepted, "walk-published-counts");
        const auto json = scan.Json();
        Check(mcpjson::ValidateDocument(json) && json == scan.Json(), "walk-json-stable");
        if (emit)
        {
            std::cout << mcpjson::WideToUtf8(json) << "\n";
        }
    }
}
