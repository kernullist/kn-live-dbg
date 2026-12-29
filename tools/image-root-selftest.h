#pragma once

#include "image-permission-selftest.h"
#include "translation-observation-selftest.h"

namespace image_permission_tests
{
    enum class Change
    {
        None, Root, ObjectOnly, Denied, ShortReply, CancelLookup, NewEpoch,
        PartialRead, NewCreation, ReadEpoch, CancelRead, LateStop, SecondRoot,
        BadStatus, Count
    };

    inline void ExerciseRoot(Change change, bool emit, bool detailed = false)
    {
        const bool stable = change == Change::None;
        const bool second = change == Change::SecondRoot;
        const bool reread = change == Change::PartialRead || change == Change::NewCreation ||
            change == Change::ReadEpoch || change == Change::CancelRead ||
            change == Change::LateStop || change == Change::BadStatus;
        const wchar_t* stopped = nullptr;
        unsigned afterRead = 0;
        unsigned lookups = 0;
        unsigned translations = 0;
        std::vector<uint64_t> queued;
        CreationSource source(Case::User);
        source.OnRead = [&](NativeReadObservation& read)
        {
            if (source.Calls != 2)
            {
                return;
            }
            switch (change)
            {
            case Change::PartialRead:
                read.Transferred = 4;
                read.Bytes.resize(4);
                read.RawStatus = 0x8000000du;
                break;
            case Change::NewCreation:
                read.Bytes.front() ^= 1;
                break;
            case Change::ReadEpoch:
                ++read.SourceEpoch;
                break;
            case Change::CancelRead:
                stopped = L"cancelled";
                break;
            case Change::BadStatus:
                read.RawStatus = 0xc0000005u;
                break;
            default:
                break;
            }
        };
        ImagePermissionObservations::Process process
        {
            100, 0, Creation, 0x40, source, nullptr,
            [&](ProcessAddressContext& context, ProcessResolveObservation& receipt)
            {
                ++lookups;
                const bool recheck = lookups > 1;
                const bool changed = recheck && change == Change::NewEpoch;
                if (changed)
                {
                    stopped = L"source_changed";
                }
                return ObserveProcessResolve(100, 0x28, 0, &context, nullptr, nullptr, receipt,
                    9, changed ? 10 : 9, true, AddressSpaceDescriptor::FromPagingLevels(4),
                    [&](DWORD, void* buffer, DWORD, DWORD, DWORD* returned, DWORD* status)
                {
                    if (recheck && change == Change::Denied)
                    {
                        *status = ERROR_ACCESS_DENIED;
                        return false;
                    }
                    if (recheck && change == Change::CancelLookup)
                    {
                        stopped = L"cancelled";
                    }
                    const bool newRoot = (recheck && change == Change::Root) || (second && lookups == 3);
                    const auto object = recheck && change == Change::ObjectOnly ? Object + 8 : Object;
                    *static_cast<KNDBG_PROCESS_RESOLVE_RESPONSE*>(buffer) =
                    {
                        40, 0, 100, 0, object, newRoot ? 0x2000ull : 0x1000ull, 0
                    };
                    *returned = recheck && change == Change::ShortReply ? 39u : 40u;
                    return true;
                });
            }
        };
        ImagePermissionObservations scan(9, 0, true);
        const auto run = [&]()
        {
            scan.Scan(Base, 5 * 4096, [](uint64_t)
            {
                return false;
            }, [&](uint64_t root, uint64_t address, NativeTranslationObservation& reply)
            {
                Check(root == 0x1000 && address == Base + 4096ull * translations, "bound-root-and-page");
                Responder fake{Sample(false, 4096, false, translations++)};
                if (detailed)
                {
                    const auto response = Walk(fake.Value);
                    return DeliverWalk(response.Request, response, 4, reply);
                }
                return fake.Invoke(root, address, 1, 4, reply);
            }, [&](uint64_t address)
            {
                Check(lookups == queued.size() + 2 && source.Calls == lookups, "queue-only-after-recheck");
                queued.push_back(address);
            }, [&]() -> const wchar_t*
            {
                if (change == Change::LateStop && source.Calls == 2 && ++afterRead == 2)
                {
                    stopped = L"source_changed";
                }
                return stopped;
            }, &process);
        };
        run();
        const auto json = scan.Json();
        run();
        const unsigned used = stable ? 4u : second ? 1u : 0u;
        const unsigned checked = used + (stable ? 0u : 1u);
        Check(lookups == checked + 1 && source.Calls == used + 1 + (reread ? 1u : 0u) &&
            translations == checked && scan.Checked == checked && scan.Visited == checked, "root-work");
        Check(scan.Cursor == 4096ull * used && scan.Candidates == used &&
            scan.Failed == checked - used && queued.size() == used &&
            (scan.Stopped == nullptr) == stable && !scan.CycleFinished, "root-candidate-and-retry");
        Check(mcpjson::ValidateDocument(json) && json == scan.Json(), "root-report-stable");
        if (emit)
        {
            std::cout << mcpjson::WideToUtf8(json) << "\n";
        }
    }
}

inline void ImageRootSelfTest(bool emit)
{
    using image_permission_tests::Change;
    for (unsigned i = 0; i < static_cast<unsigned>(Change::Count); ++i)
    {
        image_permission_tests::ExerciseRoot(static_cast<Change>(i), emit);
    }
}

inline void TranslationObservationSelfTest(bool emit)
{
    using namespace image_permission_tests;
    CheckWalkReplies();
    for (const auto mode : {WalkCase::Status, WalkCase::Rejected, WalkCase::NoRead,
        WalkCase::FiveLarge, WalkCase::FiveHuge})
    {
        WalkSlice(mode, emit);
    }
    ExerciseRoot(Change::None, emit, true);
    ExerciseRoot(Change::Root, emit, true);
}
