#include "DumpImageReplay.h"
#include "ContentHash.h"
#include "DumpImageOpening.h"
#include "DumpImageReceipt.h"
#include "ImageClaimPublication.h"
#include "ObservationReadSetParser.h"
#include "ReferenceArtifact.h"
#include "SymbolArtifactCache.h"

#include <algorithm>
#include <filesystem>

namespace
{
    using namespace dump_image;
    using State = ObservationReadState;
    using Row = ObservationReadReceipt;

    bool SameResult(const Row& row, ObservationReadResult expected)
    {
        const auto& actual = row.Result;
        expected.SourceId = row.Source.SourceId;
        expected.Consistency = row.Source.Consistency;
        expected.OperationId = actual.OperationId;
        expected.ReadReceiptId = row.Sequence;
        expected.StartedTick = actual.StartedTick;
        expected.EndedTick = actual.EndedTick;
        // Cancellation can also arrive immediately after the underlying read.
        expected.CancellationObserved = actual.CancellationObserved;
        if (!expected.Spans.empty())
        {
            expected.State = expected.Spans.front().State;
            for (const auto& span : expected.Spans)
            {
                if (span.State != expected.State)
                {
                    expected.State = State::Partial;
                    break;
                }
            }
        }
        return ObservationReadJson(row.Source, row.Request, actual) ==
            ObservationReadJson(row.Source, row.Request, expected);
    }

    bool SameBudget(const ObservationOperationBudget& a, const ObservationOperationBudget& b)
    {
        return a.MaximumBytes == b.MaximumBytes && a.MaximumReceipts == b.MaximumReceipts &&
            a.MaximumSourceCalls == b.MaximumSourceCalls && a.MaximumStoredSpans == b.MaximumStoredSpans &&
            a.MaximumElapsedMs == b.MaximumElapsedMs;
    }

    // The two clocks below are both collector_steady_clock_ms. Opening
    // records use GetTickCount64 and are ordered only within that domain.
    bool Ledger(const ObservationReadSet& set, const ObservationSourceCapabilities& caps,
        const std::wstring& source, const ObservationOperationBudget& limits)
    {
        const bool physical = caps.AddressDomain == ObservationAddressDomain::Physical;
        if (!SameBudget(set.Budget, limits) || set.Reads.size() > limits.MaximumReceipts ||
            set.TotalAttempts != set.Reads.size() || set.UnrecordedAttempts || set.ReservedSpanSlots ||
            set.TargetId != source || set.AddressSpaceId != source + L":virtual" ||
            set.StartedTick > set.SnapshotTick || set.SnapshotTick - set.StartedTick >= limits.MaximumElapsedMs ||
            set.DeadlineExceeded)
        {
            return false;
        }
        uint64_t index = 0, requested = 0, charged = 0, calls = 0, spans = 0, tick = set.StartedTick;
        bool cancelled = false;
        for (const auto& row : set.Reads)
        {
            const auto& q = row.Request;
            const auto& r = row.Result;
            ++index;
            if (row.Sequence != index || !row.Completed || row.Abandoned || row.DeadlineExceeded ||
                row.FallbackPermitted || q.FallbackFromReceipt || q.AllowFallback || !q.FallbackReason.empty() ||
                q.AllowResidencyChanges || !SameObservationSourceContract(caps, row.Source) ||
                q.SourceId != caps.SourceId || !q.Length || q.Length > 4096 ||
                q.Length > limits.MaximumBytes - requested ||
                q.ByteBudget != (physical ? q.Length : limits.MaximumBytes - requested) ||
                r.OperationId != set.OperationId || r.ReadReceiptId != index ||
                r.StartedTick < tick || r.EndedTick < r.StartedTick || r.EndedTick > set.SnapshotTick ||
                r.Spans.size() > q.Length || r.OperationDeadlineExceeded ||
                (cancelled && (row.SourceInvoked || r.State != State::Cancelled)))
            {
                return false;
            }
            const bool supported = ObservationRangeSupported(caps, q.Address, q.Length);
            if (row.SourceInvoked)
            {
                if (!supported || row.AdmissionReason != L"delegated_to_source" ||
                    q.Length > limits.MaximumStoredSpans - spans)
                {
                    return false;
                }
                ++calls;
                charged += q.Length;
            }
            else
            {
                ObservationReadResult denied;
                denied.State = r.CancellationObserved ? State::Cancelled : State::Unsupported;
                if ((supported && !r.CancellationObserved) || row.AdmissionReason != L"source_admission" ||
                    !SameResult(row, denied))
                {
                    return false;
                }
            }
            cancelled = cancelled || r.CancellationObserved;
            spans += r.Spans.size();
            requested += q.Length;
            tick = r.EndedTick;
        }
        return set.ChargedBytes == charged && set.ChargedSourceCalls == calls && set.StoredSpans == spans &&
            calls <= limits.MaximumSourceCalls && set.Cancelled == (!physical && cancelled);
    }

    bool FileRead(const std::wstring& encoded, const Row& row, DumpFileReadChecks& file, FileLayout& layout)
    {
        Object object;
        const auto& q = row.Request;
        const auto& read = row.Result;
        file.PhysicalReceipt = row.Sequence;
        file.BeforeMatched = true;
        file.AfterMatched = true;
        file.AfterStatus = 0;
        if (!object.Parse(encoded) || !OptionalNumber(object, L"file_offset", file.FileOffset, true) ||
            !OptionalNumber(object, L"seek_win32_status", file.SeekStatus) ||
            !OptionalNumber(object, L"read_win32_status", file.ReadStatus) ||
            !layout.Accept(q.Address, q.Length, file.FileOffset))
        {
            return false;
        }
        ObservationReadResult expected;
        expected.BackendContract = L"win32_dump_file_read";
        expected.IdentityRevalidated = true;
        expected.BackendCopyAttemptKnown = true;
        if (!file.FileOffset)
        {
            expected.Spans.push_back({q.Address, q.Length, State::NotCaptured, {}});
            return !file.SeekStatus && !file.ReadStatus && SameResult(row, expected);
        }
        expected.NativeStatusDomain = L"win32";
        if (!file.SeekStatus)
        {
            return false;
        }
        if (*file.SeekStatus)
        {
            expected.NativeStatus = *file.SeekStatus;
            expected.Spans.push_back({q.Address, q.Length, State::Failed, {}});
            return !file.ReadStatus && SameResult(row, expected);
        }
        if (!file.ReadStatus || !read.TransferredBytesKnown || read.TransferredBytes > q.Length)
        {
            return false;
        }
        const auto copied = read.TransferredBytes;
        expected.BackendCopyAttempted = true;
        expected.NativeStatus = *file.ReadStatus;
        expected.TransferredBytesKnown = true;
        expected.TransferredBytes = copied;
        if (*file.ReadStatus && copied == q.Length)
        {
            expected.ValidationReason = L"failed_dump_read_with_full_count";
            expected.Spans.push_back({q.Address, q.Length, State::Failed, {}});
        }
        else
        {
            if (copied)
            {
                if (read.Spans.empty() || read.Spans.front().Bytes.size() != copied)
                {
                    return false;
                }
                expected.Spans.push_back({q.Address, copied, State::Complete, read.Spans.front().Bytes});
            }
            if (copied < q.Length)
            {
                expected.Spans.push_back({q.Address + copied, q.Length - copied, State::Failed, {}});
            }
        }
        return SameResult(row, expected);
    }

    // This cursor has no file, device or fallback reader. Only the next
    // original receipt may satisfy the request. A mismatch poisons the replay.
    class Cursor final
    {
    public:
        Cursor(const ObservationReadSet& saved, const ObservationSourceCapabilities& caps, FileLayout& layout)
            : Saved(saved), Caps(caps), Layout(layout)
        {
        }

        const ObservationSourceCapabilities& Capabilities() const
        {
            return Caps;
        }

        bool MatchesTarget(const std::wstring& target, const std::wstring& space) const
        {
            return target == Saved.TargetId && space == Saved.AddressSpaceId;
        }

        bool Begin(const Object& group, const Row& row, DumpRangeObservation& range)
        {
            Owner = &row;
            Output = &range;
            Files.clear();
            std::wstring encoded;
            Object links;
            return group.Raw(L"physical_links", &encoded) && links.Parse(encoded) &&
                links.Rows(L"file_checks", 22, &Files);
        }

        void StopBetweenEntries(std::optional<size_t> count)
        {
            StopAt.reset();
            if (count)
            {
                StopAt = Next + *count;
            }
            Interrupted.store(StopAt == Next);
        }

        ObservationReadResult Read(const ObservationReadRequest& request)
        {
            if (Good && Next < Saved.Reads.size())
            {
                const auto& row = Saved.Reads[Next++];
                if (row.Request.Address == request.Address && row.Request.Length == request.Length &&
                    row.Request.SourceId == request.SourceId && row.Result.StartedTick >= Owner->Result.StartedTick &&
                    row.Result.EndedTick <= Owner->Result.EndedTick && Accept(row))
                {
                    Interrupted.store(StopAt == Next);
                    return row.Result;
                }
            }
            Good = false;
            return {};
        }

        bool Complete() const
        {
            return Good && Output->FileChecks.size() == Files.size();
        }

        bool Exhausted() const
        {
            return Good && Next == Saved.Reads.size();
        }

        std::atomic<bool> Interrupted{false};
        size_t Walks = 0;
        size_t FileCalls = 0;

    private:
        bool Accept(const Row& row)
        {
            if (!row.SourceInvoked)
            {
                return row.Result.CancellationObserved;
            }
            if (row.Result.BackendContract.empty())
            {
                ObservationReadResult denied;
                denied.State = State::Cancelled;
                return row.Result.CancellationObserved && SameResult(row, denied);
            }
            const size_t file = Output->FileChecks.size();
            if (file == Files.size() || !FileRead(Files[file], row, Output->FileChecks.emplace_back(), Layout))
            {
                return false;
            }
            ++FileCalls;
            return true;
        }

        const ObservationReadSet& Saved;
        const ObservationSourceCapabilities& Caps;
        FileLayout& Layout;
        const Row* Owner = nullptr;
        DumpRangeObservation* Output = nullptr;
        std::vector<std::wstring> Files;
        size_t Next = 0;
        std::optional<size_t> StopAt;
        bool Good = true;
    };

    bool Page(Cursor& cursor, TranslationRootIdentity& root, const std::wstring& raw,
        DumpRangeObservation& range, uint32_t& remaining)
    {
        Object object, saved;
        std::wstring encoded;
        uint64_t value = 0;
        if (!remaining || !object.Parse(raw) || !object.Raw(L"root", &encoded) || !saved.Parse(encoded) ||
            !Decimal(saved.String(L"value"), value) || value >= (1ull << 52) || value < 4096 ||
            (root.Root && root.Root != value))
        {
            return false;
        }
        root.Root = value;
        std::optional<size_t> stop;
        if (object.String(L"reason") == L"translation_cancelled")
        {
            std::vector<std::wstring> entries;
            if (!object.Rows(L"entries", 10, &entries))
            {
                return false;
            }
            stop = entries.size();
        }
        cursor.StopBetweenEntries(stop);
        const auto& q = range.Request;
        const auto address = q.Address + (q.Length - remaining);
        const auto count = (std::min)(remaining, 4096u - static_cast<uint32_t>(address % 4096));
        auto& walk = range.Translations.emplace_back(EvaluateRecordedTranslation(cursor, root, [&]()
        {
            return root;
        }, address, count, &cursor.Interrupted));
        if (TranslationReceiptJson(walk) != raw)
        {
            return false;
        }
        ++cursor.Walks;
        auto& payload = range.PayloadReceipts.emplace_back();
        auto& result = range.Result;
        bool cancelled = walk.State == State::Cancelled;
        if (walk.HasMapping)
        {
            ObservationReadRequest data;
            data.SourceId = root.SourceId;
            data.Address = walk.PhysicalAddress;
            data.Length = count;
            data.ByteBudget = count;
            auto read = cursor.Read(data);
            if (!read.ReadReceiptId)
            {
                return false;
            }
            payload = read.ReadReceiptId;
            cancelled = read.CancellationObserved;
            if (!cancelled)
            {
                for (auto& span : read.Spans)
                {
                    span.Address = address + (span.Address - data.Address);
                    result.Spans.push_back(std::move(span));
                }
            }
        }
        else if (!cancelled)
        {
            result.Spans.push_back({address, count, walk.State, {}});
        }
        if (cancelled)
        {
            result.CancellationObserved = true;
            result.Spans.push_back({address, remaining, State::Cancelled, {}});
            remaining = 0;
        }
        else
        {
            remaining -= count;
        }
        return true;
    }

    bool Range(Cursor& cursor, TranslationRootIdentity& root, const Row& row, const std::wstring& raw)
    {
        if (raw == RangeJson(row.Sequence, nullptr))
        {
            if (!row.SourceInvoked)
            {
                return true;
            }
            ObservationReadResult stopped;
            stopped.State = State::Cancelled;
            return row.Result.CancellationObserved && SameResult(row, stopped);
        }
        Object group;
        DumpRangeObservation range;
        range.Request = row.Request;
        std::vector<std::wstring> translations;
        if (!row.SourceInvoked || !group.Parse(raw) || !group.Rows(L"translations", 2, &translations) ||
            !cursor.Begin(group, row, range))
        {
            return false;
        }
        uint32_t remaining = range.Request.Length;
        if (translations.empty())
        {
            range.Result.CancellationObserved = true;
            range.Result.State = State::Cancelled;
            remaining = 0;
        }
        for (const auto& walk : translations)
        {
            if (!Page(cursor, root, walk, range, remaining))
            {
                return false;
            }
        }
        return !remaining && cursor.Complete() && (!range.Result.CancellationObserved || row.Result.CancellationObserved) &&
            SameResult(row, range.Result) && RangeJson(row.Sequence, &range) == raw;
    }

    bool Ids(const ImageVerificationRecipe& image, const ObservationReadSet& physical)
    {
        const auto id = [](std::wstring_view text)
        {
            uint64_t number = 0;
            return Decimal(text, number) && number;
        };
        const std::wstring_view source = image.SourceId;
        constexpr std::wstring_view prefix = L"dump_handle:";
        const auto first = source.find(L':', prefix.size());
        if (source.substr(0, prefix.size()) != prefix || first == source.npos)
        {
            return false;
        }
        const auto second = source.find(L':', first + 1);
        uint32_t pid = 0;
        if (second == source.npos || !Decimal(source.substr(prefix.size(), first - prefix.size()), pid) || !pid ||
            !id(source.substr(first + 1, second - first - 1)) || !id(source.substr(second + 1)))
        {
            return false;
        }
        const auto imagePrefix = L"image:" + std::to_wstring(pid) + L":" + std::to_wstring(image.CapturedFileTime) + L":";
        const std::wstring_view imageId = image.ReadSet.OperationId;
        const std::wstring_view physicalId = physical.OperationId;
        constexpr std::wstring_view physicalPrefix = L"dump_read:";
        return imageId.substr(0, imagePrefix.size()) == imagePrefix && id(imageId.substr(imagePrefix.size())) &&
            physicalId.substr(0, physicalPrefix.size()) == physicalPrefix && id(physicalId.substr(physicalPrefix.size()));
    }

    struct Replayed
    {
        size_t Walks = 0;
        size_t FileChecks = 0;
        size_t OpeningDigests = 0;
        size_t CheckedDigests = 0;
    };

    // A digest covers the original complete prefix of a single file call.
    // Never compose a new version from portions of different attempts.
    bool CheckOpeningDigests(const DumpInitializationObservation& opening, const ObservationReadSet& physical,
        Replayed& result)
    {
        for (const auto& read : opening.Reads)
        {
            if (!read.PhysicalAddress || !read.DigestBytes)
            {
                continue;
            }
            ++result.OpeningDigests;
            std::vector<uint8_t> matched;
            for (const auto& row : physical.Reads)
            {
                for (const auto& span : row.Result.Spans)
                {
                    if (span.State != State::Complete || span.Address > *read.PhysicalAddress)
                    {
                        continue;
                    }
                    const uint64_t offset = *read.PhysicalAddress - span.Address;
                    if (offset > span.Bytes.size() || read.DigestBytes > span.Bytes.size() - offset)
                    {
                        continue;
                    }
                    const auto begin = span.Bytes.data() + offset;
                    if (matched.empty())
                    {
                        matched.assign(begin, begin + read.DigestBytes);
                        if (ContentHash::Bytes(matched) != read.Sha256)
                        {
                            return false;
                        }
                        ++result.CheckedDigests;
                    }
                    else if (!std::equal(matched.begin(), matched.end(), begin))
                    {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    const wchar_t* Verify(const Object& doc, const std::wstring& content, Receipt& report, Replayed& result)
    {
        const auto& recipe = report.Recipe;
        const auto& source = recipe.SourceId;
        const uint32_t levels = recipe.VirtualAddressBits == 57 ? 5 : 4;
        const auto& logical = recipe.ReadSet;
        std::wstring raw;
        FileLayout layout;
        if (!doc.Raw(L"initialization", &raw) || !ParseDumpOpening(raw, source, levels, report.Opening, layout))
        {
            return L"initialization_invalid";
        }
        auto& physical = report.Physical.emplace();
        ObservationSourceCapabilities va;
        va.SourceId = source;
        va.Consistency = L"offline_dump";
        va.AddressSpace = AddressSpaceDescriptor::FromPagingLevels(levels);
        ObservationSourceCapabilities pa;
        pa.SourceId = source + L":physical";
        pa.Consistency = va.Consistency;
        pa.AddressDomain = ObservationAddressDomain::Physical;
        pa.AddressSpace.PhysicalAddressBits = 52;
        if (!doc.Raw(L"physical_read_set", &raw) ||
            !ParsePhysicalObservationReadSet(raw, MaxPhysicalCalls, &physical, MaxReportCharacters) ||
            !Ids(recipe, physical) || !Ledger(physical, pa, source, PhysicalBudget) ||
            !Ledger(logical, va, source, ImageRecipeCaptureOptions{}.Budget) ||
            logical.StartedTick < physical.StartedTick || logical.SnapshotTick > physical.SnapshotTick)
        {
            return L"read_set_invalid";
        }
        std::vector<std::wstring> ranges;
        if (!doc.Rows(L"ranges", ImageRecipeMaxReads, &ranges) || ranges.size() != logical.Reads.size())
        {
            return L"range_count_mismatch";
        }
        TranslationRootIdentity root;
        root.SourceId = pa.SourceId;
        root.TargetId = source;
        root.AddressSpaceId = logical.AddressSpaceId;
        root.RootId = source + L":root";
        root.Binding = L"dump_header_and_open_handle";
        root.Space = va.AddressSpace;
        root.Epoch = 1;
        Cursor cursor(physical, pa, layout);
        std::wstring groups = L"[";
        for (size_t i = 0; i < ranges.size(); ++i)
        {
            if (!Range(cursor, root, logical.Reads[i], ranges[i]))
            {
                return L"range_mismatch";
            }
            if (i)
            {
                groups += L",";
            }
            groups += ranges[i];
        }
        if (!cursor.Exhausted() || (root.Root && layout.RootFrame && root.Root / 4096 != *layout.RootFrame))
        {
            return L"physical_coverage_mismatch";
        }
        if (!CheckOpeningDigests(report.Opening, physical, result))
        {
            return L"opening_content_conflict";
        }
        report.Published = true;
        report.Virtual = logical;
        report.Confirmed = true;
        report.FinalIdentity = true;
        report.IdentityStatus = 0;
        if (report.Encode(recipe.ImageBase, recipe.Rva, recipe.Length, groups + L"]") != content)
        {
            return L"report_mismatch";
        }
        result.Walks = cursor.Walks;
        result.FileChecks = cursor.FileCalls;
        return nullptr;
    }
}

bool ReplayDumpImageSource(const std::wstring& reportPath, const std::wstring& reportSha256,
    const std::wstring& caseDirectory, std::wstring& output)
{
    using namespace dump_image;
    using mcpjson::Quote;
    std::wstring pin = L"null";
    const auto finish = [&](const wchar_t* status, const std::wstring& details = L"")
    {
        output = L"{\"schema\":\"kn.dump_image_replay.v1\",\"status\":" + Quote(status) +
            L",\"report_sha256\":" + pin + L",\"collector_authenticated\":false,\"execution_observed\":false"
            L",\"mapping_lifetime_bound\":false,\"original_dump_opened\":false,\"header_reparsed\":false"
            L",\"file_offsets_recomputed_from_header\":false" + details + L"}";
        return !details.empty();
    };
    namespace fs = std::filesystem;
    fs::path path, directory;
    symbol_artifacts::Directories parents, caseLease;
    ReferenceArtifact reportFile, claim, reference;
    if (!symbol_artifacts::LocalRoot(reportPath, &path) || !parents.Pin(path.parent_path(), false) ||
        !reportFile.Open(path.wstring(), nullptr, MaxReportCharacters + 2))
    {
        return finish(L"report_unavailable");
    }
    if (!Digest(reportSha256) || reportFile.Sha256() != reportSha256)
    {
        return finish(L"report_digest_mismatch");
    }
    pin = Quote(reportSha256);
    const auto& bytes = reportFile.Bytes();
    // Hash all bytes before accepting an optional terminal newline.
    auto content = mcpjson::Utf8ToWide(std::string(bytes.begin(), bytes.end()));
    if (content.empty() || content.find(L'\0') != std::wstring::npos)
    {
        return finish(L"report_invalid");
    }
    if (!content.empty() && content.back() == L'\n')
    {
        content.pop_back();
        if (!content.empty() && content.back() == L'\r')
        {
            content.pop_back();
        }
    }
    Object doc;
    if (content.size() > MaxReportCharacters || !doc.Parse(content) ||
        doc.String(L"schema") != L"kn.dump_image_capture.v1")
    {
        return finish(L"report_invalid");
    }
    const auto status = doc.String(L"status");
    if (status != L"recorded" && status != L"interrupted")
    {
        return finish(L"capture_not_published");
    }
    const auto digest = doc.String(L"reference_sha256");
    if (!Digest(digest) || !Digest(doc.String(L"recipe_sha256")))
    {
        return finish(L"report_invalid");
    }
    if (!symbol_artifacts::LocalRoot(caseDirectory, &directory) || !caseLease.Pin(directory, false) ||
        !claim.Open((directory / L"recipe.knverify").wstring(), nullptr, ImageClaimPublicationMaxBytes) ||
        !reference.Open((directory / (digest + L".knblob")).wstring(), nullptr) || reference.Sha256() != digest)
    {
        return finish(L"image_case_unavailable");
    }
    DirectImageReplayEvidence evidence;
    const auto replay = ReplayImageRecipe((directory / L"").wstring(), false, nullptr, &evidence);
    if (replay.Status != L"replayed" || replay.OriginalClaimStatus != L"reproduced")
    {
        return finish(L"image_case_unavailable");
    }
    Receipt report;
    report.Recipe = std::move(evidence.Recipe);
    report.RecipeDigest = replay.RecipeSha256;
    if (report.Recipe.FormatVersion != 2 || report.Recipe.SourceConsistency != L"offline_dump" ||
        report.Recipe.ReferenceSha256 != digest || report.RecipeDigest != doc.String(L"recipe_sha256") ||
        replay.CaptureInterrupted != (status == L"interrupted"))
    {
        return finish(L"image_case_mismatch");
    }
    Replayed result;
    if (const auto issue = Verify(doc, content, report, result))
    {
        return finish(issue);
    }
    if (!reportFile.Unchanged() || !claim.Unchanged() || !reference.Unchanged())
    {
        return finish(L"input_changed");
    }
    return finish(L"replayed", L",\"capture_status\":" + Quote(status) +
        L",\"reference_sha256\":" + Quote(digest) + L",\"initialization_decision\":" + Quote(report.Opening.Decision) +
        L",\"selected_levels\":" + std::to_wstring(*report.Opening.SelectedLevels) +
        L",\"virtual_attempts\":" + Number(report.Virtual->TotalAttempts) +
        L",\"physical_attempts\":" + Number(report.Physical->TotalAttempts) +
        L",\"opening_physical_digests\":" + Number(result.OpeningDigests) +
        L",\"opening_digests_checked_against_reads\":" + Number(result.CheckedDigests) +
        L",\"recomputed_translations\":" + Number(result.Walks) + L",\"file_checks\":" + Number(result.FileChecks) +
        L",\"image_replay\":" + ImageRecipeReplayJson(replay, true));
}
