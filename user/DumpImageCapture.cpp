#include "DumpImageCapture.h"
#include "ArtifactOutput.h"
#include "DumpImageReceipt.h"
#include "ProcessImageCapture.h"
#include "RuntimeCapabilities.h"

#include <iostream>
#include <stdexcept>

namespace
{
    using namespace dump_image;

    bool SeparateOutput(HANDLE sink, const std::wstring& reference, const std::wstring& dump,
        const std::wstring& directory, bool receipts, std::vector<DistinctArtifactInput>& leases)
    {
        if (receipts && !IsLocalReportOutput(sink, nullptr))
        {
            return false;
        }
        if (GetFileType(sink) != FILE_TYPE_DISK)
        {
            return true;
        }
        return HoldImageCommandOperand(sink, reference, leases) &&
            HoldImageCommandOperand(sink, dump, leases) &&
            HoldImageCommandOperand(sink, directory, leases);
    }

    class ImageSource final : public IObservationSource
    {
    public:
        explicit ImageSource(std::unique_ptr<DumpObservationSource> source)
            : Session(std::move(source), PhysicalBudget)
        {
            Ranges.reserve(ImageRecipeMaxReads);
        }

        const ObservationSourceCapabilities& Capabilities() const override
        {
            return Session.Capabilities();
        }

        // Each slot corresponds to one invocation in the outer virtual read set.
        // A cancellation in the inner admission path can leave the slot empty.
        DumpReadSession Session;
        std::vector<std::optional<DumpRangeObservation>> Ranges;

    protected:
        std::unique_ptr<ObservationReadScope> BeginReadScope(const ObservationReadRequest&,
            const ObservationSourceCapabilities&) override
        {
            if (Ranges.size() >= ImageRecipeMaxReads)
            {
                throw std::length_error("too many image source invocations");
            }
            Ranges.emplace_back();
            return {};
        }

        ObservationReadResult ReadSpans(const ObservationReadRequest& request) override
        {
            const auto& range = Ranges.back().emplace(Session.Read(request));
            return range.Result;
        }
    };

    bool Saved(const ObservationReadSet& set)
    {
        return set.TotalAttempts == set.Reads.size() && !set.UnrecordedAttempts && !set.ReservedSpanSlots &&
            std::all_of(set.Reads.begin(), set.Reads.end(), [](const auto& receipt)
            {
                return receipt.Completed && !receipt.Abandoned;
            });
    }

    bool AccountForRange(const DumpRangeObservation& range, const ObservationReadReceipt& request,
        const ObservationReadSet& physical, size_t& next)
    {
        if (range.Request.Address != request.Request.Address || range.Request.Length != request.Request.Length ||
            range.Request.SourceId != physical.TargetId || range.Result.OperationId != physical.OperationId ||
            range.Result.State != request.Result.State || range.Result.State == ObservationReadState::IdentityChanged ||
            range.Translations.size() != range.PayloadReceipts.size() || range.Translations.size() > 2)
        {
            return false;
        }
        size_t checked = 0;
        const auto consume = [&](uint64_t id, uint64_t address, uint32_t length)
        {
            if (next >= physical.Reads.size() || id != next + 1)
            {
                return false;
            }
            const auto& receipt = physical.Reads[next++];
            if (receipt.Sequence != id || receipt.Result.ReadReceiptId != id ||
                receipt.Result.OperationId != physical.OperationId || receipt.Request.Address != address ||
                receipt.Request.Length != length || receipt.Source.AddressDomain != ObservationAddressDomain::Physical ||
                receipt.Result.State == ObservationReadState::IdentityChanged)
            {
                return false;
            }
            if (receipt.Result.BackendContract == L"win32_dump_file_read")
            {
                if (checked >= range.FileChecks.size())
                {
                    return false;
                }
                const auto& file = range.FileChecks[checked++];
                return file.PhysicalReceipt == id && file.BeforeMatched && file.AfterMatched == true;
            }
            return !receipt.SourceInvoked || receipt.Result.CancellationObserved;
        };
        uint64_t expected = request.Request.Address;
        uint32_t remaining = request.Request.Length;
        for (size_t i = 0; i < range.Translations.size(); ++i)
        {
            const auto& walk = range.Translations[i];
            const auto& payload = range.PayloadReceipts[i];
            const uint32_t bytes = (std::min)(remaining, static_cast<uint32_t>(4096 - expected % 4096));
            if (!bytes || walk.VirtualAddress != expected || walk.RequestedBytes != bytes ||
                walk.Root.TargetId != physical.TargetId || walk.Root.AddressSpaceId != physical.AddressSpaceId ||
                walk.HasMapping != payload.has_value() || walk.HasMapping != (walk.State == ObservationReadState::Complete))
            {
                return false;
            }
            for (const auto& entry : walk.Entries)
            {
                if (!consume(entry.Read.ReadReceiptId, entry.Address, 8))
                {
                    return false;
                }
            }
            if (payload && !consume(*payload, walk.PhysicalAddress, bytes))
            {
                return false;
            }
            remaining -= bytes;
            expected += bytes;
        }
        return checked == range.FileChecks.size() && (!remaining || request.Result.CancellationObserved ||
            request.Result.OperationDeadlineExceeded);
    }

    bool ConfirmLinks(const ImageSource& source, const ObservationReadSet& logical, const ObservationReadSet& physical)
    {
        if (!Saved(logical) || !Saved(physical) || logical.DeadlineExceeded || physical.DeadlineExceeded ||
            logical.TargetId != source.Capabilities().SourceId || logical.TargetId != physical.TargetId ||
            logical.AddressSpaceId != physical.AddressSpaceId)
        {
            return false;
        }
        size_t invocation = 0;
        size_t next = 0;
        for (const auto& receipt : logical.Reads)
        {
            if (!receipt.SourceInvoked)
            {
                continue;
            }
            if (invocation >= source.Ranges.size())
            {
                return false;
            }
            const auto& range = source.Ranges[invocation++];
            if (range ? !AccountForRange(*range, receipt, physical, next) : !receipt.Result.CancellationObserved)
            {
                return false;
            }
        }
        return invocation == source.Ranges.size() && next == physical.Reads.size();
    }

    std::wstring RangesJson(const ImageSource& source, const ObservationReadSet& logical)
    {
        std::wstring json = L"[";
        size_t invocation = 0;
        for (const auto& receipt : logical.Reads)
        {
            if (&receipt != &logical.Reads.front())
            {
                json += L",";
            }
            const auto* slot = receipt.SourceInvoked && invocation < source.Ranges.size() ?
                &source.Ranges[invocation++] : nullptr;
            json += RangeJson(receipt.Sequence, slot && *slot ? &**slot : nullptr);
        }
        return json + L"]";
    }

    struct Report final : Receipt
    {
        std::unique_ptr<ImageSource> Source;
        std::shared_ptr<const ObservationReadOperation> Operation;

        bool Confirm(const ObservationReadSet& reads)
        {
            Virtual = reads;
            uint32_t status = ERROR_SUCCESS;
            FinalIdentity = Source->Session.RevalidateFileIdentity(status);
            if (FinalIdentity)
            {
                IdentityStatus = status;
            }
            Physical = Source->Session.Snapshot();
            Confirmed = FinalIdentity == true && Opening.RecordingComplete && Opening.SourceId == reads.TargetId &&
                ConfirmLinks(*Source, reads, *Physical);
            return *Confirmed;
        }

        void Capture(const std::wstring& reference, const std::wstring& dump, uint64_t base, uint32_t rva,
            uint32_t length, const std::wstring& directory, const std::atomic<bool>* cancellation)
        {
            auto file = OpenDumpObservationSource(dump, &Error, &Opening);
            if (!file)
            {
                return;
            }
            Source = std::make_unique<ImageSource>(std::move(file));
            ImageRecipeCaptureOptions options;
            options.TargetId = Source->Capabilities().SourceId;
            options.AddressSpaceId = options.TargetId + L":virtual";
            options.PublishedRecipeSha256 = &RecipeDigest;
            options.RetainedOperation = &Operation;
            options.ConfirmReadSet = [&](const ObservationReadSet& reads)
            {
                return Confirm(reads);
            };
            Published = CaptureObservedImageRecipe(reference, *Source, base, rva, length, directory, options,
                &Recipe, &Error, cancellation);
        }

        std::wstring LegacyJson() const
        {
            return L"{\"schema\":\"kn.image_capture.v1\",\"status\":" + mcpjson::Quote(Published ? L"recorded" : L"failed") +
                L",\"reference_sha256\":" + mcpjson::Quote(Recipe.ReferenceSha256) + L",\"source_id\":" +
                mcpjson::Quote(Recipe.SourceId) + L",\"consistency\":" + mcpjson::Quote(Recipe.SourceConsistency) +
                L",\"policy\":" + mcpjson::Quote(Recipe.Policy) + L",\"original_claim_recorded\":" + Boolean(Published) +
                L",\"collector_authenticated\":false,\"execution_observed\":false,\"error\":" + mcpjson::Quote(Error) +
                L",\"result\":" + (Published ? Recipe.RecordedResult : L"null") + L"}";
        }

        std::wstring Json(uint64_t base, uint32_t rva, uint32_t length)
        {
            // Keep an exception or failed publication distinct from a scan
            // that never started. Do not issue substitute reads on failure.
            if (Operation && !Virtual)
            {
                Virtual = Operation->Snapshot();
            }
            if (Source && !Physical)
            {
                Physical = Source->Session.Snapshot();
            }
            return Encode(base, rva, length, Source && Virtual ? RangesJson(*Source, *Virtual) : L"null");
        }
    };
}

int RunDumpImageCaptureCommand(const std::wstring& reference, const std::wstring& dump,
    uint64_t base, uint32_t rva, uint32_t length, const std::wstring& caseDirectory,
    const std::atomic<bool>* cancellation, bool receipts, bool directJsonOutput)
{
    const auto sink = GetStdHandle(STD_OUTPUT_HANDLE);
    try
    {
        std::vector<DistinctArtifactInput> leases;
        if (!SeparateOutput(sink, reference, dump, caseDirectory, receipts, leases))
        {
            return 2;
        }
        Report report;
        try
        {
            if (receipts)
            {
                report.Capture(reference, dump, base, rva, length, caseDirectory, cancellation);
            }
            else
            {
                auto source = OpenDumpObservationSource(dump, &report.Error);
                report.Published = source && CaptureImageRecipe(reference, *source, base, rva,
                    length, caseDirectory, &report.Recipe, &report.Error, cancellation);
            }
        }
        catch (const std::exception&)
        {
            report.Error = L"image capture could not materialize bounded artifacts";
        }
        const auto json = receipts ? report.Json(base, rva, length) : report.LegacyJson();
        if (!SeparateOutput(sink, reference, dump, caseDirectory, receipts, leases))
        {
            return 2;
        }
        if (directJsonOutput)
        {
            if (!WriteCapabilityJson(json))
            {
                return 3;
            }
        }
        else
        {
            std::wcout << json << L"\n";
            std::wcout.flush();
            if (!std::wcout.good())
            {
                return 3;
            }
        }
        return report.Published && !report.Interrupted() ? 0 : 1;
    }
    catch (const std::exception&)
    {
        return 3;
    }
}
