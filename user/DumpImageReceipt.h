#pragma once

#include "DumpReadObservationJson.h"
#include "ImageVerificationRecipe.h"
#include <stdexcept>

namespace dump_image
{
    // Each admitted image range can cross one 4 KiB boundary. Each part
    // needs at most five entries, five rechecks and one payload.
    inline constexpr uint32_t MaxPages = 2 * ImageRecipeMaxReads;
    inline constexpr uint32_t MaxPhysicalCalls = MaxPages * 11;
    inline constexpr uint64_t MaxPhysicalBytes = ImageRecipeReadBudget + MaxPages * 10 * sizeof(uint64_t);
    inline constexpr size_t MaxReportCharacters = 16 * 1024 * 1024;

    inline const wchar_t* Boolean(bool value)
    {
        return value ? L"true" : L"false";
    }

    inline std::wstring Number(uint64_t value)
    {
        return mcpjson::Quote(std::to_wstring(value));
    }

    inline constexpr ObservationOperationBudget PhysicalBudget{MaxPhysicalBytes, MaxPhysicalCalls, MaxPhysicalCalls, 65536, 5000};

    inline std::wstring RangeJson(uint64_t sequence, const DumpRangeObservation* range)
    {
        std::wstring json = L"{\"virtual_receipt\":" + Number(sequence);
        if (!range)
        {
            return json + L",\"physical_links\":null,\"translations\":null}";
        }
        json += L",\"physical_links\":" + DumpPhysicalLinksJson(*range) + L",\"translations\":[";
        for (const auto& translation : range->Translations)
        {
            if (&translation != &range->Translations.front())
            {
                json += L",";
            }
            json += TranslationReceiptJson(translation);
        }
        return json + L"]}";
    }

    struct Receipt
    {
        DumpInitializationObservation Opening;
        std::optional<ObservationReadSet> Virtual;
        std::optional<ObservationReadSet> Physical;
        std::optional<bool> FinalIdentity;
        std::optional<uint32_t> IdentityStatus;
        std::optional<bool> Confirmed;
        ImageVerificationRecipe Recipe;
        std::wstring RecipeDigest;
        std::wstring Error;
        bool Published = false;

        bool Interrupted() const
        {
            return Published && Recipe.ReadSet.Cancelled;
        }

        std::wstring Encode(uint64_t base, uint32_t rva, uint32_t length, const std::wstring& ranges) const
        {
            const auto status = !Published ? L"failed" : Interrupted() ? L"interrupted" : L"recorded";
            std::wstring json = L"{\"schema\":\"kn.dump_image_capture.v1\",\"status\":" + mcpjson::Quote(status) +
                L",\"collector_authenticated\":false,\"execution_observed\":false,\"mapping_lifetime_bound\":false" +
                L",\"image_base\":" + Number(base) + L",\"rva\":" + Number(rva) + L",\"length\":" + Number(length) +
                L",\"source_id\":" + (Opening.SourceId.empty() ? L"null" : mcpjson::Quote(Opening.SourceId)) +
                L",\"recipe_sha256\":" + (Published ? mcpjson::Quote(RecipeDigest) : L"null") +
                L",\"reference_sha256\":" + (Published ? mcpjson::Quote(Recipe.ReferenceSha256) : L"null") +
                L",\"original_claim_recorded\":" + Boolean(Published) +
                L",\"read_set_confirmed\":" + (Confirmed ? Boolean(*Confirmed) : L"null") +
                L",\"final_identity_matched\":" + (FinalIdentity ? Boolean(*FinalIdentity) : L"null") +
                L",\"final_identity_win32_status\":" + (IdentityStatus ? std::to_wstring(*IdentityStatus) : L"null") +
                L",\"error\":" + (Error.empty() ? L"null" : mcpjson::Quote(Error)) +
                L",\"initialization\":" + DumpInitializationJson(Opening) +
                L",\"virtual_read_set\":" + (Virtual ? ObservationReadSetJson(*Virtual) : L"null") +
                L",\"physical_read_set\":" + (Physical ? ObservationReadSetJson(*Physical) : L"null") +
                L",\"ranges\":" + ranges +
                L",\"result\":" + (Published ? Recipe.RecordedResult : L"null") + L"}";
            if (json.size() > MaxReportCharacters)
            {
                throw std::length_error("dump image report exceeds the limit");
            }
            return json;
        }
    };
}
