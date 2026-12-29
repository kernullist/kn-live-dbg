#include "DumpImageOpening.h"
#include "ContentHash.h"
#include "DumpReadObservationJson.h"
#include <array>

namespace dump_image
{
    namespace
    {
        using State = ObservationReadState;
        using Init = DumpInitializationObservation;
        using Payloads = std::array<const DumpInitializationRead*, 2>;

        bool ReadOutcome(const Object& row, DumpInitializationRead& r)
        {
            if (!Scalar(row, L"requested_bytes", r.RequestedBytes) || !r.RequestedBytes ||
                !Scalar(row, L"started_ms", r.StartedMs) || !Scalar(row, L"finished_ms", r.FinishedMs) ||
                r.FinishedMs < r.StartedMs || !OptionalNumber(row, L"file_offset", r.FileOffset, true) ||
                !OptionalNumber(row, L"physical_address", r.PhysicalAddress, true) ||
                !OptionalNumber(row, L"seek_win32_status", r.SeekStatus) ||
                !OptionalNumber(row, L"read_win32_status", r.ReadStatus) ||
                !OptionalNumber(row, L"transferred_bytes", r.TransferredBytes))
            {
                return false;
            }
            if (!r.FileOffset)
            {
                r.State = State::NotCaptured;
                return !r.SeekStatus && !r.ReadStatus && !r.TransferredBytes;
            }
            if (!r.SeekStatus || *r.SeekStatus != 0)
            {
                return r.SeekStatus && !r.ReadStatus && !r.TransferredBytes;
            }
            if (!r.ReadStatus || !r.TransferredBytes || *r.TransferredBytes > r.RequestedBytes)
            {
                return false;
            }
            if (*r.ReadStatus == 0 && *r.TransferredBytes)
            {
                r.DigestBytes = *r.TransferredBytes;
                r.Sha256 = row.String(L"sha256");
                if (!Digest(r.Sha256))
                {
                    return false;
                }
                if (r.DigestBytes == r.RequestedBytes)
                {
                    r.State = State::Complete;
                }
            }
            return true;
        }

        // Opening records retain table positions and digests, but not values.
        // Check the level, page offsets and terminal result for each possible
        // partition of the one or two virtual spans.
        bool ProbeSpans(const std::vector<DumpInitializationRead>& reads, size_t index, size_t end,
            const DumpInitializationProbeRead& probe, size_t spanIndex, uint64_t rootFrame, Payloads& payloads)
        {
            if (spanIndex == probe.Original.Spans.size())
            {
                return index == end;
            }
            const auto& span = probe.Original.Spans[spanIndex];
            for (uint32_t level = probe.CandidateLevels; level && index < end; --level)
            {
                const auto& entry = reads[index++];
                const auto address = *entry.PhysicalAddress;
                const uint32_t shift = 12 + 9 * (level - 1);
                if (entry.RequestedBytes != 8 || address % 4096 != ((span.Address >> shift) & 511) * 8 ||
                    (level == probe.CandidateLevels && address / 4096 != rootFrame))
                {
                    return false;
                }
                if (entry.State != State::Complete)
                {
                    return entry.State == span.State && ProbeSpans(reads, index, end, probe, spanIndex + 1, rootFrame, payloads);
                }
                if ((span.State == State::NotPresent || span.State == State::Unsupported) &&
                    ProbeSpans(reads, index, end, probe, spanIndex + 1, rootFrame, payloads))
                {
                    return true;
                }
                if (level <= 3 && index < end)
                {
                    const auto& data = reads[index];
                    if (data.State == span.State && data.RequestedBytes == span.RequestedBytes &&
                        *data.PhysicalAddress % 4096 == span.Address % 4096 &&
                        ProbeSpans(reads, index + 1, end, probe, spanIndex + 1, rootFrame, payloads))
                    {
                        payloads[spanIndex] = &data;
                        return true;
                    }
                }
            }
            return false;
        }

        bool Probe(const std::wstring& json, uint32_t level, size_t part, bool accepted, Init& init,
            FileLayout& layout, size_t& next, Payloads& payloads)
        {
            constexpr const wchar_t* purposes[] = {L"list_head", L"first_backlink", L"last_forward_link"};
            auto& probe = init.ProbeReads.emplace_back();
            probe.CandidateLevels = level;
            probe.Purpose = purposes[part];
            probe.Length = part ? 8 : 16;
            probe.ParserAccepted = accepted;
            probe.FirstFileSequence = static_cast<uint32_t>(next + 1);
            probe.Original.SourceId = init.SourceId + L":probe" + std::to_wstring(level);
            const auto space = AddressSpaceDescriptor::FromPagingLevels(level);
            Object row;
            std::vector<std::wstring> spans;
            if (!row.Parse(json) || !Decimal(row.String(L"virtual_address"), probe.Address) ||
                (probe.Address & 7) || !space.KernelRange(probe.Address - (part == 1 ? 8 : 0), 16) ||
                !Scalar(row, L"file_read_count", probe.FileReadCount) || !probe.FileReadCount ||
                probe.FileReadCount > init.Reads.size() - next || !row.Rows(L"spans", 2, &spans))
            {
                return false;
            }
            if (!part)
            {
                if (init.HeaderModuleList && *init.HeaderModuleList != probe.Address)
                {
                    return false;
                }
                init.HeaderModuleList = probe.Address;
            }
            uint32_t done = 0;
            for (const auto& raw : spans)
            {
                Object entry;
                if (!entry.Parse(raw) || done == probe.Length)
                {
                    return false;
                }
                const auto name = entry.String(L"state");
                auto& span = probe.Original.Spans.emplace_back();
                span.State = State::Skipped;
                for (const auto value : {State::Complete, State::NotCaptured, State::NotPresent, State::Failed, State::Unsupported})
                {
                    if (name == ObservationReadStateName(value))
                    {
                        span.State = value;
                    }
                }
                if (span.State == State::Skipped)
                {
                    return false;
                }
                span.Address = probe.Address + done;
                span.RequestedBytes = (std::min)(probe.Length - done, 4096u - static_cast<uint32_t>(span.Address % 4096));
                done += span.RequestedBytes;
                auto& state = probe.Original.State;
                state = probe.Original.Spans.size() == 1 || state == span.State ? span.State : State::Partial;
            }
            if (done != probe.Length || accepted != (probe.Original.State == State::Complete))
            {
                return false;
            }
            const size_t first = next;
            for (uint32_t i = 0; i < probe.FileReadCount; ++i)
            {
                auto& file = init.Reads[next++];
                file.CandidateLevels = level;
                file.Purpose = probe.Purpose;
            }
            if (!layout.RootFrame)
            {
                layout.RootFrame = *init.Reads[first].PhysicalAddress / 4096;
            }
            return *layout.RootFrame && ProbeSpans(init.Reads, first, next, probe, 0, *layout.RootFrame, payloads);
        }

        // Addresses supplied to the following two reads reveal the two
        // pointer values used by the probe. A split head has two digests.
        bool ProbeLinks(const Init& init, size_t first, const Payloads* payloads, const std::wstring& decision)
        {
            const auto& rows = init.ProbeReads;
            const size_t count = rows.size() - first;
            if (count < 2)
            {
                return true;
            }
            std::vector<uint8_t> head, list;
            const auto append = [](std::vector<uint8_t>& bytes, uint64_t value)
            {
                for (unsigned shift = 0; shift < 64; shift += 8)
                {
                    bytes.push_back(static_cast<uint8_t>(value >> shift));
                }
            };
            append(list, rows[first].Address);
            append(head, rows[first + 1].Address - 8);
            if (count == 3)
            {
                append(head, rows[first + 2].Address);
            }
            size_t offset = 0;
            for (const auto* file : payloads[0])
            {
                if (!file || file->DigestBytes > head.size() - offset)
                {
                    break;
                }
                ContentHash digest;
                if (!digest.Add(head.data() + offset, file->DigestBytes) || digest.Finish() != file->Sha256)
                {
                    return false;
                }
                offset += file->DigestBytes;
            }
            const auto expected = ContentHash::Bytes(list);
            if (expected.empty())
            {
                return false;
            }
            for (size_t part = 1; part < count; ++part)
            {
                if (!rows[first + part].ParserAccepted)
                {
                    continue;
                }
                const bool equal = decision != (part == 1 ? L"first_backlink_mismatch" : L"last_forward_link_mismatch");
                const auto* file = payloads[part][0];
                if (!file || (file->Sha256 == expected) != equal)
                {
                    return false;
                }
            }
            return true;
        }

        bool Probes(const std::vector<std::wstring>& rows, const std::wstring& decision, uint32_t level,
            Init& init, FileLayout& layout, size_t& position, size_t& next)
        {
            struct Scenario
            {
                const wchar_t* Decision;
                size_t Count;
                bool LastAccepted;
            };
            constexpr Scenario cases[] =
            {
                {L"list_range_rejected", 0, false}, {L"list_read_incomplete", 1, false},
                {L"link_range_rejected", 1, true}, {L"first_backlink_incomplete", 2, false},
                {L"first_backlink_mismatch", 2, true}, {L"last_forward_link_incomplete", 3, false},
                {L"last_forward_link_mismatch", 3, true}, {L"matched", 3, true}
            };
            for (const auto& item : cases)
            {
                if (decision != item.Decision)
                {
                    continue;
                }
                (level == 4 ? init.Probe4 : init.Probe5) = item.Decision;
                const size_t first = init.ProbeReads.size();
                Payloads payloads[3]{};
                for (size_t part = 0; part < item.Count; ++part)
                {
                    if (position == rows.size() || !Probe(rows[position++], level, part,
                        part + 1 != item.Count || item.LastAccepted, init, layout, next, payloads[part]))
                    {
                        return false;
                    }
                }
                return ProbeLinks(init, first, payloads, decision);
            }
            return false;
        }
    }

    bool ParseDumpOpening(const std::wstring& json, const std::wstring& source, uint32_t levels,
        Init& init, FileLayout& layout)
    {
        Object object;
        std::vector<std::wstring> reads, probes;
        if (json.size() > 65536 || !object.Parse(json) || (levels != 4 && levels != 5) ||
            !Decimal(object.String(L"source_bytes"), layout.Size) || layout.Size > INT64_MAX ||
            layout.Size < Init::HeaderBytes + 4096 || !object.Rows(L"reads", Init::MaxReads, &reads) ||
            reads.empty() || !object.Rows(L"probe_reads", 6, &probes) ||
            !OptionalNumber(object, L"context_levels", init.ContextLevels))
        {
            return false;
        }
        init.SourceId = source;
        init.FileBytes = layout.Size;
        init.OpenStatus = 0;
        init.SelectedLevels = levels;
        init.FinalIdentityMatched = true;
        init.FinalIdentityStatus = 0;
        init.Attempts = static_cast<uint32_t>(reads.size());
        std::map<std::pair<uint64_t, uint32_t>, std::wstring> versions;
        uint64_t tick = 0;
        for (const auto& encoded : reads)
        {
            Object row;
            auto& r = init.Reads.emplace_back();
            if (!row.Parse(encoded) || !ReadOutcome(row, r) || r.StartedMs < tick ||
                r.RequestedBytes > Init::MaxRequestedBytes - init.ChargedBytes)
            {
                return false;
            }
            tick = r.FinishedMs;
            init.ChargedBytes += r.RequestedBytes;
            if (init.Reads.size() == 1)
            {
                if (r.PhysicalAddress || r.FileOffset != 0 || !init.CompleteHeaderSha256())
                {
                    return false;
                }
            }
            else if (!r.PhysicalAddress || !layout.Accept(*r.PhysicalAddress, r.RequestedBytes, r.FileOffset))
            {
                return false;
            }
            else if (r.DigestBytes &&
                versions.emplace(std::make_pair(*r.PhysicalAddress, r.DigestBytes), r.Sha256).first->second != r.Sha256)
            {
                return false;
            }
        }
        size_t next = 1;
        size_t position = 0;
        const auto four = object.String(L"four_level_probe");
        const auto five = object.String(L"five_level_probe");
        if (!Probes(probes, four, 4, init, layout, position, next) ||
            !Probes(probes, five, 5, init, layout, position, next) ||
            next != reads.size() || position != probes.size())
        {
            return false;
        }
        if (init.HeaderModuleList)
        {
            for (uint32_t level : {4u, 5u})
            {
                const bool eligible = AddressSpaceDescriptor::FromPagingLevels(level).KernelRange(*init.HeaderModuleList, 16);
                if (eligible == ((level == 4 ? four : five) == L"list_range_rejected"))
                {
                    return false;
                }
            }
        }
        const bool selected = (levels == 4 ? four : five) == L"matched";
        const bool other = (levels == 4 ? five : four) == L"matched";
        if (init.ContextLevels)
        {
            if (*init.ContextLevels != levels || (!selected && other))
            {
                return false;
            }
            init.Decision = L"context_depth";
        }
        else
        {
            if (!selected || other)
            {
                return false;
            }
            init.Decision = L"unique_probe";
        }
        return DumpInitializationJson(init) == json;
    }
}
