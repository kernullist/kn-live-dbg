#pragma once

#include "OperationRecords.h"
#include <cstring>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <utility>

namespace etl_profile
{
    // Labels are the first selected ETL record with that value in the same
    // logger and pointer width. The underlying values never leave the query.
    class FileNameHistory
    {
        using Key = std::tuple<uint16_t, uint8_t, uint64_t>;
        struct Operand
        {
            const wchar_t* field = L"unavailable";
            const wchar_t* status = L"unsupported_operand";
            uint32_t label = 0;
        };
        struct Name
        {
            uint32_t number, label;
            uint16_t logger;
            uint8_t width, opcode;
            int64_t qpc;
            const wchar_t* status = L"property_unavailable";
            std::vector<uint8_t> bytes;
        };
        std::map<Key, uint32_t> labels;
        std::map<uint16_t, std::set<uint8_t>> widthsByLogger;
        std::map<uint32_t, Operand> operands;
        std::vector<Name> names;
        uint32_t seen = 0, unknownKeys = 0, matches = 0, unresolvedNames = 0, omitted = 0;
        size_t usedBytes = 0;
        static constexpr ULONG MaxSpellingBytes = 8192;
        static constexpr size_t MaxTotalBytes = 65536;

        void ReadSpelling(PEVENT_RECORD e, Name& row)
        {
            PROPERTY_DATA_DESCRIPTOR field{};
            field.PropertyName = reinterpret_cast<ULONGLONG>(L"FileName");
            field.ArrayIndex = ULONG_MAX;
            ULONG size = 0;
            if (TdhGetPropertySize(e, 0, nullptr, 1, &field, &size) != ERROR_SUCCESS || size < 2 || size % 2) { return; }
            if (size - 2 > MaxSpellingBytes || size - 2 > MaxTotalBytes - usedBytes)
            {
                row.status = L"name_byte_limit";
                return;
            }
            if (e->UserDataLength < row.width || size > static_cast<ULONG>(e->UserDataLength - row.width))
            { row.status = L"payload_mismatch"; return; }
            std::vector<uint8_t> bytes(size);
            if (TdhGetProperty(e, 0, nullptr, 1, &field, size, bytes.data()) != ERROR_SUCCESS) { return; }
            const auto* payload = static_cast<const uint8_t*>(e->UserData);
            if (std::memcmp(bytes.data(), payload + row.width, size) != 0) { row.status = L"payload_mismatch"; return; }
            if (bytes[size-2] || bytes[size-1]) { row.status = L"invalid_termination"; return; }
            bytes.resize(size-2);
            for (size_t i = 0; i < bytes.size(); i += 2)
            {
                if (!bytes[i] && !bytes[i+1]) { row.status = L"invalid_termination"; return; }
            }
            row.status = L"observed";
            usedBytes += bytes.size();
            row.bytes = std::move(bytes);
        }

    public:
        void Select(PEVENT_RECORD e, const OperationRecord& r)
        {
            auto& operand = operands[r.number];
            if (std::wcscmp(r.status, L"decoded") != 0) { return; }
            uint64_t value = 0;
            if (r.file && (r.opcode == 67 || r.opcode == 68 || r.opcode == 73))
            {
                operand.field = L"file_key";
                if (!OperationRecord::Property(e, L"FileKey", r.width, &value))
                {
                    operand.status = L"key_unavailable";
                    return;
                }
            }
            else if (!r.file && (r.opcode == 10 || r.opcode == 11 || r.opcode == 14))
            {
                operand.field = L"disk_file_object";
                value = r.object;
            }
            else { return; }
            operand.status = value ? L"observed" : L"not_reported";
            if (value)
            {
                operand.label = labels.emplace(Key{r.logger, r.width, value}, r.number).first->second;
                widthsByLogger[r.logger].insert(r.width);
            }
        }

        void Observe(PEVENT_RECORD e, uint32_t number)
        {
            const auto& h = e->EventHeader;
            const auto op = h.EventDescriptor.Opcode;
            if (!IsEqualGUID(h.ProviderId, FileIoProvider) || (op != 0 && op != 32 && op != 35 && op != 36)) { return; }
            ++seen;
            const auto logger = e->BufferContext.LoggerId;
            const auto watched = widthsByLogger.find(logger);
            if (watched == widthsByLogger.end()) { return; }
            const auto width = ClassicPointerWidth(h, h.EventDescriptor.Version);
            if (width && !watched->second.count(width)) { return; }
            uint64_t value = 0;
            if (!width || h.EventDescriptor.Version != 2 || !e->UserData || e->UserDataLength < width ||
                (e->ExtendedDataCount && !e->ExtendedData) || !OperationRecord::Property(e, L"FileObject", width, &value) ||
                std::memcmp(&value, e->UserData, width) != 0) { ++unknownKeys; return; }
            const auto it = labels.find(Key{logger, width, value});
            if (it == labels.end()) { return; }
            ++matches;
            if (names.size() == MaxPageRows) { ++omitted; return; }
            Name row{number, it->second, logger, width, op, h.TimeStamp.QuadPart, L"property_unavailable", {}};
            ReadSpelling(e, row);
            if (std::wcscmp(row.status, L"observed") != 0) { ++unresolvedNames; }
            names.push_back(std::move(row));
        }

        bool Complete(const std::vector<uint32_t>& selected) const
        {
            if (unknownKeys || unresolvedNames || omitted || operands.size() != selected.size()) { return false; }
            for (const auto& item : operands)
            {
                const auto status = item.second.status;
                if (std::wcscmp(status, L"observed") && std::wcscmp(status, L"not_reported")) { return false; }
            }
            return true;
        }

        void Write(const std::vector<uint32_t>& selected, bool scanMatched, uint32_t scanned, uint32_t buffers, uint32_t loss) const
        {
            std::wcout << L",\"name_history\":{\"scan_matched\":" << (scanMatched ? L"true" : L"false")
                << L",\"records_seen\":" << scanned << L",\"buffers_processed\":" << buffers << L",\"loss_marker_records\":" << loss
                << L",\"name_records_seen\":" << seen << L",\"unresolved_keys\":" << unknownKeys << L",\"matching_records\":" << matches
                << L",\"unresolved_spellings\":" << unresolvedNames << L",\"omitted_records\":" << omitted << L",\"spelling_bytes\":" << usedBytes
                << L",\"operands\":[";
            for (size_t i = 0; i < selected.size(); ++i)
            {
                if (i) { std::wcout << L','; }
                const auto it = operands.find(selected[i]);
                const Operand absent{L"unavailable", L"not_observed", 0};
                const auto& v = it != operands.end() ? it->second : absent;
                std::wcout << L"{\"record_ordinal\":" << selected[i] << L",\"field\":\"" << v.field << L"\",\"status\":\"" << v.status
                    << L"\",\"key_label\":" << (v.label ? std::to_wstring(v.label) : L"null") << L'}';
            }
            std::wcout << L"],\"records\":[";
            for (size_t i = 0; i < names.size(); ++i)
            {
                if (i) { std::wcout << L','; }
                const auto& n = names[i];
                std::wcout << L"{\"record_ordinal\":" << n.number << L",\"key_label\":" << n.label << L",\"logger_id\":" << n.logger
                    << L",\"pointer_bytes\":" << unsigned(n.width) << L",\"version\":2,\"opcode\":" << unsigned(n.opcode)
                    << L",\"raw_timestamp\":\"" << n.qpc << L"\",\"name_status\":\"" << n.status << L"\",\"name_utf16le\":";
                if (std::wcscmp(n.status, L"observed") == 0)
                {
                    static constexpr wchar_t Hex[] = L"0123456789abcdef";
                    std::wcout << L'"';
                    for (uint8_t b : n.bytes) { std::wcout << Hex[b >> 4] << Hex[b & 15]; }
                    std::wcout << L'"';
                }
                else { std::wcout << L"null"; }
                std::wcout << L'}';
            }
            std::wcout << L"]}";
        }
    };
}
