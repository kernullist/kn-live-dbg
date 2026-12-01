#pragma once

#include "EtlProcessEvidence.h"
#include <array>
#include <bcrypt.h>

namespace etl_profile
{
    struct WaitBoundary
    {
        uint32_t record = 0, pid = 0, tid = 0;
        int64_t tick = 0;
        uint64_t processKey = 0;
        uint16_t logger = 0;
        uint8_t opcode = 0, version = 0;
        std::array<UCHAR, 32> commandHash{};
        bool hashed = false;
    };

    struct WaitLifetimes
    {
        std::array<WaitBoundary, 128> rows{};
        size_t used = 0;
        uint32_t omitted = 0, unsupportedProcesses = 0, unsupportedThreads = 0;

        void Observe(const EVENT_RECORD& event, uint32_t record, uint32_t pid, uint32_t tid)
        {
            WaitBoundary row;
            if (IsEqualGUID(event.EventHeader.ProviderId, ProcessProvider))
            {
                ProcessEvent process;
                std::string_view command;
                const auto match = DecodeProcess(event, record, process, &command);
                if (match == Match::Unsupported) { ++unsupportedProcesses; }
                if (match != Match::Decoded || process.pid != pid) { return; }
                row = {record, pid, 0, process.tick, process.key, process.logger, process.opcode, process.version};
                if (process.opcode == 1 && !command.empty())
                {
                    auto* bytes = reinterpret_cast<PUCHAR>(const_cast<char*>(command.data()));
                    row.hashed = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, bytes, static_cast<ULONG>(command.size()),
                        row.commandHash.data(), static_cast<ULONG>(row.commandHash.size())) == 0;
                }
            }
            else
            {
                ThreadEvent thread{};
                const auto match = DecodeThread(event, record, thread);
                if (match == Match::Unsupported) { ++unsupportedThreads; }
                if (match != Match::Decoded || thread.tid != tid) { return; }
                row = {record, thread.pid, tid, thread.tick, 0, thread.logger, thread.opcode, event.EventHeader.EventDescriptor.Version};
            }
            if (used == rows.size()) { ++omitted; }
            else { rows[used++] = row; }
        }

        // A key is compared inside this file only. Publish a source record instead of the native key.
        uint32_t KeyRecord(size_t index) const
        {
            const auto key = rows[index].processKey;
            if (key)
            {
                for (size_t i = 0; i <= index; ++i) { if (rows[i].processKey == key) { return rows[i].record; } }
            }
            return 0;
        }
    };
}
