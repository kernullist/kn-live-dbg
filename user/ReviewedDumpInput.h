#pragma once

#include "ContentHash.h"
#include "DisclosureInput.h"

// Keep metadata and a digest at the prompt. At dispatch, hash the same
// buffers into both the whole-file digest and a private per-block index.
// The analyzer can then request a range without reopening the pathname or
// trusting a fresh read just because the file size has not changed.
class ReviewedDumpInput
{
public:
    struct Receipt
    {
        std::wstring AbsolutePath;
        std::wstring Sha256;
        uint64_t Bytes = 0;
        FILE_ID_INFO Identity{};
    };

    static bool Inspect(Receipt& receipt, ULONGLONG started)
    {
        ReviewedDumpInput inspection;
        return inspection.Scan(receipt, nullptr, started);
    }

    bool Acquire(const Receipt& approved, ULONGLONG started)
    {
        Receipt actual{approved.AbsolutePath};
        if (File || approved.Sha256.empty() || !Scan(actual, &approved, started) ||
            actual.Bytes != approved.Bytes || actual.Sha256 != approved.Sha256)
        {
            Valid = false;
            return false;
        }
        Size = actual.Bytes;
        Valid = true;
        return true;
    }

    uint64_t Length() const { return Size; }
    bool Intact() const { return Valid; }

    bool Read(uint64_t offset, uint32_t count, std::vector<uint8_t>& bytes)
    {
        bytes.clear();
        if (!Valid || !count || offset > Size || count > Size - offset) { return false; }
        while (count)
        {
            const auto index = static_cast<size_t>(offset / BlockSize);
            const auto start = static_cast<size_t>(offset % BlockSize);
            if (index != Cached)
            {
                const auto position = offset - start;
                if (index >= Blocks.size() || !ReadBlock(position, Size - position) ||
                    ContentHash::Bytes(Buffer) != Blocks[index])
                {
                    // Even a best-effort analyzer must not publish a partial
                    // result after an authenticated read failed.
                    bytes.clear();
                    Valid = false;
                    return false;
                }
                Cached = index;
            }
            const auto take = (std::min)(count, static_cast<uint32_t>(Buffer.size() - start));
            bytes.insert(bytes.end(), Buffer.begin() + start, Buffer.begin() + start + take);
            offset += take;
            count -= take;
        }
        return true;
    }

private:
    friend struct ReviewedDumpInputTestAccess;
    static constexpr uint32_t BlockSize = 1024 * 1024;
    disclosure_input::ReadLease File{nullptr, CloseHandle};
    std::vector<std::wstring> Blocks;
    std::vector<uint8_t> Buffer;
    size_t Cached = SIZE_MAX;
    uint64_t Size = 0;
    bool Valid = false;

    bool ReadBlock(uint64_t offset, uint64_t remaining)
    {
        const auto count = static_cast<DWORD>((std::min<uint64_t>)(remaining, BlockSize));
        Buffer.resize(count);
        DWORD read = 0;
        return approved_file::ReadAt(File.get(), offset, Buffer.data(), count, &read) && read == count;
    }

    bool Scan(Receipt& receipt, const Receipt* expected, ULONGLONG started)
    {
        symbol_artifacts::Directories parents;
        File = disclosure_input::OpenLocalInput(receipt.AbsolutePath, parents);
        LARGE_INTEGER length{}, after{};
        if (!File || !IsResidentLocalReadFile(File.get()) ||
            !GetFileInformationByHandleEx(File.get(), FileIdInfo, &receipt.Identity, sizeof(receipt.Identity)) ||
            !GetFileSizeEx(File.get(), &length) || length.QuadPart <= 0) { return false; }
        receipt.Bytes = static_cast<uint64_t>(length.QuadPart);
        if (expected && (expected->Bytes != receipt.Bytes ||
            std::memcmp(&expected->Identity, &receipt.Identity, sizeof(receipt.Identity)) != 0)) { return false; }
        ContentHash hash;
        for (uint64_t left = receipt.Bytes; left; left -= Buffer.size())
        {
            // Same cooperative time budget as other local file reviews,
            // shared by every dump in this approval phase.
            if (GetTickCount64() - started >= 30000 || !ReadBlock(receipt.Bytes - left, left) ||
                !hash.Add(Buffer.data(), Buffer.size())) { return false; }
            if (expected)
            {
                Blocks.push_back(ContentHash::Bytes(Buffer));
                if (Blocks.back().empty()) { return false; }
            }
        }
        if (!GetFileSizeEx(File.get(), &after) || after.QuadPart != length.QuadPart) { return false; }
        receipt.Sha256 = hash.Finish();
        return !receipt.Sha256.empty() && GetTickCount64() - started < 30000;
    }
};
