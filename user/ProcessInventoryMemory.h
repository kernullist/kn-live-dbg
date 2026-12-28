#pragma once

#include <cstdint>
#include <string>
#include <type_traits>
#include <vector>

// Non-owning view for synchronous inventory helpers. Copies retain the same
// reader and its scan budget. No device lifecycle or write API crosses it.
class ProcessInventoryMemory
{
public:
    template<class Reader, std::enable_if_t<!std::is_same_v<std::remove_cv_t<Reader>, ProcessInventoryMemory>, int> = 0>
    ProcessInventoryMemory(Reader& reader) : Context(&reader),
        Read([](void* context, uint64_t address, uint32_t length, std::vector<uint8_t>* bytes, std::wstring* error)
        {
            return static_cast<Reader*>(context)->ReadMemory(address, length, bytes, error);
        }) {}

    bool ReadMemory(uint64_t address, uint32_t length, std::vector<uint8_t>* bytes, std::wstring* error) const
    {
        return Read(Context, address, length, bytes, error);
    }

private:
    void* Context;
    bool (*Read)(void*, uint64_t, uint32_t, std::vector<uint8_t>*, std::wstring*);
};
