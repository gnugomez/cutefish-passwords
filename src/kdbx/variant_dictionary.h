// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The typed key-value list KDBX 4 uses for the KDF parameters and the
// public custom data.
namespace passwords::kdbx {

class VariantDictionary
{
public:
    enum Type : uint8_t {
        UInt32 = 0x04,
        UInt64 = 0x05,
        Bool = 0x08,
        Int32 = 0x0C,
        Int64 = 0x0D,
        String = 0x18,
        ByteArray = 0x42,
    };

    struct Item
    {
        Type type;
        std::string key;
        // The value as stored: little-endian for the numbers.
        std::string value;
    };

    // Throws a FormatError (Corrupted) for anything malformed.
    static VariantDictionary parse(std::string_view bytes);
    std::string serialize() const;

    const std::vector<Item>& items() const { return m_items; }
    const Item* find(std::string_view key) const;

    // Nullopt when absent; a FormatError when present with another type.
    std::optional<uint32_t> uint32(std::string_view key) const;
    std::optional<uint64_t> uint64(std::string_view key) const;
    std::optional<std::string> bytes(std::string_view key) const;

    void setUInt32(std::string_view key, uint32_t value);
    void setUInt64(std::string_view key, uint64_t value);
    void setBytes(std::string_view key, std::string_view value);

private:
    void set(Type type, std::string_view key, std::string value);

    std::vector<Item> m_items;
};

} // namespace passwords::kdbx
