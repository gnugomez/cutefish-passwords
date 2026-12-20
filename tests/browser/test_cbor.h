// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// A CBOR reader written apart from the encoder under test, for checking
// what it wrote. Definite lengths only, and it insists on the shortest
// form of every head, as CTAP2's canonical encoding does.
namespace passwords::browser::test::cbor {

struct Item
{
    enum class Kind { Unsigned, Negative, Bytes, Text, Array, Map, Simple };

    Kind kind = Kind::Simple;
    // Unsigned: the value; Negative: -1 - value; Simple: the simple value.
    uint64_t number = 0;
    std::string bytes;
    std::vector<Item> items;
    // Pairs in the order read.
    std::vector<std::pair<Item, Item>> pairs;

    int64_t integer() const { return kind == Kind::Negative ? -1 - int64_t(number) : int64_t(number); }
    bool isInteger() const { return kind == Kind::Unsigned || kind == Kind::Negative; }

    const Item* find(int64_t key) const
    {
        for (const auto& [k, v] : pairs) {
            if (k.isInteger() && k.integer() == key)
                return &v;
        }
        return nullptr;
    }
    const Item* find(std::string_view key) const
    {
        for (const auto& [k, v] : pairs) {
            if (k.kind == Kind::Text && k.bytes == key)
                return &v;
        }
        return nullptr;
    }
};

class Reader
{
public:
    explicit Reader(std::string_view data) : m_data(data) {}

    std::optional<Item> read(int depth = 0)
    {
        if (depth > 16 || m_offset >= m_data.size())
            return std::nullopt;
        const uint8_t initial = uint8_t(m_data[m_offset++]);
        const int major = initial >> 5;
        const std::optional<uint64_t> argument = head(initial & 0x1f);
        if (!argument)
            return std::nullopt;
        Item item;
        switch (major) {
        case 0:
            item.kind = Item::Kind::Unsigned;
            item.number = *argument;
            return item;
        case 1:
            item.kind = Item::Kind::Negative;
            item.number = *argument;
            return item;
        case 2:
        case 3:
            if (*argument > m_data.size() - m_offset)
                return std::nullopt;
            item.kind = major == 2 ? Item::Kind::Bytes : Item::Kind::Text;
            item.bytes = std::string(m_data.substr(m_offset, *argument));
            m_offset += *argument;
            return item;
        case 4:
            item.kind = Item::Kind::Array;
            for (uint64_t i = 0; i < *argument; ++i) {
                std::optional<Item> element = read(depth + 1);
                if (!element)
                    return std::nullopt;
                item.items.push_back(std::move(*element));
            }
            return item;
        case 5:
            item.kind = Item::Kind::Map;
            for (uint64_t i = 0; i < *argument; ++i) {
                std::optional<Item> key = read(depth + 1);
                std::optional<Item> value = key ? read(depth + 1) : std::nullopt;
                if (!value)
                    return std::nullopt;
                item.pairs.emplace_back(std::move(*key), std::move(*value));
            }
            return item;
        case 7:
            item.kind = Item::Kind::Simple;
            item.number = *argument;
            return item;
        default:
            return std::nullopt;
        }
    }

    bool atEnd() const { return m_offset == m_data.size(); }
    size_t offset() const { return m_offset; }

private:
    std::optional<uint64_t> head(uint8_t info)
    {
        if (info < 24)
            return info;
        int bytes = 0;
        if (info == 24)
            bytes = 1;
        else if (info == 25)
            bytes = 2;
        else if (info == 26)
            bytes = 4;
        else if (info == 27)
            bytes = 8;
        else
            return std::nullopt;
        if (size_t(bytes) > m_data.size() - m_offset)
            return std::nullopt;
        uint64_t value = 0;
        for (int i = 0; i < bytes; ++i)
            value = value << 8 | uint8_t(m_data[m_offset++]);
        const uint64_t smallest = bytes == 1 ? 24 : (uint64_t(1) << (bytes * 4));
        if (value < smallest)
            return std::nullopt;
        return value;
    }

    std::string_view m_data;
    size_t m_offset = 0;
};

// The whole of `data` as one item.
inline std::optional<Item> decode(std::string_view data)
{
    Reader reader(data);
    std::optional<Item> item = reader.read();
    if (!item || !reader.atEnd())
        return std::nullopt;
    return item;
}

} // namespace passwords::browser::test::cbor
