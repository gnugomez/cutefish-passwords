// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/variant_dictionary.h"

#include "kdbx/bytes.h"

namespace passwords::kdbx {

static constexpr uint16_t Version = 0x0100;
static constexpr uint16_t MajorMask = 0xFF00;
static constexpr size_t MaxItems = 4096;

static size_t fixedSize(VariantDictionary::Type type)
{
    switch (type) {
    case VariantDictionary::UInt32:
    case VariantDictionary::Int32:
        return 4;
    case VariantDictionary::UInt64:
    case VariantDictionary::Int64:
        return 8;
    case VariantDictionary::Bool:
        return 1;
    case VariantDictionary::String:
    case VariantDictionary::ByteArray:
        return 0;
    }
    return 0;
}

static bool isKnownType(uint8_t type)
{
    switch (type) {
    case VariantDictionary::UInt32:
    case VariantDictionary::UInt64:
    case VariantDictionary::Bool:
    case VariantDictionary::Int32:
    case VariantDictionary::Int64:
    case VariantDictionary::String:
    case VariantDictionary::ByteArray:
        return true;
    default:
        return false;
    }
}

VariantDictionary VariantDictionary::parse(std::string_view bytes)
{
    ByteReader reader(bytes);
    const uint16_t version = reader.u16();
    if ((version & MajorMask) > (Version & MajorMask))
        fail(ErrorCode::Corrupted, "variant dictionary of an unknown version");

    VariantDictionary dictionary;
    while (true) {
        const uint8_t type = reader.u8();
        if (type == 0)
            break;
        if (!isKnownType(type))
            fail(ErrorCode::Corrupted, "variant dictionary item of an unknown type");
        if (dictionary.m_items.size() >= MaxItems)
            fail(ErrorCode::Corrupted, "variant dictionary with too many items");

        const uint32_t keyLength = reader.u32();
        const std::string_view key = reader.take(keyLength);
        const uint32_t valueLength = reader.u32();
        const std::string_view value = reader.take(valueLength);
        const size_t size = fixedSize(Type(type));
        if (size && valueLength != size)
            fail(ErrorCode::Corrupted, "variant dictionary number of the wrong size");
        if (dictionary.find(key))
            fail(ErrorCode::Corrupted, "variant dictionary with a repeated key");
        dictionary.m_items.push_back({Type(type), std::string(key), std::string(value)});
    }
    if (!reader.atEnd())
        fail(ErrorCode::Corrupted, "data after the end of a variant dictionary");
    return dictionary;
}

std::string VariantDictionary::serialize() const
{
    std::string out;
    appendU16(out, Version);
    for (const Item& item : m_items) {
        appendU8(out, item.type);
        appendU32(out, uint32_t(item.key.size()));
        out += item.key;
        appendU32(out, uint32_t(item.value.size()));
        out += item.value;
    }
    appendU8(out, 0);
    return out;
}

const VariantDictionary::Item* VariantDictionary::find(std::string_view key) const
{
    for (const Item& item : m_items) {
        if (item.key == key)
            return &item;
    }
    return nullptr;
}

std::optional<uint32_t> VariantDictionary::uint32(std::string_view key) const
{
    const Item* item = find(key);
    if (!item)
        return std::nullopt;
    if (item->type != UInt32)
        fail(ErrorCode::Corrupted, "variant dictionary item of the wrong type");
    return uint32_t(loadU64(item->value));
}

std::optional<uint64_t> VariantDictionary::uint64(std::string_view key) const
{
    const Item* item = find(key);
    if (!item)
        return std::nullopt;
    if (item->type != UInt64)
        fail(ErrorCode::Corrupted, "variant dictionary item of the wrong type");
    return loadU64(item->value);
}

std::optional<std::string> VariantDictionary::bytes(std::string_view key) const
{
    const Item* item = find(key);
    if (!item)
        return std::nullopt;
    if (item->type != ByteArray)
        fail(ErrorCode::Corrupted, "variant dictionary item of the wrong type");
    return item->value;
}

void VariantDictionary::set(Type type, std::string_view key, std::string value)
{
    for (Item& item : m_items) {
        if (item.key == key) {
            item.type = type;
            item.value = std::move(value);
            return;
        }
    }
    m_items.push_back({type, std::string(key), std::move(value)});
}

void VariantDictionary::setUInt32(std::string_view key, uint32_t value)
{
    std::string bytes;
    appendU32(bytes, value);
    set(UInt32, key, std::move(bytes));
}

void VariantDictionary::setUInt64(std::string_view key, uint64_t value)
{
    std::string bytes;
    appendU64(bytes, value);
    set(UInt64, key, std::move(bytes));
}

void VariantDictionary::setBytes(std::string_view key, std::string_view value)
{
    set(ByteArray, key, std::string(value));
}

} // namespace passwords::kdbx
