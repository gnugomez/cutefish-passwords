// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/bytes.h"

#include <botan/mem_ops.h>

#include <utility>

namespace passwords::kdbx {

void scrub(std::string& bytes)
{
    if (bytes.capacity() > 0)
        Botan::secure_scrub_memory(bytes.data(), bytes.capacity());
    bytes.clear();
}

std::shared_ptr<const std::string> sharedScrubbed(std::string bytes)
{
    // Made as a non-const string, so the deleter may write to it.
    return std::shared_ptr<const std::string>(new std::string(std::move(bytes)), [](const std::string* held) {
        std::string* owned = const_cast<std::string*>(held);
        scrub(*owned);
        delete owned;
    });
}

FormatError::FormatError(ErrorCode code, std::string detail)
    : m_code(code)
    , m_detail(std::move(detail))
{
}

void fail(ErrorCode code, std::string detail)
{
    throw FormatError(code, std::move(detail));
}

ByteReader::ByteReader(std::string_view data, ErrorCode shortCode)
    : m_data(data)
    , m_shortCode(shortCode)
{
}

void ByteReader::require(size_t count) const
{
    if (count > remaining())
        fail(m_shortCode, "unexpected end of data");
}

uint8_t ByteReader::u8()
{
    require(1);
    return uint8_t(m_data[m_position++]);
}

uint16_t ByteReader::u16()
{
    require(2);
    uint16_t value = 0;
    for (int i = 1; i >= 0; --i)
        value = uint16_t(value << 8 | uint8_t(m_data[m_position + i]));
    m_position += 2;
    return value;
}

uint32_t ByteReader::u32()
{
    require(4);
    uint32_t value = 0;
    for (int i = 3; i >= 0; --i)
        value = value << 8 | uint8_t(m_data[m_position + i]);
    m_position += 4;
    return value;
}

uint64_t ByteReader::u64()
{
    require(8);
    const uint64_t value = loadU64(m_data.substr(m_position, 8));
    m_position += 8;
    return value;
}

int32_t ByteReader::i32()
{
    return int32_t(u32());
}

int64_t ByteReader::i64()
{
    return int64_t(u64());
}

std::string_view ByteReader::take(size_t count)
{
    require(count);
    const std::string_view bytes = m_data.substr(m_position, count);
    m_position += count;
    return bytes;
}

void appendU8(std::string& out, uint8_t value)
{
    out.push_back(char(value));
}

void appendU16(std::string& out, uint16_t value)
{
    for (int i = 0; i < 2; ++i)
        out.push_back(char(value >> (8 * i)));
}

void appendU32(std::string& out, uint32_t value)
{
    for (int i = 0; i < 4; ++i)
        out.push_back(char(value >> (8 * i)));
}

void appendU64(std::string& out, uint64_t value)
{
    for (int i = 0; i < 8; ++i)
        out.push_back(char(value >> (8 * i)));
}

uint64_t loadU64(std::string_view bytes)
{
    uint64_t value = 0;
    for (size_t i = bytes.size() < 8 ? bytes.size() : 8; i-- > 0;)
        value = value << 8 | uint8_t(bytes[i]);
    return value;
}

} // namespace passwords::kdbx
