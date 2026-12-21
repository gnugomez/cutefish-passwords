// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/kdbx.h"

#include <cstdint>
#include <exception>
#include <memory>
#include <string>
#include <string_view>

// Little-endian integers in and out of byte strings, and the error the
// parsers throw. Internal to this layer: the public functions catch it.
namespace passwords::kdbx {

// Scrubs the bytes the string holds, its whole capacity, then empties it.
void scrub(std::string& bytes);

// Attachment bytes, shared between the entries and history items that
// hold them: scrubbed when the last holder lets them go.
std::shared_ptr<const std::string> sharedScrubbed(std::string bytes);

class FormatError : public std::exception
{
public:
    FormatError(ErrorCode code, std::string detail);

    const char* what() const noexcept override { return m_detail.c_str(); }
    ErrorCode code() const { return m_code; }
    const std::string& detail() const { return m_detail; }

private:
    ErrorCode m_code;
    std::string m_detail;
};

[[noreturn]] void fail(ErrorCode code, std::string detail);

// Reads from a byte string without ever going past its end: running short
// throws a FormatError with the code given.
class ByteReader
{
public:
    explicit ByteReader(std::string_view data, ErrorCode shortCode = ErrorCode::Corrupted);

    size_t position() const { return m_position; }
    size_t remaining() const { return m_data.size() - m_position; }
    bool atEnd() const { return m_position == m_data.size(); }

    uint8_t u8();
    uint16_t u16();
    uint32_t u32();
    uint64_t u64();
    int32_t i32();
    int64_t i64();
    std::string_view take(size_t count);

private:
    void require(size_t count) const;

    std::string_view m_data;
    size_t m_position = 0;
    ErrorCode m_shortCode;
};

void appendU8(std::string& out, uint8_t value);
void appendU16(std::string& out, uint16_t value);
void appendU32(std::string& out, uint32_t value);
void appendU64(std::string& out, uint64_t value);

uint64_t loadU64(std::string_view bytes);

} // namespace passwords::kdbx
