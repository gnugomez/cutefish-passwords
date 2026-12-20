// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/encoding.h"

#include "kdbx/bytes.h"

#include <botan/base64.h>

#include <charconv>
#include <limits>

namespace passwords::kdbx {

// Seconds from 0001-01-01 to 1970-01-01.
static constexpr int64_t UnixEpochOffset = 62135596800;

static bool isSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

std::string encodeBase64(std::string_view bytes)
{
    return Botan::base64_encode(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
}

std::optional<std::string> decodeBase64(std::string_view text)
{
    try {
        const Botan::secure_vector<uint8_t> bytes = Botan::base64_decode(text, true);
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::string encodeHex(std::string_view bytes)
{
    static constexpr char Digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(bytes.size() * 2);
    for (const char byte : bytes) {
        text.push_back(Digits[uint8_t(byte) >> 4]);
        text.push_back(Digits[uint8_t(byte) & 0xF]);
    }
    return text;
}

static int hexValue(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

std::optional<std::string> decodeHex(std::string_view text)
{
    std::string bytes;
    int high = -1;
    for (const char c : text) {
        if (isSpace(c))
            continue;
        const int value = hexValue(c);
        if (value < 0)
            return std::nullopt;
        if (high < 0) {
            high = value;
        } else {
            bytes.push_back(char(high << 4 | value));
            high = -1;
        }
    }
    if (high >= 0)
        return std::nullopt;
    return bytes;
}

std::string encodeTime(model::Time time)
{
    int64_t seconds = std::numeric_limits<int64_t>::max();
    if (time <= std::numeric_limits<int64_t>::max() - UnixEpochOffset)
        seconds = time + UnixEpochOffset;
    std::string bytes;
    appendU64(bytes, uint64_t(seconds));
    return encodeBase64(bytes);
}

// Days from 1970-01-01 to the date, proleptic Gregorian.
static int64_t daysFromCivil(int64_t year, unsigned month, unsigned day)
{
    year -= month <= 2;
    const int64_t era = (year >= 0 ? year : year - 399) / 400;
    const unsigned yearOfEra = unsigned(year - era * 400);
    const unsigned dayOfYear = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    const unsigned dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;
    return era * 146097 + int64_t(dayOfEra) - 719468;
}

static bool readDigits(std::string_view text, size_t& position, size_t count, int64_t& value)
{
    if (position + count > text.size())
        return false;
    value = 0;
    for (size_t i = 0; i < count; ++i) {
        const char c = text[position + i];
        if (c < '0' || c > '9')
            return false;
        value = value * 10 + (c - '0');
    }
    position += count;
    return true;
}

static bool expect(std::string_view text, size_t& position, char c)
{
    if (position >= text.size() || text[position] != c)
        return false;
    ++position;
    return true;
}

static std::optional<model::Time> decodeIsoTime(std::string_view text)
{
    size_t position = 0;
    int64_t year, month, day, hour, minute, second;
    if (!readDigits(text, position, 4, year) || !expect(text, position, '-')
        || !readDigits(text, position, 2, month) || !expect(text, position, '-')
        || !readDigits(text, position, 2, day))
        return std::nullopt;
    if (position < text.size() && (text[position] == 'T' || text[position] == ' ')) {
        ++position;
        if (!readDigits(text, position, 2, hour) || !expect(text, position, ':')
            || !readDigits(text, position, 2, minute) || !expect(text, position, ':')
            || !readDigits(text, position, 2, second))
            return std::nullopt;
    } else {
        hour = minute = second = 0;
    }
    if (position < text.size() && text[position] == '.') {
        ++position;
        while (position < text.size() && text[position] >= '0' && text[position] <= '9')
            ++position;
    }
    int64_t offset = 0;
    if (position < text.size()) {
        const char sign = text[position];
        if (sign == 'Z' || sign == 'z') {
            ++position;
        } else if (sign == '+' || sign == '-') {
            ++position;
            int64_t offsetHours, offsetMinutes = 0;
            if (!readDigits(text, position, 2, offsetHours))
                return std::nullopt;
            expect(text, position, ':');
            if (position < text.size() && !readDigits(text, position, 2, offsetMinutes))
                return std::nullopt;
            offset = (offsetHours * 60 + offsetMinutes) * 60 * (sign == '+' ? 1 : -1);
        }
    }
    if (position != text.size())
        return std::nullopt;
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60)
        return std::nullopt;
    const int64_t days = daysFromCivil(year, unsigned(month), unsigned(day));
    return days * 86400 + hour * 3600 + minute * 60 + second - offset;
}

std::optional<model::Time> decodeTime(std::string_view text)
{
    text = trimmed(text);
    if (text.find('-') != std::string_view::npos && text.find(':') != std::string_view::npos)
        return decodeIsoTime(text);
    if (text.size() >= 10 && text[4] == '-')
        return decodeIsoTime(text);
    const std::optional<std::string> bytes = decodeBase64(text);
    if (!bytes || bytes->size() != 8)
        return std::nullopt;
    const int64_t seconds = int64_t(loadU64(*bytes));
    if (seconds < std::numeric_limits<int64_t>::min() + UnixEpochOffset)
        return std::numeric_limits<int64_t>::min();
    return seconds - UnixEpochOffset;
}

std::string encodeUuid(const model::Uuid& uuid)
{
    return encodeBase64(std::string_view(reinterpret_cast<const char*>(uuid.bytes.data()), uuid.bytes.size()));
}

std::optional<model::Uuid> decodeUuid(std::string_view text)
{
    const std::optional<std::string> bytes = decodeBase64(trimmed(text));
    if (!bytes || bytes->size() != 16)
        return std::nullopt;
    model::Uuid uuid;
    for (size_t i = 0; i < 16; ++i)
        uuid.bytes[i] = uint8_t((*bytes)[i]);
    return uuid;
}

std::string encodeBool(bool value)
{
    return value ? "True" : "False";
}

std::optional<bool> decodeBool(std::string_view text)
{
    text = trimmed(text);
    if (equalsIgnoringCase(text, "true") || text == "1")
        return true;
    if (equalsIgnoringCase(text, "false") || text == "0")
        return false;
    return std::nullopt;
}

std::optional<int64_t> decodeInteger(std::string_view text)
{
    text = trimmed(text);
    if (!text.empty() && text.front() == '+')
        text.remove_prefix(1);
    int64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc() || end != text.data() + text.size() || text.empty())
        return std::nullopt;
    return value;
}

bool equalsIgnoringCase(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char x = a[i];
        char y = b[i];
        if (x >= 'A' && x <= 'Z')
            x = char(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z')
            y = char(y - 'A' + 'a');
        if (x != y)
            return false;
    }
    return true;
}

std::string_view trimmed(std::string_view text)
{
    while (!text.empty() && isSpace(text.front()))
        text.remove_prefix(1);
    while (!text.empty() && isSpace(text.back()))
        text.remove_suffix(1);
    return text;
}

} // namespace passwords::kdbx
