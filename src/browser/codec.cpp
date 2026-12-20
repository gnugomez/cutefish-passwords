// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/codec.h"

#include <botan/hash.h>

#include <memory>

namespace passwords::browser {

static constexpr std::string_view kStandardAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static constexpr std::string_view kUrlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static std::string encode(std::string_view bytes, std::string_view alphabet, bool pad)
{
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    size_t i = 0;
    for (; i + 3 <= bytes.size(); i += 3) {
        const uint32_t block = uint32_t(uint8_t(bytes[i])) << 16 | uint32_t(uint8_t(bytes[i + 1])) << 8
                | uint32_t(uint8_t(bytes[i + 2]));
        out.push_back(alphabet[block >> 18 & 63]);
        out.push_back(alphabet[block >> 12 & 63]);
        out.push_back(alphabet[block >> 6 & 63]);
        out.push_back(alphabet[block & 63]);
    }
    const size_t rest = bytes.size() - i;
    if (rest == 1) {
        const uint32_t block = uint32_t(uint8_t(bytes[i])) << 16;
        out.push_back(alphabet[block >> 18 & 63]);
        out.push_back(alphabet[block >> 12 & 63]);
        if (pad)
            out += "==";
    } else if (rest == 2) {
        const uint32_t block = uint32_t(uint8_t(bytes[i])) << 16 | uint32_t(uint8_t(bytes[i + 1])) << 8;
        out.push_back(alphabet[block >> 18 & 63]);
        out.push_back(alphabet[block >> 12 & 63]);
        out.push_back(alphabet[block >> 6 & 63]);
        if (pad)
            out.push_back('=');
    }
    return out;
}

static int indexIn(std::string_view alphabet, char c)
{
    const size_t position = alphabet.find(c);
    return position == std::string_view::npos ? -1 : int(position);
}

// `text` without padding.
static std::optional<std::string> decode(std::string_view text, std::string_view alphabet)
{
    if (text.size() % 4 == 1)
        return std::nullopt;
    std::string out;
    out.reserve(text.size() / 4 * 3 + 2);
    uint32_t block = 0;
    int bits = 0;
    for (char c : text) {
        const int value = indexIn(alphabet, c);
        if (value < 0)
            return std::nullopt;
        block = block << 6 | uint32_t(value);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(char(block >> bits & 0xff));
        }
    }
    // The bits left over must be zero, so that each value has one spelling.
    if (bits > 0 && (block & ((1u << bits) - 1)) != 0)
        return std::nullopt;
    return out;
}

std::string encodeBase64(std::string_view bytes)
{
    return encode(bytes, kStandardAlphabet, true);
}

std::optional<std::string> decodeBase64(std::string_view text)
{
    if (text.size() % 4 != 0)
        return std::nullopt;
    size_t padding = 0;
    while (padding < 2 && padding < text.size() && text[text.size() - 1 - padding] == '=')
        ++padding;
    return decode(text.substr(0, text.size() - padding), kStandardAlphabet);
}

std::string encodeBase64Url(std::string_view bytes)
{
    return encode(bytes, kUrlAlphabet, false);
}

std::optional<std::string> decodeBase64Url(std::string_view text)
{
    if (!text.empty() && text.back() == '=') {
        if (text.size() % 4 != 0)
            return std::nullopt;
        size_t padding = 0;
        while (padding < 2 && text[text.size() - 1 - padding] == '=')
            ++padding;
        text.remove_suffix(padding);
        if (text.size() % 4 == 0)
            return std::nullopt;
    }
    return decode(text, kUrlAlphabet);
}

std::string encodeHex(std::string_view bytes)
{
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (char c : bytes) {
        out.push_back(digits[uint8_t(c) >> 4]);
        out.push_back(digits[uint8_t(c) & 15]);
    }
    return out;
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

std::string uuidToHex(const model::Uuid& uuid)
{
    return encodeHex(std::string_view(reinterpret_cast<const char*>(uuid.bytes.data()), uuid.bytes.size()));
}

std::optional<model::Uuid> uuidFromHex(std::string_view text)
{
    if (text.size() != 32)
        return std::nullopt;
    model::Uuid uuid;
    for (size_t i = 0; i < 16; ++i) {
        const int high = hexValue(text[2 * i]);
        const int low = hexValue(text[2 * i + 1]);
        if (high < 0 || low < 0)
            return std::nullopt;
        uuid.bytes[i] = uint8_t(high << 4 | low);
    }
    return uuid;
}

std::array<uint8_t, 32> sha256(std::string_view bytes)
{
    const std::unique_ptr<Botan::HashFunction> hash = Botan::HashFunction::create_or_throw("SHA-256");
    hash->update(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    std::array<uint8_t, 32> out{};
    hash->final(out.data());
    return out;
}

std::string sha256Bytes(std::string_view bytes)
{
    const std::array<uint8_t, 32> digest = sha256(bytes);
    return std::string(reinterpret_cast<const char*>(digest.data()), digest.size());
}

bool constantTimeEquals(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    uint8_t difference = 0;
    for (size_t i = 0; i < a.size(); ++i)
        difference |= uint8_t(a[i]) ^ uint8_t(b[i]);
    return difference == 0;
}

} // namespace passwords::browser
