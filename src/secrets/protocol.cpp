// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/protocol.h"

namespace passwords::secrets::protocol {

namespace {

constexpr char kHex[] = "0123456789abcdef";

int hexValue(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

} // namespace

std::string uuidToHex(const model::Uuid& uuid)
{
    std::string text;
    text.reserve(32);
    for (const uint8_t byte : uuid.bytes) {
        text += kHex[byte >> 4];
        text += kHex[byte & 0xf];
    }
    return text;
}

std::optional<model::Uuid> uuidFromHex(std::string_view hex)
{
    if (hex.size() != 32)
        return std::nullopt;
    model::Uuid uuid;
    for (size_t i = 0; i < 16; ++i) {
        const int high = hexValue(hex[2 * i]);
        const int low = hexValue(hex[2 * i + 1]);
        if (high < 0 || low < 0)
            return std::nullopt;
        uuid.bytes[i] = uint8_t(high << 4 | low);
    }
    return uuid;
}

std::string uuidToBraced(const model::Uuid& uuid)
{
    const std::string hex = uuidToHex(uuid);
    return "{" + hex.substr(0, 8) + "-" + hex.substr(8, 4) + "-" + hex.substr(12, 4) + "-" + hex.substr(16, 4) + "-"
         + hex.substr(20) + "}";
}

std::optional<model::Uuid> uuidFromText(std::string_view text)
{
    if (text.size() >= 2 && text.front() == '{' && text.back() == '}')
        text = text.substr(1, text.size() - 2);
    std::string hex;
    for (const char c : text) {
        if (c != '-')
            hex += c;
    }
    if (text.size() != 32 && text.size() != 36)
        return std::nullopt;
    if (text.size() == 36 && (text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-'))
        return std::nullopt;
    return uuidFromHex(hex);
}

std::string encodePathElement(std::string_view text)
{
    std::string element;
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') || (byte >= '0' && byte <= '9')) {
            element += c;
        } else {
            element += '_';
            element += kHex[byte >> 4];
            element += kHex[byte & 0xf];
        }
    }
    return element.empty() ? std::string("_") : element;
}

} // namespace passwords::secrets::protocol
