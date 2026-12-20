// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// Text encodings of bytes, as the browser protocol uses them. Every decoder
// is strict: one spelling per value, nothing ignored.
namespace passwords::browser {

// RFC 4648 base 64 with padding.
std::string encodeBase64(std::string_view bytes);
// Padded, with zero bits after the last character; nullopt for anything else.
std::optional<std::string> decodeBase64(std::string_view text);

// RFC 4648 base 64 with the URL alphabet and no padding.
std::string encodeBase64Url(std::string_view bytes);
// Unpadded, or padded as base 64 would be, with zero trailing bits.
std::optional<std::string> decodeBase64Url(std::string_view text);

std::string encodeHex(std::string_view bytes);

// Lower case hex of the 16 bytes, no dashes.
std::string uuidToHex(const model::Uuid& uuid);
// 32 hex digits in either case; nullopt otherwise.
std::optional<model::Uuid> uuidFromHex(std::string_view text);

std::array<uint8_t, 32> sha256(std::string_view bytes);
std::string sha256Bytes(std::string_view bytes);

// Equal sizes and bytes, in time that depends only on the sizes.
bool constantTimeEquals(std::string_view a, std::string_view b);

} // namespace passwords::browser
