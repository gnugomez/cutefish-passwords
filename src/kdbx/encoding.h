// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <optional>
#include <string>
#include <string_view>

// How values are written as text in the XML of a KDBX 4 file.
namespace passwords::kdbx {

std::string encodeBase64(std::string_view bytes);
// Whitespace is ignored; nullopt for anything else that is not base64.
std::optional<std::string> decodeBase64(std::string_view text);

std::string encodeHex(std::string_view bytes);
// Whitespace is ignored; nullopt for an odd count or a non-hex character.
std::optional<std::string> decodeHex(std::string_view text);

// Base64 of a little-endian count of seconds since 0001-01-01T00:00:00Z.
std::string encodeTime(model::Time time);
// Also accepts ISO 8601 text, as older files have.
std::optional<model::Time> decodeTime(std::string_view text);

std::string encodeUuid(const model::Uuid& uuid);
std::optional<model::Uuid> decodeUuid(std::string_view text);

std::string encodeBool(bool value);
std::optional<bool> decodeBool(std::string_view text);

std::optional<int64_t> decodeInteger(std::string_view text);

// ASCII only, for names and keywords.
bool equalsIgnoringCase(std::string_view a, std::string_view b);
std::string_view trimmed(std::string_view text);

} // namespace passwords::kdbx
