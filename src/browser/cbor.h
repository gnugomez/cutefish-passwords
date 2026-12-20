// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

// Just enough RFC 8949 CBOR to write what an authenticator returns. Every
// item is written in its shortest form; the caller writes map keys in the
// canonical order.
namespace passwords::browser::cbor {

void appendInteger(std::string& out, int64_t value);
void appendBytes(std::string& out, std::string_view bytes);
void appendText(std::string& out, std::string_view text);
void appendMap(std::string& out, size_t pairs);

} // namespace passwords::browser::cbor
