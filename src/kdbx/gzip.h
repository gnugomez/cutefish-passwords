// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string>
#include <string_view>

namespace passwords::kdbx {

// A payload that inflates past this is refused.
inline constexpr size_t MaxDecompressedSize = 512 * 1024 * 1024;

// Throws a FormatError (Corrupted) for a damaged stream or one that
// inflates past the limit.
std::string gunzip(std::string_view compressed);
std::string gzip(std::string_view data);

} // namespace passwords::kdbx
