// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/kdbx.h"

#include <string>
#include <string_view>

// The unencrypted start of a KDBX 4 file: signatures, version and the
// fields that say how the rest is encrypted.
namespace passwords::kdbx {

inline constexpr size_t MaxHeaderFieldSize = 1024 * 1024;
inline constexpr size_t MaxHeaderSize = 4 * 1024 * 1024;

struct OuterHeader
{
    uint16_t minorVersion = 1;
    model::Cipher cipher = model::Cipher::ChaCha20;
    model::Compression compression = model::Compression::Gzip;
    std::string masterSeed;
    std::string encryptionIv;
    KdfParameters kdf;
    std::string publicCustomData;
    // The bytes from the signature through the end-of-header field.
    std::string_view bytes;
};

size_t ivLength(model::Cipher cipher);

// Throws a FormatError: NotKdbx, UnsupportedVersion, NewerVersion, UnsupportedCipher,
// UnsupportedKdf or Corrupted.
OuterHeader parseOuterHeader(std::string_view file);
// Everything through the end-of-header field; bytes is ignored.
std::string serializeOuterHeader(const OuterHeader& header);

} // namespace passwords::kdbx
