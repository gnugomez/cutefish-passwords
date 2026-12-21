// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <botan/secmem.h>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

// The keys a file's master seed and transformed key give, and the stream of
// HMAC-authenticated blocks that carries the encrypted payload.
namespace passwords::kdbx {

struct FileKeys
{
    // SHA-256(master seed, transformed key): the payload cipher's key.
    Botan::secure_vector<uint8_t> cipherKey;
    // SHA-512(master seed, transformed key, 0x01): what each block's key
    // is derived from.
    Botan::secure_vector<uint8_t> hmacKey;
};

FileKeys deriveFileKeys(std::string_view masterSeed, const std::array<uint8_t, 32>& transformedKey);

// The HMAC-SHA-256 of the header bytes, under the header's block key.
std::array<uint8_t, 32> headerHmac(const FileKeys& keys, std::string_view header);

// Joins the blocks that follow the header after checking every block's
// HMAC. Throws a FormatError (Corrupted), also for bytes after the last
// (empty) block.
std::string readBlocks(std::string_view data, const FileKeys& keys);
std::string writeBlocks(std::string_view payload, const FileKeys& keys);

} // namespace passwords::kdbx
