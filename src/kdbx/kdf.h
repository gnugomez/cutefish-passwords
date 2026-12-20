// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/kdbx.h"
#include "kdbx/variant_dictionary.h"

// The KDF parameters as the outer header stores them, and the bounds a
// file's parameters must keep for this code to run them.
namespace passwords::kdbx {

// Argon2 memory above this is refused rather than allocated.
inline constexpr uint64_t MaxArgon2MemoryBytes = 4ull * 1024 * 1024 * 1024;
// Memory times passes: about 256 passes over 1 GiB.
inline constexpr uint64_t MaxArgon2WorkBytes = 1ull << 38;
inline constexpr uint32_t MaxArgon2Parallelism = 1024;
inline constexpr uint64_t MaxAesKdfRounds = 1ull << 32;
inline constexpr size_t MinArgon2SaltLength = 8;
inline constexpr size_t MaxArgon2SaltLength = 1024;

// Throws a FormatError: UnsupportedKdf for an unknown KDF or parameters
// out of bounds, Corrupted for a malformed dictionary.
KdfParameters kdfFromDictionary(const VariantDictionary& dictionary);
VariantDictionary kdfToDictionary(const KdfParameters& parameters);

// Throws a FormatError (UnsupportedKdf) when the parameters are out of
// the bounds above.
void validateKdf(const KdfParameters& parameters);

} // namespace passwords::kdbx
