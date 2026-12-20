// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/kdf.h"

#include "kdbx/bytes.h"

#include <string_view>

namespace passwords::kdbx {

using namespace std::string_view_literals;

static constexpr std::string_view Argon2dUuid = "\xEF\x63\x6D\xDF\x8C\x29\x44\x4B\x91\xF7\xA9\xA4\x03\xE3\x0A\x0C"sv;
static constexpr std::string_view Argon2idUuid = "\x9E\x29\x8B\x19\x56\xDB\x47\x73\xB2\x3D\xFC\x3E\xC6\xF0\xA1\xE6"sv;
static constexpr std::string_view AesKdfUuid = "\xC9\xD9\xF3\x9A\x62\x8A\x44\x60\xBF\x74\x0D\x08\xC1\x8A\x4F\xEA"sv;
// The same AES-KDF under the identifier some programs write.
static constexpr std::string_view AesKdfAlternateUuid = "\x7C\x02\xBB\x82\x79\xA7\x4A\xC0\x92\x7D\x11\x4A\x00\x64\x82\x38"sv;

static constexpr std::string_view UuidKey = "$UUID";
static constexpr std::string_view SaltKey = "S";
static constexpr std::string_view ParallelismKey = "P";
static constexpr std::string_view MemoryKey = "M";
static constexpr std::string_view IterationsKey = "I";
static constexpr std::string_view VersionKey = "V";
static constexpr std::string_view SecretKey = "K";
static constexpr std::string_view AssociatedDataKey = "A";
static constexpr std::string_view RoundsKey = "R";

static constexpr uint32_t Argon2Version10 = 0x10;
static constexpr uint32_t Argon2Version13 = 0x13;

static uint64_t require64(std::optional<uint64_t> value, const char* what)
{
    if (!value)
        fail(ErrorCode::Corrupted, std::string("KDF parameters without ") + what);
    return *value;
}

KdfParameters kdfFromDictionary(const VariantDictionary& dictionary)
{
    const std::optional<std::string> uuid = dictionary.bytes(UuidKey);
    if (!uuid)
        fail(ErrorCode::Corrupted, "KDF parameters without an identifier");

    KdfParameters parameters;
    if (*uuid == AesKdfUuid || *uuid == AesKdfAlternateUuid) {
        parameters.type = KdfType::AesKdf;
        parameters.iterations = require64(dictionary.uint64(RoundsKey), "rounds");
        const std::optional<std::string> seed = dictionary.bytes(SaltKey);
        if (!seed)
            fail(ErrorCode::Corrupted, "KDF parameters without a seed");
        parameters.seed = *seed;
        parameters.memoryBytes = 0;
        parameters.parallelism = 0;
        parameters.argon2Version = 0;
        validateKdf(parameters);
        return parameters;
    }

    if (*uuid == Argon2dUuid)
        parameters.type = KdfType::Argon2d;
    else if (*uuid == Argon2idUuid)
        parameters.type = KdfType::Argon2id;
    else
        fail(ErrorCode::UnsupportedKdf, "unknown key derivation function");

    const std::optional<std::string> salt = dictionary.bytes(SaltKey);
    if (!salt)
        fail(ErrorCode::Corrupted, "KDF parameters without a salt");
    parameters.seed = *salt;
    parameters.iterations = require64(dictionary.uint64(IterationsKey), "iterations");
    parameters.memoryBytes = require64(dictionary.uint64(MemoryKey), "memory");
    const std::optional<uint32_t> parallelism = dictionary.uint32(ParallelismKey);
    if (!parallelism)
        fail(ErrorCode::Corrupted, "KDF parameters without parallelism");
    parameters.parallelism = *parallelism;
    const std::optional<uint32_t> version = dictionary.uint32(VersionKey);
    if (!version)
        fail(ErrorCode::Corrupted, "KDF parameters without a version");
    parameters.argon2Version = *version;

    // These would have to survive a save, and the parameters have no place
    // for them, so a file that uses them is not opened.
    const std::optional<std::string> secret = dictionary.bytes(SecretKey);
    const std::optional<std::string> associated = dictionary.bytes(AssociatedDataKey);
    if ((secret && !secret->empty()) || (associated && !associated->empty()))
        fail(ErrorCode::UnsupportedKdf, "Argon2 with a secret key or associated data");

    validateKdf(parameters);
    return parameters;
}

VariantDictionary kdfToDictionary(const KdfParameters& parameters)
{
    VariantDictionary dictionary;
    switch (parameters.type) {
    case KdfType::AesKdf:
        dictionary.setBytes(UuidKey, AesKdfUuid);
        dictionary.setUInt64(RoundsKey, parameters.iterations);
        dictionary.setBytes(SaltKey, parameters.seed);
        return dictionary;
    case KdfType::Argon2d:
        dictionary.setBytes(UuidKey, Argon2dUuid);
        break;
    case KdfType::Argon2id:
        dictionary.setBytes(UuidKey, Argon2idUuid);
        break;
    }
    dictionary.setBytes(SaltKey, parameters.seed);
    dictionary.setUInt32(ParallelismKey, parameters.parallelism);
    dictionary.setUInt64(MemoryKey, parameters.memoryBytes);
    dictionary.setUInt64(IterationsKey, parameters.iterations);
    dictionary.setUInt32(VersionKey, parameters.argon2Version);
    return dictionary;
}

void validateKdf(const KdfParameters& parameters)
{
    if (parameters.type == KdfType::AesKdf) {
        if (parameters.seed.size() != 32)
            fail(ErrorCode::UnsupportedKdf, "AES-KDF seed is not 32 bytes");
        if (parameters.iterations == 0 || parameters.iterations > MaxAesKdfRounds)
            fail(ErrorCode::UnsupportedKdf, "AES-KDF rounds out of bounds");
        return;
    }

    if (parameters.seed.size() < MinArgon2SaltLength || parameters.seed.size() > MaxArgon2SaltLength)
        fail(ErrorCode::UnsupportedKdf, "Argon2 salt length out of bounds");
    if (parameters.argon2Version != Argon2Version10 && parameters.argon2Version != Argon2Version13)
        fail(ErrorCode::UnsupportedKdf, "unknown Argon2 version");
    if (parameters.parallelism == 0 || parameters.parallelism > MaxArgon2Parallelism)
        fail(ErrorCode::UnsupportedKdf, "Argon2 parallelism out of bounds");
    if (parameters.memoryBytes > MaxArgon2MemoryBytes)
        fail(ErrorCode::UnsupportedKdf, "Argon2 memory above the limit");
    if (parameters.memoryBytes / 1024 < 8ull * parameters.parallelism)
        fail(ErrorCode::UnsupportedKdf, "Argon2 memory below the minimum");
    if (parameters.iterations == 0)
        fail(ErrorCode::UnsupportedKdf, "Argon2 with no passes");
    if (parameters.iterations > MaxArgon2WorkBytes / parameters.memoryBytes)
        fail(ErrorCode::UnsupportedKdf, "Argon2 work above the limit");
}

} // namespace passwords::kdbx
