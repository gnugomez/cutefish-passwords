// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Reading and writing KDBX 4 files. Nothing here touches the disk, the
// clock aside from what it is given, or the toolkit: bytes in, a database
// out, and back.
namespace passwords::kdbx {

enum class ErrorCode {
    None,
    // Not a KDBX file at all.
    NotKdbx,
    // KDBX older than 4.0, or the format before KDBX.
    UnsupportedVersion,
    // KDBX newer than this code knows.
    NewerVersion,
    UnsupportedCipher,
    UnsupportedKdf,
    // The header's authentication failed: the password or key file is wrong.
    WrongKey,
    // Truncated, a block failed its authentication, or the content is not
    // what the format allows.
    Corrupted,
};

struct Error
{
    ErrorCode code = ErrorCode::None;
    // For a log, in English; what the user is told comes from the code.
    std::string detail;

    explicit operator bool() const { return code != ErrorCode::None; }
};

template <typename T>
struct Result
{
    std::optional<T> value;
    Error error;

    explicit operator bool() const { return value.has_value(); }
};

// What the user unlocks with: a password, a key file, a hardware key's
// response, or any of them together.
class CompositeKey
{
public:
    CompositeKey() = default;
    CompositeKey(const CompositeKey&) = default;
    CompositeKey& operator=(const CompositeKey&) = default;

    // A password of any length, the empty one included, counts as given.
    void setPassword(std::string_view password);
    void clearPassword();
    // The key file's bytes, in any of the formats a key file comes in.
    // False when the bytes are a key file of a known format that is damaged.
    bool setKeyFile(std::string_view bytes);
    void clearKeyFile();
    // What a hardware key answered to hardwareChallenge() of the KDF
    // parameters this key is derived with (20 bytes of HMAC-SHA1). It is
    // only good for that seed: a key derived with another seed needs that
    // seed's response.
    void setChallengeResponse(std::string_view response);
    void clearChallengeResponse();
    bool hasChallengeResponse() const { return m_response.has_value(); }

    bool isEmpty() const { return !m_password && !m_keyFile && !m_response; }
    bool hasPassword() const { return m_password.has_value(); }
    bool hasKeyFile() const { return m_keyFile.has_value(); }
    // Whether `password` is the one given, compared by its hash in
    // constant time; false when none was given.
    bool matchesPassword(std::string_view password) const;
    // SHA-256 over the hashes of the parts given: password, key file, then
    // the SHA-256 of the response, the order other programs use.
    std::array<uint8_t, 32> hash() const;
    // The password's and the key file's hashes as bytes, to keep them aside
    // while a database is locked; never the response, which is good for one
    // seed only. The caller wipes them.
    std::string parts() const;
    // Takes back what parts() gave, the response left as it is; false, with
    // nothing changed, for anything else.
    bool setParts(std::string_view parts);
    // Overwrites the hashes held.
    void clear();
    ~CompositeKey();

private:
    std::optional<std::array<uint8_t, 32>> m_password;
    std::optional<std::array<uint8_t, 32>> m_keyFile;
    std::optional<std::array<uint8_t, 32>> m_response;
};

enum class KdfType { Argon2d, Argon2id, AesKdf };

// Argon2 memory above this is more than some devices that open the same
// file can spend on deriving the key (a phone's autofill extension runs
// with little memory): for a user interface to warn about.
inline constexpr uint64_t kRecommendedMaxArgon2Memory = 64ull * 1024 * 1024;
// Below these a guess costs an attacker little: Argon2 memory, Argon2 work
// (memory times passes), and AES-KDF rounds, which take no memory at all.
inline constexpr uint64_t kMinRecommendedArgon2Memory = 8ull * 1024 * 1024;
inline constexpr uint64_t kMinRecommendedArgon2Work = 256ull * 1024 * 1024;
inline constexpr uint64_t kMinRecommendedAesKdfRounds = 1'000'000;

struct KdfParameters
{
    KdfType type = KdfType::Argon2id;
    // 32 bytes for both kinds.
    std::string seed;
    // Argon2: passes; AES-KDF: rounds. createCalibrated() sets the passes
    // for about 0.75 seconds on the processor it runs on.
    uint64_t iterations = 20;
    // Argon2 only. As much as the devices that open the same file spare
    // (kRecommendedMaxArgon2Memory), which makes guessing on graphics
    // processors costly.
    uint64_t memoryBytes = kRecommendedMaxArgon2Memory;
    uint32_t parallelism = 2;
    uint32_t argon2Version = 0x13;

    // New parameters of the defaults above, with a random seed.
    static KdfParameters createDefault();
    // The defaults with the passes timed once per process on this
    // processor, at least 8: what a new database, or a stronger key
    // derivation, takes. The first call derives once (some tens of
    // milliseconds); later ones only take a new seed.
    static KdfParameters createCalibrated();
    // The same parameters with a new random seed of the same length.
    KdfParameters withNewSeed() const;
};

enum class KdfStrength {
    Fine,
    // Below the kMinRecommended* figures.
    Weak,
    // Argon2 memory above kRecommendedMaxArgon2Memory: some devices that
    // open the same file may fail to.
    Heavy,
};
KdfStrength kdfStrength(const KdfParameters& parameters);

// What a hardware key is challenged with for a database derived with
// these parameters: the KDF seed (the Argon2 salt, or the AES-KDF seed),
// for every KDF of KDBX 4. Its response goes into the composite key
// before the derivation (CompositeKey::setChallengeResponse()).
inline const std::string& hardwareChallenge(const KdfParameters& parameters)
{
    return parameters.seed;
}

// The composite key after the key derivation, which is the slow step, and
// the parameters it was derived with. Kept while a database is unlocked so
// that saving does not derive again.
struct TransformedKey
{
    KdfParameters kdf;
    std::array<uint8_t, 32> key{};

    void clear();
};

// A new key file in the XML version 2.0 form: 32 random bytes from the
// system's generator, in hex, checked by the first four bytes of their
// SHA-256.
std::string createKeyFile();

// Runs the key derivation: about a second, by design. Blocks; call it off
// the event loop.
Result<TransformedKey> deriveKey(const CompositeKey& key, const KdfParameters& parameters);

struct Opened
{
    model::Database database;
    TransformedKey key;
};

// Decrypts a whole file. Derives the key, so it blocks like deriveKey().
Result<Opened> read(std::string_view file, const CompositeKey& key);

// The KDF parameters of a file, read from its unencrypted header, so the
// caller can derive off the event loop and then call the overload below.
Result<KdfParameters> readKdfParameters(std::string_view file);
Result<model::Database> read(std::string_view file, const TransformedKey& key);

// Encrypts a whole file with new random seeds and nonces. Fast: the key is
// derived already. The transformed key's KDF parameters go into the header.
Result<std::string> write(const model::Database& database, const TransformedKey& key);

} // namespace passwords::kdbx
