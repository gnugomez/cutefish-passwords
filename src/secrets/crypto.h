// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The Secret Service's "dh-ietf1024-sha256-aes128-cbc-pkcs7" transfer
// algorithm: Diffie-Hellman over the 1024-bit MODP group of RFC 2409
// ("Second Oakley Group", generator 2), the shared value padded to the
// prime's 128 bytes and digested by HKDF-SHA256 with no salt and no info
// into a 16-byte key, and secrets in AES-128-CBC with PKCS#7 padding and
// the 16-byte IV in the secret's parameters. Public values travel as
// unsigned big-endian integers. Both sides use it: the provider and the
// importer, which is a client of another provider.
namespace passwords::secrets::crypto {

using Bytes = std::vector<uint8_t>;

inline constexpr size_t kKeySize = 16;
inline constexpr size_t kIvSize = 16;
inline constexpr size_t kGroupSize = 128;

class DhKeyPair
{
public:
    // A new private value from the system's generator.
    static DhKeyPair generate();
    // From a given private value, big-endian: for known-answer tests.
    static DhKeyPair fromPrivateValue(const Bytes& privateValue);

    DhKeyPair(DhKeyPair&&) noexcept;
    DhKeyPair& operator=(DhKeyPair&&) noexcept;
    ~DhKeyPair();

    // 128 bytes, big-endian, leading zeros kept.
    Bytes publicValue() const;
    // The shared value, padded to 128 bytes; nullopt when the peer's value
    // is not in the group (0, 1, p-1, p or more, or longer than the prime).
    std::optional<Bytes> agree(const Bytes& peerPublicValue) const;
    // The session key from agree(); nullopt as there.
    std::optional<Bytes> deriveKey(const Bytes& peerPublicValue) const;

private:
    struct Private;
    explicit DhKeyPair(std::unique_ptr<Private> d);

    std::unique_ptr<Private> d;
};

// RFC 5869 with SHA-256; an empty salt is the RFC's string of zeros.
Bytes hkdfSha256(const Bytes& inputKey, const Bytes& salt, const Bytes& info, size_t length);

// AES-128-CBC with PKCS#7 padding. Nullopt for a key or IV of the wrong
// size, and when decrypting, for a length that is not whole blocks or a
// padding that does not check.
std::optional<Bytes> encrypt(const Bytes& key, const Bytes& iv, std::string_view plaintext);
std::optional<std::string> decrypt(const Bytes& key, const Bytes& iv, const Bytes& ciphertext);

Bytes randomBytes(size_t count);

} // namespace passwords::secrets::crypto
