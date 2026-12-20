// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// The browser protocol's encrypted envelope: NaCl crypto_box
// (Curve25519, XSalsa20, Poly1305) over JSON text, with a 24-byte nonce
// the receiver answers with incremented.
namespace passwords::browser::envelope {

inline constexpr size_t kKeyBytes = 32;
inline constexpr size_t kNonceBytes = 24;
inline constexpr size_t kMacBytes = 16;

using PublicKey = std::array<uint8_t, kKeyBytes>;
using SecretKey = std::array<uint8_t, kKeyBytes>;
using Nonce = std::array<uint8_t, kNonceBytes>;

struct KeyPair
{
    // The secret key is wiped.
    ~KeyPair();

    PublicKey publicKey{};
    SecretKey secretKey{};
};

// From the system's generator.
KeyPair generateKeyPair();
// The pair whose secret key is `secretKey`; for tests.
KeyPair keyPairFromSecret(const SecretKey& secretKey);

// MAC then ciphertext, as crypto_box_easy.
std::string seal(std::string_view plaintext, const Nonce& nonce, const PublicKey& theirs, const SecretKey& ours);
// Nullopt when the box is too short or does not authenticate.
std::optional<std::string> open(std::string_view box, const Nonce& nonce, const PublicKey& theirs, const SecretKey& ours);

// The nonce plus one, read as a little-endian number, as sodium_increment.
Nonce increment(const Nonce& nonce);

std::optional<Nonce> nonceFromBase64(std::string_view text);
std::optional<PublicKey> publicKeyFromBase64(std::string_view text);
std::string toBase64(const Nonce& nonce);
std::string toBase64(const PublicKey& key);

} // namespace passwords::browser::envelope
