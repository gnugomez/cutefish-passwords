// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/envelope.h"

#include "browser/codec.h"

#include <botan/sodium.h>

#include <algorithm>

namespace passwords::browser::envelope {

KeyPair::~KeyPair()
{
    Botan::Sodium::sodium_memzero(secretKey.data(), secretKey.size());
}

KeyPair generateKeyPair()
{
    KeyPair pair;
    Botan::Sodium::crypto_box_keypair(pair.publicKey.data(), pair.secretKey.data());
    return pair;
}

KeyPair keyPairFromSecret(const SecretKey& secretKey)
{
    KeyPair pair;
    pair.secretKey = secretKey;
    Botan::Sodium::crypto_scalarmult_curve25519_base(pair.publicKey.data(), pair.secretKey.data());
    return pair;
}

std::string seal(std::string_view plaintext, const Nonce& nonce, const PublicKey& theirs, const SecretKey& ours)
{
    std::string box(plaintext.size() + kMacBytes, '\0');
    Botan::Sodium::crypto_box_easy(reinterpret_cast<uint8_t*>(box.data()),
                                   reinterpret_cast<const uint8_t*>(plaintext.data()),
                                   plaintext.size(),
                                   nonce.data(),
                                   theirs.data(),
                                   ours.data());
    return box;
}

std::optional<std::string> open(std::string_view box, const Nonce& nonce, const PublicKey& theirs, const SecretKey& ours)
{
    if (box.size() < kMacBytes)
        return std::nullopt;
    std::string plaintext(box.size() - kMacBytes, '\0');
    const int result = Botan::Sodium::crypto_box_open_easy(reinterpret_cast<uint8_t*>(plaintext.data()),
                                                           reinterpret_cast<const uint8_t*>(box.data()),
                                                           box.size(),
                                                           nonce.data(),
                                                           theirs.data(),
                                                           ours.data());
    if (result != 0)
        return std::nullopt;
    return plaintext;
}

Nonce increment(const Nonce& nonce)
{
    Nonce next = nonce;
    Botan::Sodium::sodium_increment(next.data(), next.size());
    return next;
}

template<typename Array>
static std::optional<Array> fixedFromBase64(std::string_view text)
{
    const std::optional<std::string> bytes = decodeBase64(text);
    if (!bytes || bytes->size() != Array().size())
        return std::nullopt;
    Array out{};
    std::copy(bytes->begin(), bytes->end(), out.begin());
    return out;
}

std::optional<Nonce> nonceFromBase64(std::string_view text)
{
    return fixedFromBase64<Nonce>(text);
}

std::optional<PublicKey> publicKeyFromBase64(std::string_view text)
{
    return fixedFromBase64<PublicKey>(text);
}

std::string toBase64(const Nonce& nonce)
{
    return encodeBase64(std::string_view(reinterpret_cast<const char*>(nonce.data()), nonce.size()));
}

std::string toBase64(const PublicKey& key)
{
    return encodeBase64(std::string_view(reinterpret_cast<const char*>(key.data()), key.size()));
}

} // namespace passwords::browser::envelope
