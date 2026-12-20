// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/crypto.h"

#include <botan/bigint.h>
#include <botan/cipher_mode.h>
#include <botan/dh.h>
#include <botan/dl_group.h>
#include <botan/exceptn.h>
#include <botan/kdf.h>
#include <botan/mem_ops.h>
#include <botan/pubkey.h>
#include <botan/system_rng.h>

namespace passwords::secrets::crypto {

namespace {

const Botan::DL_Group& group()
{
    static const Botan::DL_Group instance = Botan::DL_Group::from_name("modp/ietf/1024");
    return instance;
}

Bytes toBytes(const Botan::secure_vector<uint8_t>& data)
{
    return Bytes(data.begin(), data.end());
}

} // namespace

struct DhKeyPair::Private
{
    std::unique_ptr<Botan::DH_PrivateKey> key;
};

DhKeyPair::DhKeyPair(std::unique_ptr<Private> d)
    : d(std::move(d))
{
}

DhKeyPair::DhKeyPair(DhKeyPair&&) noexcept = default;
DhKeyPair& DhKeyPair::operator=(DhKeyPair&&) noexcept = default;
DhKeyPair::~DhKeyPair() = default;

DhKeyPair DhKeyPair::generate()
{
    auto d = std::make_unique<Private>();
    d->key = std::make_unique<Botan::DH_PrivateKey>(Botan::system_rng(), group());
    return DhKeyPair(std::move(d));
}

DhKeyPair DhKeyPair::fromPrivateValue(const Bytes& privateValue)
{
    auto d = std::make_unique<Private>();
    d->key = std::make_unique<Botan::DH_PrivateKey>(group(), Botan::BigInt::from_bytes(privateValue));
    return DhKeyPair(std::move(d));
}

Bytes DhKeyPair::publicValue() const
{
    const Botan::BigInt value = Botan::BigInt::from_bytes(d->key->public_value());
    Bytes bytes(kGroupSize);
    value.serialize_to(bytes);
    return bytes;
}

std::optional<Bytes> DhKeyPair::agree(const Bytes& peerPublicValue) const
{
    if (peerPublicValue.empty() || peerPublicValue.size() > kGroupSize)
        return std::nullopt;
    const Botan::BigInt peer = Botan::BigInt::from_bytes(peerPublicValue);
    const Botan::BigInt& p = group().get_p();
    if (peer <= 1 || peer >= p - 1)
        return std::nullopt;
    try {
        Botan::PK_Key_Agreement agreement(*d->key, Botan::system_rng(), "Raw");
        const Botan::SymmetricKey shared = agreement.derive_key(0, peerPublicValue);
        const Botan::BigInt value = Botan::BigInt::from_bytes(shared.bits_of());
        Bytes padded(kGroupSize);
        value.serialize_to(padded);
        return padded;
    } catch (const Botan::Exception&) {
        return std::nullopt;
    }
}

std::optional<Bytes> DhKeyPair::deriveKey(const Bytes& peerPublicValue) const
{
    std::optional<Bytes> shared = agree(peerPublicValue);
    if (!shared)
        return std::nullopt;
    Bytes key = hkdfSha256(*shared, {}, {}, kKeySize);
    Botan::secure_scrub_memory(shared->data(), shared->size());
    return key;
}

Bytes hkdfSha256(const Bytes& inputKey, const Bytes& salt, const Bytes& info, size_t length)
{
    const auto kdf = Botan::KDF::create_or_throw("HKDF(SHA-256)");
    return toBytes(kdf->derive_key(length, inputKey, salt, info));
}

std::optional<Bytes> encrypt(const Bytes& key, const Bytes& iv, std::string_view plaintext)
{
    if (key.size() != kKeySize || iv.size() != kIvSize)
        return std::nullopt;
    const auto cipher = Botan::Cipher_Mode::create_or_throw("AES-128/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
    cipher->set_key(key);
    cipher->start(iv);
    Botan::secure_vector<uint8_t> buffer(plaintext.begin(), plaintext.end());
    cipher->finish(buffer);
    return toBytes(buffer);
}

std::optional<std::string> decrypt(const Bytes& key, const Bytes& iv, const Bytes& ciphertext)
{
    if (key.size() != kKeySize || iv.size() != kIvSize || ciphertext.empty() || ciphertext.size() % 16 != 0)
        return std::nullopt;
    const auto cipher = Botan::Cipher_Mode::create_or_throw("AES-128/CBC/PKCS7", Botan::Cipher_Dir::Decryption);
    cipher->set_key(key);
    cipher->start(iv);
    Botan::secure_vector<uint8_t> buffer(ciphertext.begin(), ciphertext.end());
    try {
        cipher->finish(buffer);
    } catch (const Botan::Exception&) {
        return std::nullopt;
    }
    return std::string(buffer.begin(), buffer.end());
}

Bytes randomBytes(size_t count)
{
    Bytes bytes(count);
    Botan::system_rng().randomize(bytes);
    return bytes;
}

} // namespace passwords::secrets::crypto
