// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/payload_cipher.h"

#include "kdbx/bytes.h"

#include <botan/cipher_mode.h>
#include <botan/stream_cipher.h>

namespace passwords::kdbx {

static const uint8_t* bytesOf(std::string_view text)
{
    return reinterpret_cast<const uint8_t*>(text.data());
}

static const char* modeName(model::Cipher cipher)
{
    return cipher == model::Cipher::Twofish ? "Twofish/CBC/PKCS7" : "AES-256/CBC/PKCS7";
}

static std::string streamCipher(const Botan::secure_vector<uint8_t>& key, std::string_view iv, std::string_view input)
{
    auto chacha = Botan::StreamCipher::create_or_throw("ChaCha(20)");
    chacha->set_key(key);
    chacha->set_iv(bytesOf(iv), iv.size());
    std::string output(input);
    chacha->cipher1(reinterpret_cast<uint8_t*>(output.data()), output.size());
    return output;
}

std::string decryptPayload(model::Cipher cipher, const Botan::secure_vector<uint8_t>& key, std::string_view iv,
                           std::string_view ciphertext)
{
    if (cipher == model::Cipher::ChaCha20)
        return streamCipher(key, iv, ciphertext);

    if (ciphertext.empty() || ciphertext.size() % 16 != 0)
        fail(ErrorCode::Corrupted, "encrypted payload of an impossible length");
    auto mode = Botan::Cipher_Mode::create_or_throw(modeName(cipher), Botan::Cipher_Dir::Decryption);
    mode->set_key(key);
    mode->start(bytesOf(iv), iv.size());
    Botan::secure_vector<uint8_t> buffer(bytesOf(ciphertext), bytesOf(ciphertext) + ciphertext.size());
    try {
        mode->finish(buffer);
    } catch (const std::exception&) {
        fail(ErrorCode::Corrupted, "encrypted payload with bad padding");
    }
    std::string plaintext(reinterpret_cast<const char*>(buffer.data()), buffer.size());
    return plaintext;
}

std::string encryptPayload(model::Cipher cipher, const Botan::secure_vector<uint8_t>& key, std::string_view iv,
                           std::string_view plaintext)
{
    if (cipher == model::Cipher::ChaCha20)
        return streamCipher(key, iv, plaintext);

    auto mode = Botan::Cipher_Mode::create_or_throw(modeName(cipher), Botan::Cipher_Dir::Encryption);
    mode->set_key(key);
    mode->start(bytesOf(iv), iv.size());
    Botan::secure_vector<uint8_t> buffer(bytesOf(plaintext), bytesOf(plaintext) + plaintext.size());
    mode->finish(buffer);
    return std::string(reinterpret_cast<const char*>(buffer.data()), buffer.size());
}

} // namespace passwords::kdbx
