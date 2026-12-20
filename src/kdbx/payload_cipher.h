// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <botan/secmem.h>

#include <string>
#include <string_view>

// The outer encryption of the payload: AES-256 and Twofish in CBC mode
// with PKCS#7 padding, or ChaCha20 with a 12-byte nonce.
namespace passwords::kdbx {

// Throws a FormatError (Corrupted) when the padding or length is wrong.
std::string decryptPayload(model::Cipher cipher, const Botan::secure_vector<uint8_t>& key, std::string_view iv,
                           std::string_view ciphertext);
std::string encryptPayload(model::Cipher cipher, const Botan::secure_vector<uint8_t>& key, std::string_view iv,
                           std::string_view plaintext);

} // namespace passwords::kdbx
