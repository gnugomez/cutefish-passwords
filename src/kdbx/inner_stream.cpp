// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/inner_stream.h"

#include "kdbx/bytes.h"

#include <botan/hash.h>
#include <botan/stream_cipher.h>

namespace passwords::kdbx {

static constexpr uint8_t Salsa20Nonce[8] = {0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A};

InnerStream::InnerStream(uint32_t id, std::string_view key)
{
    const auto* keyBytes = reinterpret_cast<const uint8_t*>(key.data());
    switch (InnerStreamId(id)) {
    case InnerStreamId::None:
        return;
    case InnerStreamId::Salsa20: {
        if (key.empty())
            fail(ErrorCode::Corrupted, "inner stream without a key");
        auto hash = Botan::HashFunction::create_or_throw("SHA-256");
        hash->update(keyBytes, key.size());
        const Botan::secure_vector<uint8_t> digest = hash->final();
        m_cipher = Botan::StreamCipher::create_or_throw("Salsa20");
        m_cipher->set_key(digest);
        m_cipher->set_iv(Salsa20Nonce, sizeof(Salsa20Nonce));
        return;
    }
    case InnerStreamId::ChaCha20: {
        if (key.empty())
            fail(ErrorCode::Corrupted, "inner stream without a key");
        auto hash = Botan::HashFunction::create_or_throw("SHA-512");
        hash->update(keyBytes, key.size());
        const Botan::secure_vector<uint8_t> digest = hash->final();
        m_cipher = Botan::StreamCipher::create_or_throw("ChaCha(20)");
        m_cipher->set_key(digest.data(), 32);
        m_cipher->set_iv(digest.data() + 32, 12);
        return;
    }
    }
    fail(ErrorCode::Corrupted, "unknown inner stream");
}

InnerStream::~InnerStream() = default;

void InnerStream::apply(std::string& value)
{
    if (!m_cipher || value.empty())
        return;
    auto* bytes = reinterpret_cast<uint8_t*>(value.data());
    m_cipher->cipher1(bytes, value.size());
}

} // namespace passwords::kdbx
