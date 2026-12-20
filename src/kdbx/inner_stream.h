// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace Botan {
class StreamCipher;
}

// The key stream that the protected values in the XML are XORed with, one
// continuous stream over the whole document in document order.
namespace passwords::kdbx {

enum class InnerStreamId : uint32_t {
    None = 0,
    Salsa20 = 2,
    ChaCha20 = 3,
};

class InnerStream
{
public:
    // Throws a FormatError (Corrupted) for an unknown id or a bad key.
    InnerStream(uint32_t id, std::string_view key);
    ~InnerStream();

    InnerStream(const InnerStream&) = delete;
    InnerStream& operator=(const InnerStream&) = delete;

    // XORs the next bytes of the stream into the value, in place.
    void apply(std::string& value);

private:
    std::unique_ptr<Botan::StreamCipher> m_cipher;
};

} // namespace passwords::kdbx
