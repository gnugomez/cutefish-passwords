// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// Native messaging framing: each message is its length as a 32-bit number in
// the machine's byte order, then that many bytes of UTF-8 JSON. The same
// framing carries the messages between the host and the application.
namespace passwords::browser {

// The most a browser accepts from a host in one message; also the most
// either side here accepts.
inline constexpr size_t kMaxMessageBytes = 1024 * 1024;

// Empty when the message is longer than kMaxMessageBytes.
std::string frame(std::string_view message);

// Splits a byte stream into messages. Once a length above the limit or an
// empty message is read the stream cannot be followed any more: failed()
// stays true and nothing more comes out.
class FrameReader
{
public:
    void append(std::string_view bytes);
    // The next whole message, if one has arrived.
    std::optional<std::string> next();

    bool failed() const { return m_failed; }
    // Bytes held. Once next() has returned nullopt, at most one partial
    // message: kMaxMessageBytes plus a length.
    size_t buffered() const { return m_buffer.size() - m_offset; }

private:
    void compact();

    std::string m_buffer;
    size_t m_offset = 0;
    bool m_failed = false;
};

} // namespace passwords::browser
