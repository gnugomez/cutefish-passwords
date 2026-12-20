// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/framing.h"

#include <cstring>

namespace passwords::browser {

static constexpr size_t kLengthBytes = sizeof(uint32_t);

std::string frame(std::string_view message)
{
    if (message.size() > kMaxMessageBytes)
        return {};
    const uint32_t length = uint32_t(message.size());
    std::string out(kLengthBytes, '\0');
    std::memcpy(out.data(), &length, kLengthBytes);
    out.append(message);
    return out;
}

void FrameReader::append(std::string_view bytes)
{
    if (m_failed)
        return;
    compact();
    m_buffer.append(bytes);
    if (buffered() >= kLengthBytes) {
        uint32_t length = 0;
        std::memcpy(&length, m_buffer.data() + m_offset, kLengthBytes);
        if (length == 0 || length > kMaxMessageBytes) {
            m_failed = true;
            m_buffer.clear();
            m_offset = 0;
        }
    }
}

std::optional<std::string> FrameReader::next()
{
    if (m_failed || buffered() < kLengthBytes)
        return std::nullopt;
    uint32_t length = 0;
    std::memcpy(&length, m_buffer.data() + m_offset, kLengthBytes);
    if (length == 0 || length > kMaxMessageBytes) {
        m_failed = true;
        m_buffer.clear();
        m_offset = 0;
        return std::nullopt;
    }
    if (buffered() < kLengthBytes + length)
        return std::nullopt;
    std::string message = m_buffer.substr(m_offset + kLengthBytes, length);
    m_offset += kLengthBytes + length;
    // The next header, if it is here, is checked now rather than when the
    // rest of its message has been buffered behind it.
    if (buffered() >= kLengthBytes) {
        uint32_t following = 0;
        std::memcpy(&following, m_buffer.data() + m_offset, kLengthBytes);
        if (following == 0 || following > kMaxMessageBytes) {
            m_failed = true;
            m_buffer.clear();
            m_offset = 0;
        }
    }
    return message;
}

void FrameReader::compact()
{
    if (m_offset == 0)
        return;
    m_buffer.erase(0, m_offset);
    m_offset = 0;
}

} // namespace passwords::browser
