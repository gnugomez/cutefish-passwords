// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/framing.h"

#include "../app/support.h"

#include "base/event_loop.h"
#include "base/json.h"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace passwords::browser::test {

using cutefish::base::json::Value;

// A connection to the Unix socket, or -1.
inline int connectTo(const std::string& path)
{
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

// One end of a framed byte stream, read without blocking while the loop
// runs.
class Peer
{
public:
    explicit Peer(int fd) : m_fd(fd) {}
    ~Peer()
    {
        if (m_fd >= 0)
            ::close(m_fd);
    }

    bool isValid() const { return m_fd >= 0; }
    int fd() const { return m_fd; }
    void close()
    {
        ::close(m_fd);
        m_fd = -1;
    }

    void sendRaw(const std::string& bytes)
    {
        size_t written = 0;
        while (written < bytes.size()) {
            const ssize_t n = ::send(m_fd, bytes.data() + written, bytes.size() - written, MSG_NOSIGNAL);
            if (n <= 0)
                return;
            written += size_t(n);
        }
    }
    void send(const Value& message) { sendRaw(frame(message.serialize())); }

    // Reads what is there; true when the other end closed.
    bool pump()
    {
        char buffer[65536];
        while (true) {
            const ssize_t n = ::recv(m_fd, buffer, sizeof(buffer), MSG_DONTWAIT);
            if (n > 0) {
                m_reader.append(std::string_view(buffer, size_t(n)));
                continue;
            }
            if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
                m_closed = true;
            break;
        }
        while (std::optional<std::string> message = m_reader.next())
            m_messages.push_back(*message);
        return m_closed;
    }

    std::optional<Value> receive(cutefish::base::EventLoop& loop,
                                 std::chrono::milliseconds timeout = std::chrono::seconds(5))
    {
        app::test::runUntil(loop, [this] { pump(); return !m_messages.empty() || m_closed; }, timeout);
        if (m_messages.empty())
            return std::nullopt;
        const std::string text = m_messages.front();
        m_messages.erase(m_messages.begin());
        return Value::parse(text);
    }
    std::optional<Value> take()
    {
        pump();
        if (m_messages.empty())
            return std::nullopt;
        const std::string text = m_messages.front();
        m_messages.erase(m_messages.begin());
        return Value::parse(text);
    }
    bool closedByOtherEnd(cutefish::base::EventLoop& loop)
    {
        return app::test::runUntil(loop, [this] { return pump(); }, std::chrono::seconds(5));
    }

private:
    int m_fd;
    FrameReader m_reader;
    std::vector<std::string> m_messages;
    bool m_closed = false;
};

} // namespace passwords::browser::test
