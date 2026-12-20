// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/host.h"

#include "browser/framing.h"

#include <cerrno>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace passwords::browser {

static constexpr size_t kChunkBytes = 64 * 1024;

static int connectTo(const std::string& path)
{
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.empty() || path.size() >= sizeof(address.sun_path))
        return -1;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

// False when the other end is gone.
static bool writeAll(int fd, const std::string& bytes)
{
    size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t n = ::send(fd, bytes.data() + written, bytes.size() - written, MSG_NOSIGNAL);
        if (n < 0 && errno == ENOTSOCK) {
            const ssize_t plain = ::write(fd, bytes.data() + written, bytes.size() - written);
            if (plain < 0 && errno == EINTR)
                continue;
            if (plain <= 0)
                return false;
            written += size_t(plain);
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        written += size_t(n);
    }
    return true;
}

enum class Read { Data, Closed, Failed };

static Read readInto(int fd, FrameReader& reader)
{
    char buffer[kChunkBytes];
    while (true) {
        const ssize_t n = ::read(fd, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return Read::Failed;
        if (n == 0)
            return Read::Closed;
        reader.append(std::string_view(buffer, size_t(n)));
        return Read::Data;
    }
}

int runHost(int input, int output, const std::string& socketPath)
{
    int application = connectTo(socketPath);
    FrameReader fromBrowser;
    FrameReader fromApplication;
    int status = 0;

    while (true) {
        pollfd fds[2] = {{input, POLLIN, 0}, {application, POLLIN, 0}};
        const int ready = ::poll(fds, application >= 0 ? 2 : 1, -1);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0) {
            status = 1;
            break;
        }

        if (application >= 0 && fds[1].revents) {
            const Read result = readInto(application, fromApplication);
            if (result != Read::Data)
                break;
            if (fromApplication.failed()) {
                status = 1;
                break;
            }
            bool browserGone = false;
            while (const std::optional<std::string> message = fromApplication.next()) {
                if (!writeAll(output, frame(*message))) {
                    browserGone = true;
                    break;
                }
            }
            if (browserGone || fromApplication.failed()) {
                status = fromApplication.failed() ? 1 : 0;
                break;
            }
        }

        if (fds[0].revents) {
            const Read result = readInto(input, fromBrowser);
            if (result == Read::Closed)
                break;
            if (result == Read::Failed || fromBrowser.failed()) {
                status = 1;
                break;
            }
            bool applicationGone = false;
            while (const std::optional<std::string> message = fromBrowser.next()) {
                if (application < 0)
                    application = connectTo(socketPath);
                if (application < 0)
                    continue;
                if (!writeAll(application, frame(*message))) {
                    applicationGone = true;
                    break;
                }
            }
            if (applicationGone)
                break;
            if (fromBrowser.failed()) {
                status = 1;
                break;
            }
        }
    }

    if (application >= 0)
        ::close(application);
    return status;
}

} // namespace passwords::browser
