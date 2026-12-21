// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/host.h"

#include "browser/framing.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace passwords::browser {

static constexpr size_t kChunkBytes = 64 * 1024;
// Messages kept while the application starts; the browser waits for the
// answers to the first few only.
static constexpr size_t kMaxQueuedMessages = 64;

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

enum class Start { Connected, BrowserGone, Failed };

// Starts the application and waits for its socket, keeping what the
// browser sends meanwhile.
static Start startApplication(int input, const std::string& socketPath, const HostOptions& options,
                              FrameReader& fromBrowser, std::vector<std::string>& queued, int& application)
{
    if (!options.startApplication())
        return Start::Failed;
    using Clock = std::chrono::steady_clock;
    const Clock::time_point deadline = Clock::now() + options.startTimeout;
    while (true) {
        application = connectTo(socketPath);
        if (application >= 0)
            return Start::Connected;
        const Clock::time_point now = Clock::now();
        if (now >= deadline)
            return Start::Failed;
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        pollfd browser{input, POLLIN, 0};
        const int ready = ::poll(&browser, 1, int(std::min(left, options.retryInterval).count()) + 1);
        if (ready < 0 && errno != EINTR)
            return Start::Failed;
        if (ready <= 0)
            continue;
        const Read result = readInto(input, fromBrowser);
        if (result == Read::Closed)
            return Start::BrowserGone;
        if (result == Read::Failed || fromBrowser.failed())
            return Start::Failed;
        while (const std::optional<std::string> message = fromBrowser.next()) {
            if (queued.size() < kMaxQueuedMessages)
                queued.push_back(*message);
        }
        if (fromBrowser.failed())
            return Start::Failed;
    }
}

int runHost(int input, int output, const std::string& socketPath, const HostOptions& options)
{
    int application = connectTo(socketPath);
    FrameReader fromBrowser;
    FrameReader fromApplication;
    int status = 0;
    bool answered = false;

    if (application < 0 && options.startApplication) {
        std::vector<std::string> queued;
        switch (startApplication(input, socketPath, options, fromBrowser, queued, application)) {
        case Start::Connected:
            break;
        case Start::BrowserGone:
            return 0;
        case Start::Failed:
            if (application >= 0)
                ::close(application);
            return 1;
        }
        for (const std::string& message : queued) {
            if (!writeAll(application, frame(message))) {
                ::close(application);
                return 0;
            }
        }
    }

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
                if (!answered && options.answered)
                    options.answered();
                answered = true;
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
