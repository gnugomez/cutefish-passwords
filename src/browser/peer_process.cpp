// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/peer_process.h"

#include <fstream>
#include <optional>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace passwords::browser {

namespace {

// Closes the descriptor it holds.
class Descriptor
{
public:
    explicit Descriptor(int fd = -1) : m_fd(fd) {}
    ~Descriptor()
    {
        if (m_fd >= 0)
            ::close(m_fd);
    }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;

    int get() const { return m_fd; }

private:
    int m_fd;
};

// The process a process descriptor refers to, from the kernel's fdinfo;
// -1 once it exited, nullopt when that cannot be read. The same reading as
// the keyring's caller identification (secrets/caller.cpp).
std::optional<long> pidOfDescriptor(int fd)
{
    std::ifstream info("/proc/self/fdinfo/" + std::to_string(fd));
    std::string line;
    while (std::getline(info, line)) {
        if (line.rfind("Pid:", 0) == 0) {
            try {
                return std::stol(line.substr(4));
            } catch (...) {
                return std::nullopt;
            }
        }
    }
    return std::nullopt;
}

bool holds(int processFd, uint32_t processId)
{
    return processFd >= 0 && pidOfDescriptor(processFd) == long(processId);
}

int openProcess(uint32_t processId)
{
#ifdef SYS_pidfd_open
    return int(::syscall(SYS_pidfd_open, pid_t(processId), 0));
#else
    (void)processId;
    return -1;
#endif
}

std::string readLink(const std::string& path)
{
    char buffer[4096];
    const ssize_t length = ::readlink(path.c_str(), buffer, sizeof(buffer) - 1);
    if (length <= 0)
        return {};
    std::string target(buffer, size_t(length));
    // A file replaced since it started, as by an update: only a writer of
    // its directory could have put a file at that path.
    static constexpr std::string_view kDeleted = " (deleted)";
    if (target.ends_with(kDeleted))
        target.resize(target.size() - kDeleted.size());
    return target;
}

// The executable of the process the descriptor holds; empty when it could
// not be read or the process went meanwhile.
std::string executableOf(uint32_t processId, int processFd)
{
    if (!holds(processFd, processId))
        return {};
    std::string executable = readLink("/proc/" + std::to_string(processId) + "/exe");
    // Checked after the read, so a process that exits in between is caught.
    if (executable.empty() || !holds(processFd, processId))
        return {};
    return executable;
}

std::optional<uint32_t> parentOf(uint32_t processId)
{
    std::ifstream file("/proc/" + std::to_string(processId) + "/stat");
    std::string stat;
    std::getline(file, stat);
    // The command name in parentheses may hold anything, ")" included.
    const size_t close = stat.rfind(')');
    if (close == std::string::npos || close + 4 >= stat.size())
        return std::nullopt;
    const size_t start = stat.find(' ', close + 2);
    if (start == std::string::npos)
        return std::nullopt;
    try {
        const long parent = std::stol(stat.substr(start + 1));
        return parent > 0 ? std::optional<uint32_t>(uint32_t(parent)) : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

std::string commandName(uint32_t processId)
{
    std::ifstream file("/proc/" + std::to_string(processId) + "/comm");
    std::string name;
    std::getline(file, name);
    return name;
}

std::string parentNameOf(uint32_t processId, int processFd)
{
    const std::optional<uint32_t> parent = parentOf(processId);
    if (!parent)
        return {};
    const Descriptor parentFd(openProcess(*parent));
    if (!holds(parentFd.get(), *parent))
        return {};
    std::string name = std::string(fileName(readLink("/proc/" + std::to_string(*parent) + "/exe")));
    if (name.empty())
        name = commandName(*parent);
    // Still that parent's child, and that parent still there: else the
    // name read could be another process's.
    if (!holds(parentFd.get(), *parent) || !holds(processFd, processId) || parentOf(processId) != parent)
        return {};
    return name;
}

} // namespace

std::string_view fileName(std::string_view path)
{
    const size_t slash = path.rfind('/');
    return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

PeerProcess peerOfSocket(int fd)
{
    PeerProcess peer;
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 || size != sizeof(credentials))
        return peer;
    peer.userId = credentials.uid;
    if (credentials.pid <= 0)
        return peer;
    peer.processId = uint32_t(credentials.pid);

    int pidFd = -1;
#ifdef SO_PEERPIDFD
    // The process that connected, held since connect(), where pidfd_open
    // could only follow the id.
    socklen_t length = sizeof(pidFd);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pidFd, &length) != 0)
        pidFd = -1;
#endif
    if (pidFd < 0)
        pidFd = openProcess(peer.processId);
    const Descriptor process(pidFd);
    peer.executable = executableOf(peer.processId, process.get());
    if (!peer.executable.empty())
        peer.parentName = parentNameOf(peer.processId, process.get());
    return peer;
}

} // namespace passwords::browser
