// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/peer_process.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace passwords::browser;

std::string selfExecutable()
{
    char self[4096];
    const ssize_t length = ::readlink("/proc/self/exe", self, sizeof(self) - 1);
    return length > 0 ? std::string(self, size_t(length)) : std::string();
}

TEST(PeerProcess, NamesTheProcessAtTheOtherEndAndItsParent)
{
    // A child of this process connects: its executable is this one, and
    // its parent this process.
    const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(listener, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string name = "passwords-peer-test-" + std::to_string(::getpid());
    std::memcpy(address.sun_path + 1, name.data(), name.size());
    const socklen_t size = socklen_t(offsetof(sockaddr_un, sun_path) + 1 + name.size());
    ASSERT_EQ(::bind(listener, reinterpret_cast<const sockaddr*>(&address), size), 0);
    ASSERT_EQ(::listen(listener, 1), 0);
    int release[2];
    ASSERT_EQ(::pipe(release), 0);
    const pid_t child = ::fork();
    ASSERT_GE(child, 0);
    if (child == 0) {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), size) != 0)
            ::_exit(1);
        char byte;
        ::close(release[1]);
        (void)!::read(release[0], &byte, 1);
        ::_exit(0);
    }
    ::close(release[0]);
    const int connection = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
    ASSERT_GE(connection, 0);
    const PeerProcess peer = peerOfSocket(connection);
    ::close(release[1]);
    int status = 0;
    ::waitpid(child, &status, 0);
    ::close(connection);
    ::close(listener);

    EXPECT_EQ(peer.userId, ::geteuid());
    EXPECT_EQ(peer.processId, uint32_t(child));
    EXPECT_EQ(peer.executable, selfExecutable());
    EXPECT_EQ(peer.parentName, fileName(selfExecutable()));

    // Not a socket: nothing.
    const PeerProcess none = peerOfSocket(-1);
    EXPECT_EQ(none.processId, 0u);
    EXPECT_TRUE(none.executable.empty());

    EXPECT_EQ(fileName("/usr/lib/relay"), "relay");
    EXPECT_EQ(fileName("relay"), "relay");
}
