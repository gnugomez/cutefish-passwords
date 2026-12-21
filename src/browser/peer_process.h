// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace passwords::browser {

// The process at the other end of a connection, as the kernel and /proc
// tell it. It names who asks; it proves nothing: any process of the user
// may run the host relay with input of its own.
struct PeerProcess
{
    uint32_t userId = 0;
    // 0 when the kernel gave none.
    uint32_t processId = 0;
    // The executable's absolute path, read while a process descriptor held
    // the process, so that a process that exited is not taken for another
    // that got its id. Empty when it could not be read so.
    std::string executable;
    // The parent's executable's file name, or its command name when that
    // cannot be read; empty when unknown.
    std::string parentName;
};

// Who is connected on the Unix socket `fd`, from SO_PEERCRED and a pidfd
// (SO_PEERPIDFD, else pidfd_open); procfs reads only, which never block.
// The user is the peer's effective user even when nothing else is known.
PeerProcess peerOfSocket(int fd);

// The last element of a path.
std::string_view fileName(std::string_view path);

} // namespace passwords::browser
