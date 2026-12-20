// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/host.h"
#include "browser/socket_location.h"

#include "base/paths.h"

#include <csignal>
#include <string>
#include <string_view>
#include <unistd.h>

// Browsers start a native messaging host with arguments of their own (the
// manifest's path and the extension's ID, or its origin and a window
// handle); they carry nothing this host needs and are ignored.
int main(int argc, char** argv)
{
    std::signal(SIGPIPE, SIG_IGN);

    std::string socket;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--socket")
            socket = argv[i + 1];
    }
    if (socket.empty())
        socket = passwords::browser::socketPath(cutefish::base::paths::runtimeDirectory());

    return passwords::browser::runHost(STDIN_FILENO, STDOUT_FILENO, socket);
}
