// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <chrono>
#include <functional>
#include <string>

// The native messaging host: the browser starts it and talks to it over
// its standard input and output, and it relays each message, as it is, to
// and from the application's socket. It reads nothing but the framing.
namespace passwords::browser {

// The application's name on the session bus, which activates it.
inline constexpr const char* kApplicationService = "org.cutefish.Passwords";

struct HostOptions
{
    // Asked once when the socket does not answer as the host starts, to get
    // the application running; false when it cannot be. Null: nothing is
    // started.
    std::function<bool()> startApplication;
    // How long the started application has to start listening. Messages
    // the browser sends meanwhile are kept and relayed once it does.
    std::chrono::milliseconds startTimeout{5000};
    std::chrono::milliseconds retryInterval{50};
    // Called once, before the first message from the application is
    // relayed: by then the application has read who connected (the
    // process's executable in /proc, which a non-dumpable process hides).
    std::function<void()> answered;
};

// Relays between `input`/`output` and the socket at `socketPath` until one
// side closes. Without a way to start the application, while it is not
// running messages are read and dropped and nothing is answered, which the
// extension reports as the database program not running; the socket is
// tried again with each new message. With one, the host ends when the
// application cannot be started or does not listen in time, which the
// browser sees as the host going away. Returns the exit status: 0 when
// either side closed, 1 for a message over the size limit, an application
// that did not come up, or another failure.
int runHost(int input, int output, const std::string& socketPath, const HostOptions& options = {});

} // namespace passwords::browser
