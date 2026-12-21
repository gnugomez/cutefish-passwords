// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/host.h"
#include "browser/socket_location.h"
#include "hardening.h"

#include "base/dbus.h"
#include "base/event_loop.h"
#include "base/paths.h"

#include <csignal>
#include <cstdint>
#include <string>
#include <string_view>
#include <unistd.h>

namespace dbus = cutefish::base::dbus;

// Asks the session bus to start the application by its name, as its
// service file says, and returns once it holds the name or the bus gave up.
static bool startApplication()
{
    cutefish::base::EventLoop loop;
    const std::unique_ptr<dbus::Connection> bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    if (!bus)
        return false;
    dbus::Proxy daemon(bus.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
    daemon.setTimeout(std::chrono::seconds(5));
    return !daemon.call("StartServiceByName", std::string(passwords::browser::kApplicationService), uint32_t(0))
                .isError();
}

// Browsers start a native messaging host with arguments of their own (the
// manifest's path and the extension's ID, or its origin and a window
// handle); they carry nothing this host needs and are ignored. A socket
// given with --socket belongs to another instance, which is never started.
int main(int argc, char** argv)
{
    passwords::hardening::disableCoreDumps();
    passwords::hardening::refuseTracing();
    std::signal(SIGPIPE, SIG_IGN);

    std::string socket;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--socket")
            socket = argv[i + 1];
    }
    passwords::browser::HostOptions options;
    if (socket.empty()) {
        socket = passwords::browser::socketPath(cutefish::base::paths::runtimeDirectory());
        options.startApplication = startApplication;
    }

    return passwords::browser::runHost(STDIN_FILENO, STDOUT_FILENO, socket, options);
}
