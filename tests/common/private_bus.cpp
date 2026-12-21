// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "common/private_bus.h"

#include "base/dbus.h"
#include "base/event_loop.h"

#include <cstdlib>
#include <memory>
#include <optional>
#include <unistd.h>
#include <vector>

namespace dbus = cutefish::base::dbus;

namespace passwords::test {

std::string privateBusProblem()
{
    const char* address = std::getenv("DBUS_SESSION_BUS_ADDRESS");
    if (!address || !*address)
        return "no session bus address: the tests must run under their launcher";
    const std::string text = address;
    const std::string userBus = "/run/user/" + std::to_string(::getuid()) + "/bus";
    if (text.find(userBus) != std::string::npos)
        return "the address is the user's session bus: " + text;
    if (const char* runtime = std::getenv("XDG_RUNTIME_DIR"); runtime && *runtime) {
        if (text.find(std::string(runtime) + "/bus") != std::string::npos)
            return "the address is in the user's runtime directory: " + text;
    }

    cutefish::base::EventLoop loop;
    std::unique_ptr<dbus::Connection> bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop);
    if (!bus)
        return "the bus cannot be reached";
    dbus::Proxy driver(bus.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
    const std::optional<std::vector<std::string>> names = driver.call("ListNames").value<std::vector<std::string>>();
    if (!names)
        return "the bus does not list its names";
    for (const std::string& name : *names) {
        if (name != "org.freedesktop.DBus" && !name.starts_with(":"))
            return "the bus already has a well-known name on it: " + name;
    }
    const std::optional<std::vector<std::string>> activatable =
        driver.call("ListActivatableNames").value<std::vector<std::string>>();
    if (!activatable)
        return "the bus does not list what it can start";
    for (const std::string& name : *activatable) {
        if (name != "org.freedesktop.DBus")
            return "the bus can start installed services: " + name;
    }
    return {};
}

} // namespace passwords::test
