// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/caller.h"

#include <fstream>
#include <optional>
#include <unistd.h>

namespace dbus = cutefish::base::dbus;

namespace passwords::secrets {

namespace {

// The process a process descriptor refers to, from the kernel's fdinfo;
// -1 once it exited, nullopt when that cannot be read.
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

} // namespace

std::string executableOf(uint32_t processId, int processFd, bool& pinned)
{
    pinned = false;
    if (processFd >= 0 && pidOfDescriptor(processFd) != long(processId))
        return {};
    char buffer[4096];
    const std::string link = "/proc/" + std::to_string(processId) + "/exe";
    const ssize_t length = ::readlink(link.c_str(), buffer, sizeof(buffer) - 1);
    if (length <= 0)
        return {};
    std::string executable(buffer, size_t(length));
    // Read before the check, so a process that exits in between is caught.
    if (processFd >= 0) {
        if (pidOfDescriptor(processFd) != long(processId))
            return {};
        pinned = true;
    }
    return executable;
}

dbus::PendingCall identifyCaller(dbus::Connection* bus, const std::string& busName, std::function<void(Caller)> done,
                                 const ProgramRules& rules)
{
    if (!bus) {
        done(Caller{busName, std::nullopt, std::nullopt, {}, false, {}});
        return {};
    }
    dbus::Message call = bus->newMethodCall("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                            "GetConnectionCredentials");
    call.append(busName);
    return bus->callAsync(call, [busName, rules, done = std::move(done)](const dbus::Reply& reply) {
        Caller caller;
        caller.busName = busName;
        const std::optional<dbus::VariantMap> credentials = reply.value<dbus::VariantMap>();
        if (credentials) {
            if (const auto found = credentials->find("ProcessID"); found != credentials->end())
                caller.processId = found->second.get<uint32_t>();
            if (const auto found = credentials->find("UnixUserID"); found != credentials->end())
                caller.userId = found->second.get<uint32_t>();
            int fd = -1;
            std::optional<dbus::UnixFd> descriptor;
            if (const auto found = credentials->find("ProcessFD"); found != credentials->end())
                descriptor = found->second.get<dbus::UnixFd>();
            if (descriptor && descriptor->isValid())
                fd = descriptor->fd();
            if (caller.processId)
                caller.executable = executableOf(*caller.processId, fd, caller.pinned);
            // Only a pinned process is walked from: else its parents could
            // be another's.
            if (caller.pinned) {
                if (const std::optional<ProcessInfo> process = readProcess(*caller.processId, fd))
                    caller.program = identifyProgram(*process, systemProcesses(), rules);
            } else if (!caller.executable.empty() && caller.processId) {
                // A bus without process descriptors: the executable alone.
                if (const std::optional<ProcessInfo> process = readProcess(*caller.processId, -1)) {
                    const Program program = identifyProgram(*process, {}, rules);
                    if (program.kind == Program::Kind::Executable || program.kind == Program::Kind::Script)
                        caller.program = program;
                }
            }
        }
        done(std::move(caller));
    });
}

} // namespace passwords::secrets
