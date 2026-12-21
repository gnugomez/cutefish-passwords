// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/caller.h"

#include "base/event_loop.h"

#include <algorithm>
#include <deque>
#include <fstream>
#include <optional>
#include <system_error>
#include <thread>
#include <unistd.h>

namespace dbus = cutefish::base::dbus;

namespace passwords::secrets {

namespace {

constexpr std::string_view kDeleted = " (deleted)";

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

std::string withoutDeleted(std::string path)
{
    if (path.ends_with(kDeleted))
        path.resize(path.size() - kDeleted.size());
    return path;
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

Caller describeCaller(const Credentials& credentials, const ProgramRules& rules)
{
    Caller caller;
    caller.busName = credentials.busName;
    caller.processId = credentials.processId;
    caller.userId = credentials.userId;
    const int fd = credentials.processFd.isValid() ? credentials.processFd.fd() : -1;
    if (caller.processId)
        caller.executable = executableOf(*caller.processId, fd, caller.pinned);
    // Only a pinned process is walked from: else its parents could be
    // another's.
    if (caller.pinned) {
        caller.processFd = credentials.processFd;
        if (const std::optional<ProcessInfo> process = readProcess(*caller.processId, fd)) {
            caller.startTime = process->startTime;
            caller.program = identifyProgram(*process, systemProcesses(), rules);
        }
    } else if (!caller.executable.empty() && caller.processId) {
        // A bus without process descriptors: the executable alone.
        if (const std::optional<ProcessInfo> process = readProcess(*caller.processId, -1)) {
            const Program program = identifyProgram(*process, {}, rules);
            if (program.kind == Program::Kind::Executable || program.kind == Program::Kind::Script)
                caller.program = program;
        }
    }
    return caller;
}

bool stillRuns(const Caller& caller)
{
    if (!caller.pinned || !caller.processId || !caller.processFd.isValid())
        return true;
    const uint32_t pid = *caller.processId;
    const int fd = caller.processFd.fd();
    if (pidOfDescriptor(fd) != long(pid))
        return false;
    const std::optional<uint64_t> startTime = processStartTime(pid);
    const std::string executable = executableLink(pid);
    // Read before the check, so a process that exits in between is caught.
    if (pidOfDescriptor(fd) != long(pid))
        return false;
    return startTime && *startTime == caller.startTime && !executable.empty()
        && executable == withoutDeleted(caller.executable);
}

// Lives on the loop's thread; the threads only hold a weak reference and
// hand their result to the loop.
struct CallerIdentifier::State
{
    ProgramRules rules;
    size_t maxThreads = 2;
    size_t running = 0;
    uint64_t next = 1;
    cutefish::base::LoopHandle loop;
    // Asking the bus for credentials.
    std::map<uint64_t, dbus::PendingCall> calls;
    // Waiting for their answer, from the bus or a thread.
    std::map<uint64_t, std::function<void(Caller)>> waiting;
    std::deque<std::pair<uint64_t, Credentials>> queue;
};

void CallerIdentifier::described(const std::weak_ptr<State>& weak, uint64_t id, const Caller& caller)
{
    const std::shared_ptr<State> state = weak.lock();
    if (!state)
        return;
    --state->running;
    std::function<void(Caller)> done;
    if (const auto found = state->waiting.find(id); found != state->waiting.end()) {
        done = std::move(found->second);
        state->waiting.erase(found);
    }
    startThreads(state);
    if (done)
        done(caller);
}

void CallerIdentifier::startThreads(const std::shared_ptr<State>& state)
{
    while (state->running < state->maxThreads && !state->queue.empty()) {
        auto [id, credentials] = std::move(state->queue.front());
        state->queue.pop_front();
        ++state->running;
        std::weak_ptr<State> weak = state;
        try {
            std::thread([weak, loop = state->loop, rules = state->rules, id, credentials] {
                const Caller caller = describeCaller(credentials, rules);
                loop.post([weak, id, caller] { described(weak, id, caller); });
            }).detach();
        } catch (const std::system_error&) {
            // No thread to be had: nothing is known of it.
            Caller caller;
            caller.busName = credentials.busName;
            state->loop.post([weak, id, caller] { described(weak, id, caller); });
        }
    }
}

CallerIdentifier::CallerIdentifier(dbus::Connection* bus, ProgramRules rules, cutefish::base::EventLoop* loop,
                                   size_t maxThreads)
    : m_bus(bus)
    , m_state(std::make_shared<State>())
{
    m_state->rules = std::move(rules);
    m_state->maxThreads = std::max<size_t>(1, maxThreads);
    if (!loop)
        loop = cutefish::base::EventLoop::current();
    if (loop)
        m_state->loop = loop->handle();
}

CallerIdentifier::~CallerIdentifier() = default;

size_t CallerIdentifier::pending() const
{
    return m_state->waiting.size();
}

void CallerIdentifier::identify(const std::string& busName, std::function<void(Caller)> done)
{
    if (!m_bus) {
        Caller caller;
        caller.busName = busName;
        done(caller);
        return;
    }
    const uint64_t id = m_state->next++;
    m_state->waiting[id] = std::move(done);
    dbus::Message call = m_bus->newMethodCall("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                              "GetConnectionCredentials");
    call.append(busName);
    std::weak_ptr<State> weak = m_state;
    m_state->calls[id] = m_bus->callAsync(call, [weak, id, busName](const dbus::Reply& reply) {
        const std::shared_ptr<State> state = weak.lock();
        if (!state)
            return;
        // Not from within its own callback.
        state->loop.post([weak, id] {
            if (const std::shared_ptr<State> current = weak.lock())
                current->calls.erase(id);
        });
        Credentials credentials;
        credentials.busName = busName;
        if (const std::optional<dbus::VariantMap> values = reply.value<dbus::VariantMap>()) {
            if (const auto found = values->find("ProcessID"); found != values->end())
                credentials.processId = found->second.get<uint32_t>();
            if (const auto found = values->find("UnixUserID"); found != values->end())
                credentials.userId = found->second.get<uint32_t>();
            if (const auto found = values->find("ProcessFD"); found != values->end()) {
                if (const std::optional<dbus::UnixFd> descriptor = found->second.get<dbus::UnixFd>())
                    credentials.processFd = *descriptor;
            }
        }
        state->queue.emplace_back(id, std::move(credentials));
        startThreads(state);
    });
}

} // namespace passwords::secrets
