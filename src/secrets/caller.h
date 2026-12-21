// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "secrets/prompter.h"

#include "base/dbus.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace cutefish::base {
class EventLoop;
}

namespace passwords::secrets {

// What the bus tells of a connection's process.
struct Credentials
{
    std::string busName;
    std::optional<uint32_t> processId;
    std::optional<uint32_t> userId;
    // The bus's process descriptor; invalid when the bus gave none.
    cutefish::base::dbus::UnixFd processFd;
};

// Reads the process's executable and finds the program behind it
// (secrets/program.h) with the rules given. It reads files the process
// names, which a stuck file system can block on: never on the event loop.
Caller describeCaller(const Credentials& credentials, const ProgramRules& rules);

// Finds callers off the event loop: the bus's credentials first, then
// describeCaller() on a thread of its own, at most `maxThreads` at once
// while the others wait their turn. A thread blocked on a stuck file
// system stays blocked, and only its caller waits: whoever asks puts a
// time limit on the answer. Threads are not joined, so that one blocked
// for good does not keep the application from quitting.
class CallerIdentifier
{
public:
    // Answers on `loop`, the calling thread's when none is given.
    explicit CallerIdentifier(cutefish::base::dbus::Connection* bus, ProgramRules rules = ProgramRules::standard(),
                              cutefish::base::EventLoop* loop = nullptr, size_t maxThreads = 2);
    // What has not been answered is not answered any more.
    ~CallerIdentifier();

    CallerIdentifier(const CallerIdentifier&) = delete;
    CallerIdentifier& operator=(const CallerIdentifier&) = delete;

    // `done` comes on the loop with what could be found, at once without a
    // bus; never after this is destroyed.
    void identify(const std::string& busName, std::function<void(Caller)> done);

    // Callers whose answer has not come yet.
    size_t pending() const;

private:
    struct State;
    static void startThreads(const std::shared_ptr<State>& state);
    static void described(const std::weak_ptr<State>& weak, uint64_t id, const Caller& caller);

    cutefish::base::dbus::Connection* m_bus;
    std::shared_ptr<State> m_state;
};

// The executable of a process, through its descriptor when one is given
// (-1: none), so that a process that exited is not taken for another that
// got its id. Empty when unknown. `pinned` tells whether the descriptor
// confirmed it.
std::string executableOf(uint32_t processId, int processFd, bool& pinned);

// Whether a pinned caller's process still runs, and still runs what it ran
// when it was described: the same start time and executable. A process
// that started another program after connecting is no longer the program
// found. True for a caller that was not pinned (there is nothing to check
// it against). Reads /proc only, never a file the process names.
bool stillRuns(const Caller& caller);

} // namespace passwords::secrets
