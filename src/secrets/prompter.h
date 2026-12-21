// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"
#include "secrets/program.h"

#include "base/dbus_types.h"
#include "base/signal.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

// What the Secret Service asks the user: to unlock the database, and
// whether a program may use an item that is not its own. The application
// answers with its centred cards.
namespace passwords::secrets {

// Withdraws the question when reset or destroyed: the card closes and
// `done` is not called any more.
using PromptHandle = cutefish::base::Subscription;

// The program asking, as far as the bus and the process tree can tell.
// Any program of the same user can make itself look like another (see
// server.h and program.h): what is remembered for `program` keeps honest
// programs apart and no more.
struct Caller
{
    // The unique connection name, ":1.42".
    std::string busName;
    std::optional<uint32_t> processId;
    std::optional<uint32_t> userId;
    // The resolved /proc/<pid>/exe; empty when unknown. An interpreter for
    // a script.
    std::string executable;
    // The process was pinned by the bus's process descriptor, so the
    // executable is that of the connection's process and not of a later
    // process that reused its id.
    bool pinned = false;
    // Who the call is for: the executable itself, or the program behind a
    // shell, interpreter or helper (secrets/program.h).
    Program program;
    // For telling later whether the process still runs what was found
    // (secrets/caller.h): its descriptor while pinned, and its start time.
    cutefish::base::dbus::UnixFd processFd;
    uint64_t startTime = 0;
};

struct UnlockRequest
{
    // The first program that asked; others asking meanwhile wait on the
    // same answer.
    Caller caller;
    // For the desktop portal's question on behalf of a sandboxed app: the
    // app's id as the portal gives it, shown instead of the caller (the
    // portal itself). Empty otherwise.
    std::string appId;
};

struct AccessRequest
{
    enum class Purpose {
        Read,
        Change,
        Delete,
    };

    struct Item
    {
        model::Uuid uuid;
        std::string label;
    };

    Caller caller;
    Purpose purpose = Purpose::Read;
    // One or more, in the order asked.
    std::vector<Item> items;
};

enum class AccessDecision {
    Deny,
    // This call, and the same connection for a short while after.
    AllowOnce,
    // Adds the program to the items' access lists; offered only for a
    // known program.
    AlwaysAllow,
};

class Prompter
{
public:
    virtual ~Prompter() = default;

    // Asks the user to unlock the database. `done(true)` once the user
    // unlocked it, `done(false)` when the user dismissed the card or it
    // could not be shown. Called at most once, on the event loop's thread,
    // possibly before this returns.
    virtual PromptHandle unlock(const UnlockRequest& request, std::function<void(bool unlocked)> done) = 0;

    // Asks whether the program may use the items, the database unlocked.
    // A dismissal, a card that cannot show and the way out answer Deny.
    // At most one is open at a time. Same calling rules as unlock().
    virtual PromptHandle access(const AccessRequest& request, std::function<void(AccessDecision)> done) = 0;
};

} // namespace passwords::secrets
