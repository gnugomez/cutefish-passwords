// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/signal.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

// What the Secret Service asks the user: only to unlock the database. The
// application answers with its centred unlock card.
namespace passwords::secrets {

// Withdraws the question when reset or destroyed: the card closes and
// `done` is not called any more.
using PromptHandle = cutefish::base::Subscription;

// The program asking, as far as the bus can tell. For showing only: any
// program of the same user can make itself look like another (see the
// layer's notes in server.h), so nothing here may decide access.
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

class Prompter
{
public:
    virtual ~Prompter() = default;

    // Asks the user to unlock the database. `done(true)` once the user
    // unlocked it, `done(false)` when the user dismissed the card or it
    // could not be shown. Called at most once, on the event loop's thread,
    // possibly before this returns.
    virtual PromptHandle unlock(const UnlockRequest& request, std::function<void(bool unlocked)> done) = 0;
};

} // namespace passwords::secrets
