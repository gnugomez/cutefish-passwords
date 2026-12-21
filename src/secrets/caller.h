// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "secrets/prompter.h"

#include "base/dbus.h"

#include <functional>
#include <string>

namespace passwords::secrets {

// Asks the bus for the connection's credentials, reads the process's
// executable and finds the program behind it (secrets/program.h) with the
// rules given. `done` always comes, on the loop, with what could be found;
// not at all once the returned call is dropped.
cutefish::base::dbus::PendingCall identifyCaller(cutefish::base::dbus::Connection* bus, const std::string& busName,
                                                 std::function<void(Caller)> done,
                                                 const ProgramRules& rules = ProgramRules::standard());

// The executable of a process, through its descriptor when one is given
// (-1: none), so that a process that exited is not taken for another that
// got its id. Empty when unknown. `pinned` tells whether the descriptor
// confirmed it.
std::string executableOf(uint32_t processId, int processFd, bool& pinned);

} // namespace passwords::secrets
