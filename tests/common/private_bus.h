// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string>

namespace passwords::test {

// Empty when the session bus the tests reach is one of their own, started
// for this run by the launcher with tests/common/dbus-session.conf (no
// service directory, so nothing installed can be started on it): otherwise
// the reason it may be the user's real session bus. Ask before anything
// else is on the bus: a well-known name counts against it.
std::string privateBusProblem();

} // namespace passwords::test
