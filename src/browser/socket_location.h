// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string>

// Where the application listens for the native messaging host. Both sides
// derive it from the user's runtime directory (/run/user/<uid>, owner-only
// by its definition), in a directory of its own that the server creates
// owner-only, so that no other user can reach the socket even for the
// instant before its own mode is set.
namespace passwords::browser {

std::string socketDirectory(const std::string& runtimeDirectory);
std::string socketPath(const std::string& runtimeDirectory);

} // namespace passwords::browser
