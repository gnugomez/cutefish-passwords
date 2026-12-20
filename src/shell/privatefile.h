// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string>
#include <string_view>

namespace passwords::shell {

// Writes the bytes to the file, readable and writable by the user alone
// (mode 0600, also when it replaces a file that was not). False when any
// step failed; a file made by a failed write is removed.
bool writePrivateFile(const std::string& path, std::string_view bytes);

} // namespace passwords::shell
