// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <ctime>
#include <string>

namespace passwords::shell {

// Moves the file into the trash folder `trash` (the user's is the data
// home's "Trash") as the freedesktop.org trash specification has it: the
// file under "files", by its name or with " 2", " 3"… before its
// extension when that is taken, and beside it under "info" a ".trashinfo"
// with its original path and `now` in local time, so that file managers
// can put it back. False when it can't be moved there, as from another
// file system: the file is then where it was.
bool moveToTrash(const std::string& path, const std::string& trash, std::time_t now);

} // namespace passwords::shell
