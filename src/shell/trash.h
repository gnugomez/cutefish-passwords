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
// file system: the file is then where it was. A symbolic link, or a file
// with other hard links, is refused, as moving the name would leave the
// content where it is; true only once the name is gone.
bool moveToTrash(const std::string& path, const std::string& trash, std::time_t now);

// Deletes the file, refusing as moveToTrash() does a link or a file with
// other hard links; true only once it is gone.
bool deleteFile(const std::string& path);

} // namespace passwords::shell
