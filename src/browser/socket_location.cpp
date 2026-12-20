// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/socket_location.h"

namespace passwords::browser {

std::string socketDirectory(const std::string& runtimeDirectory)
{
    return runtimeDirectory + "/cutefish-passwords";
}

std::string socketPath(const std::string& runtimeDirectory)
{
    return socketDirectory(runtimeDirectory) + "/browser.socket";
}

} // namespace passwords::browser
