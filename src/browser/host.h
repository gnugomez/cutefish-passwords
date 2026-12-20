// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string>

// The native messaging host: the browser starts it and talks to it over
// its standard input and output, and it relays each message, as it is, to
// and from the application's socket. It reads nothing but the framing.
namespace passwords::browser {

// Relays between `input`/`output` and the socket at `socketPath` until one
// side closes. While the application is not running, messages are read and
// dropped and nothing is answered, which the extension reports as the
// database program not running; the socket is tried again with each new
// message. Returns the exit status: 0 when either side closed, 1 for a
// message over the size limit or another failure.
int runHost(int input, int output, const std::string& socketPath);

} // namespace passwords::browser
