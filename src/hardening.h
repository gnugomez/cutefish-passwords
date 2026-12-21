// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <sys/prctl.h>
#include <sys/resource.h>

// What the programs do first, before anything holds a secret.
namespace passwords::hardening {

// No core file of this process, so a crash writes no decrypted database
// to disk; the system's crash collector honors the limit. True when set.
inline bool disableCoreDumps()
{
    const rlimit none{0, 0};
    return ::setrlimit(RLIMIT_CORE, &none) == 0;
}

// No core file either way, and no other process of the user may attach to
// this one or read its memory. The application itself cannot do this: the
// desktop portal refuses every request of a process whose /proc entries it
// cannot open, and the application's file dialogs and links go through it.
inline bool refuseTracing()
{
    return ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
}

} // namespace passwords::hardening
