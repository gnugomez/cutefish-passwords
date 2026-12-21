// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <sys/prctl.h>
#include <sys/resource.h>

// What the programs do first, before anything holds a secret.
namespace passwords::hardening {

// No other process of the user may attach to this one or read its memory
// (only one with CAP_SYS_PTRACE may), and the kernel neither writes a core
// file of it nor pipes one to a crash collector. Its /proc entries other
// than the world-readable ones (stat, status, cmdline, cgroup) become
// root's, which the desktop portal refuses in a caller: the application's
// file dialogs run in a helper process that stays dumpable. A program
// started afterwards is dumpable again once it has called exec. True when
// set.
inline bool refuseTracing()
{
    return ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
}

// For a process that stays dumpable for a while, as the browser relay does
// until the application's first answer: the kernel itself writes no core
// file. It ignores the limit when cores are piped to a collector
// (core(5)), which then decides for itself. True when set.
inline bool disableCoreDumps()
{
    const rlimit none{0, 0};
    return ::setrlimit(RLIMIT_CORE, &none) == 0;
}

} // namespace passwords::hardening
