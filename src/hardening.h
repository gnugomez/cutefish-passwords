// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <sys/prctl.h>
#include <sys/resource.h>

#include <fstream>
#include <string>

// What the programs do first, before anything holds a secret.
namespace passwords::hardening {

// No core file of this process written by the kernel itself, so a crash
// writes no decrypted database to disk that way. The kernel ignores the
// limit when the system pipes cores to a collector (core(5)): the
// collector then decides; the common one honors the limit, others may
// not. Only refuseTracing() stops the kernel handing out the core at all.
// True when set.
inline bool disableCoreDumps()
{
    const rlimit none{0, 0};
    return ::setrlimit(RLIMIT_CORE, &none) == 0;
}

// No core file either way, and no other process of the user may attach to
// this one or read its memory. The application itself does not do this:
// the desktop portal refuses every request of a process whose /proc
// entries it cannot open, and the application's file dialogs go through
// it (links and the file manager do not).
inline bool refuseTracing()
{
    return ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
}

// Whether any process of the same user may attach to a dumpable process
// and read its memory: the Yama module's ptrace_scope (at `scopePath`,
// /proc/sys/kernel/yama/ptrace_scope) is 0, or there is no such module.
// Above 0 only a parent, root or a process the target allowed may.
inline bool othersMayTrace(const std::string& scopePath)
{
    std::ifstream scope(scopePath);
    int value = 0;
    if (!(scope >> value))
        return true;
    return value == 0;
}

} // namespace passwords::hardening
