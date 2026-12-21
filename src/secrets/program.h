// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Which program stands behind a call to the keyring, for the access lists
// (secrets/access.h).
//
// A bus caller is its connection's process, pinned by the bus's process
// descriptor. When that process is a shell, an interpreter or a generic
// helper (the keyring's command-line client, a launcher such as env), it
// only carries out what another program asked: the parent chain is walked,
// each parent pinned by a descriptor of its own and checked to still be
// the parent, to the first process that is none of those, and the call is
// that program's "through" the helper. An interpreter given a script is
// that script. A chain that reaches an interactive shell (a session leader
// with a terminal) was typed by the user: the helper run from that
// terminal. One that reaches the service manager is a unit's when the
// process below it is the leader of its own session in a service unit;
// otherwise its parent exited and it was handed to the manager, and who
// started it is unknown. A link where the child's session is not its
// parent's, without the child having started one, is such a handover too.
//
// An interpreter given an option before its script, and a runtime that
// runs whichever app started it (compat::Runtimes), are unknown: an
// option can make the interpreter run code other than the file named.
// The executable must be the file its path names here: a process in
// another mount namespace, or whose executable is no longer the file at
// that path, is unknown.
//
// A sandboxed process (the sandbox's information file in its root, or a
// sandbox's control group) is its app: the id that file names, as
// Kind::Sandboxed, or unknown when no id can be read. The bus proxy of a
// sandboxed app has the same file, so a proxied connection is its app too.
//
// The service manager's unit is taken from the process's control group,
// which the user's own processes choose: it is shown, never remembered.
//
// Limits: the walk reads /proc after the call came, so a parent that
// exited before is lost (unknown, never a wrong program, except when a
// process that kept the session took it in); a process can rewrite its own
// command line, and any program of the user can start a helper from a copy
// of another program or under a script path of its choosing. A program
// that can make a user namespace can write a sandbox's information file of
// its own, so the app id is the sandbox's word only. This tells honest
// programs apart; it is no boundary against one that lies.
namespace passwords::secrets {

struct Program
{
    enum class Kind {
        // Nothing may be remembered for it.
        Unknown,
        // `path` is an executable; `helper` the one it called through, or
        // empty when it called itself.
        Executable,
        // `path` is a script run by the interpreter `helper`.
        Script,
        // `helper` was run by the user from the terminal `path` (the shell's
        // own executable when the terminal is not known).
        Terminal,
        // `helper` was run by the service manager as the unit `path`: for
        // showing only, as the unit is the user's own processes' choice;
        // nothing is remembered for it.
        Service,
        // A sandboxed app, `path` its id as the desktop portal gives it.
        // Never made from a bus caller: identifyProgram() reads processes
        // only, and only the portal's own request names an app.
        App,
        // A process in a sandbox, `path` the app id its sandbox's
        // information file names. Unverified (see above): never the same
        // program as Kind::App, and shown as unverified.
        Sandboxed,
    };

    bool operator==(const Program&) const = default;

    Kind kind = Kind::Unknown;
    std::string path;
    std::string helper;
};

// One line of an access list; "" for a program nothing may be remembered
// for: an unknown one, or a service.
std::string programKey(const Program& program);
// Back from such a line; Unknown when it is not one.
Program programFromKey(std::string_view key);

// What the walk needs of a process.
struct ProcessInfo
{
    uint32_t pid = 0;
    uint32_t parent = 0;
    uint32_t sessionId = 0;
    bool hasTerminal = false;
    std::string executable;
    std::vector<std::string> arguments;
    std::string workingDirectory;
    // The last element of its control group, as "name.service".
    std::string unit;
    // The kernel's start time of the process, in clock ticks after boot.
    uint64_t startTime = 0;
    // Its executable is the file the path names in this process's mount
    // namespace. Nothing is taken from a process where it is not.
    bool verified = true;
    // In a sandbox, and the app id its information file names ("" when
    // none could be read).
    bool sandboxed = false;
    std::string appId;
};

// Reads a process for the walk. `child` is the process the walk came from:
// the result must be that process's parent at the time it was read
// (nullopt otherwise, or when it cannot be read).
using ProcessReader = std::function<std::optional<ProcessInfo>(uint32_t pid, const ProcessInfo* child)>;

// Through /proc, each process pinned by a descriptor while it is read.
// Both read files a process names (its script, its sandbox's information
// file, its executable's path), which a stuck file system can block on:
// never call them on the event loop.
ProcessReader systemProcesses();
// The bus caller itself, pinned by the bus's descriptor (-1: none).
std::optional<ProcessInfo> readProcess(uint32_t pid, int processFd);
// The process's start time, as ProcessInfo has it, from /proc alone.
std::optional<uint64_t> processStartTime(uint32_t pid);
// /proc/<pid>/exe as text, without the " (deleted)" of a replaced file;
// empty when unknown. Reads /proc alone.
std::string executableLink(uint32_t pid);

// The executables a call is made through rather than by, as file names.
// Shells are the names in `shellsFile` (one path per line, as
// /etc/shells) and in `shells`. A trailing version ("3.12") is ignored when
// matching interpreters and shells.
struct ProgramRules
{
    std::string shellsFile;
    std::vector<std::string> shells;
    std::vector<std::string> interpreters;
    std::vector<std::string> helpers;
    // Runtimes that run any app's code: an unknown program.
    std::vector<std::string> runtimes;
    // The service manager, besides process 1.
    std::vector<std::string> managers;

    // The system's lists, kept in program.cpp.
    static ProgramRules standard();
};

Program identifyProgram(const ProcessInfo& caller, const ProcessReader& processes, const ProgramRules& rules);

} // namespace passwords::secrets
