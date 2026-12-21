// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <string>
#include <vector>

// What becoming the desktop's keyring writes and tells the user, apart from
// the bus: the session bus's activation file, and the steps that hand the
// name over from the program that has it now. Every path is given.
namespace passwords::shell {

// The user's own activation file for the bus name, which the bus prefers
// to the system's file of the same name: <dataHome>/dbus-1/services/<name>.service.
std::string activationFilePath(const std::string& dataHome, const std::string& busName);

enum class ActivationFile {
    Missing,
    // A regular file that starts with the line this application writes
    // first, or whose Exec is `executable` exactly.
    Ours,
    // Another program's, left alone; a link at the path is always another's.
    Another,
};

ActivationFile activationFileState(const std::string& path, const std::string& executable);

// The file's text: the name, and the program started with its arguments,
// quoted where they need it. Empty when an argument cannot be written in
// one (a quote or a line break).
std::string activationFileText(const std::string& busName, const std::string& executable,
                               const std::vector<std::string>& arguments);

enum class FileResult {
    Done,
    Unchanged,
    // Another program's file is there.
    OwnedByAnother,
    Failed,
};

// Writes the file, making its directory, through a new file of a random
// name, created exclusively and never through a link, then renamed into
// place (the bus watches the directory for that). Another program's file
// is never replaced, also when it appears while this writes; a directory
// that is a link fails.
FileResult installActivationFile(const std::string& path, const std::string& busName, const std::string& executable,
                                 const std::vector<std::string>& arguments);
// Removes it when it is ours; another program's stays.
FileResult removeActivationFile(const std::string& path, const std::string& executable);

// The lines of the login configuration in `directory` (one file per
// service) that ask a module to start its program at login, as
// "<file>:<line number>: <line>", in a fixed order. They are shown, not
// changed: only an administrator can.
std::vector<std::string> loginStartLines(const std::string& directory);

// How the program that has the name now runs, as far as the system says.
struct ProviderInfo
{
    bool operator==(const ProviderInfo&) const = default;

    // Its executable's path; empty when unknown.
    std::string executable;
    // The service manager's units that start it again (the service and
    // what triggers it), when it runs in one of the user's; empty when it
    // does not, or the manager cannot be asked.
    std::vector<std::string> units;
};

struct HandOverSteps
{
    // To stop the other program for good; empty when it does not run in a
    // unit, where quitting it or logging out is the step.
    std::vector<std::string> commands;
    // To go back to it.
    std::vector<std::string> backCommands;
};

HandOverSteps handOverSteps(const ProviderInfo& provider);

// The file name of a path, "" for "".
std::string baseName(const std::string& path);

} // namespace passwords::shell
