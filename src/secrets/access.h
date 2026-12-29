// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"
#include "secrets/program.h"

#include <optional>
#include <string>
#include <vector>

// Each served item's access list: the programs that may use its secret
// without asking. It is one custom data item of the entry, so it travels
// with the file and survives other programs, which keep custom data they
// do not know:
//
//   1
//   exe<TAB>/usr/bin/program
//   exe<TAB>/usr/bin/mail<TAB>/usr/bin/helper
//   app<TAB>org.example.App
//   exe<TAB>/usr/bin/viewer<TAB><TAB>read
//
// a version line, then one programKey() per line, sorted and unique, with
// '%', tab and line breaks in a path as "%XX". A line is the program's
// key alone when the program may use, change and delete the item (every
// line written before there were kinds of access means that), or its key's
// three fields and "read" when it may only use the secret: a reader that
// does not know that form leaves the line out, so it allows less, never
// more. A change of the list alone
// makes no history item but moves the entry's modification time, so a
// merge takes the newer list whole: two devices that each added a program
// end with the later one's list, never flapping, and a program removed on
// one device stays removed. A list of another version is kept as it is
// and read as empty.
//
// A program is its executable's path: an update in place keeps its access,
// and anything else put at that path gets it. There are no signatures to
// check.
namespace passwords::secrets {

// Databases hold this name, so it stays when the application's changes.
inline constexpr const char* AccessKey = "org.cutefish.Passwords.KeyringAccess";

// What a program may do with an item without asking.
enum class AccessKind {
    // Use its secret.
    Read,
    // Use it, change it and delete the item.
    Change,
};

struct AccessList
{
    // False for a list of a version this does not know: nothing is added
    // to it or removed from it.
    bool readable = true;
    // Every program listed.
    std::vector<Program> programs;
    // Those of them that may only read.
    std::vector<Program> readOnly;
};

AccessList accessListOf(const model::Entry& entry);
// The custom data value for the list; nullopt for an empty one, whose item
// goes. A program in both is only allowed to read.
std::optional<std::string> encodeAccessList(const std::vector<Program>& programs,
                                            const std::vector<Program>& readOnly = {});

// Listed for that kind of access, or a sandboxed app whose id is the
// item's app_id: the desktop portal's secret of that app belongs to it
// from the start.
bool isAllowed(const model::Entry& entry, const Program& program, AccessKind kind = AccessKind::Read);

// The new value with the program added (or allowed to change what it could
// only read) or removed; nullopt when nothing changes (already allowed as
// much, not there, unknown program, unreadable list).
std::optional<std::optional<std::string>> accessWith(const model::Entry& entry, const Program& program,
                                                     AccessKind kind = AccessKind::Change);
std::optional<std::optional<std::string>> accessWithout(const model::Entry& entry, const std::string& key);

} // namespace passwords::secrets
