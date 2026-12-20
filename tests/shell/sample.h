// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <map>
#include <string>
#include <utility>
#include <vector>

namespace passwords::shell::test {

// An entry's fields, for writing a database file.
struct EntrySpec
{
    std::string title;
    std::string userName;
    std::string password;
    std::string url;
    std::string otp;
    std::vector<std::string> tags;
};

// What some entries have besides, by their title.
struct EntryExtras
{
    // Further fields, by name, unprotected.
    std::vector<std::pair<std::string, std::string>> fields;
    bool qualityCheck = true;
};

// Writes a database of the groups (the root for an empty name) and their
// entries, encrypted with the password and cheap key derivation; false
// when that failed.
bool writeDatabase(const std::string& path, const std::string& password, model::Time now,
                   const std::vector<std::pair<std::string, std::vector<EntrySpec>>>& groups,
                   const std::map<std::string, EntryExtras>& extras = {});
// A group "Work" holding "Mail", a group "Home" holding "Bank" (with a
// one-time password and the tag "money") and "Chat" at the root.
bool writeSampleDatabase(const std::string& path, const std::string& password, model::Time now);

} // namespace passwords::shell::test
