// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"
#include "vault/csv.h"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Importing into an open database, in three steps that change nothing
// until the last: the items read from a CSV export or from another
// database, a plan of what they add and which match an item already
// there, and the plan applied as one edit.
namespace passwords::vault {

enum class ImportColumn { Ignore, Title, Url, UserName, Password, Notes, Otp };

// What each column of a header row holds, by its name in any case, with
// the spaces around it ignored: the names password apps' exports use
// ("Title", "URL" or "Url", "Username", "Password", "Notes", "OTPAuth" or
// "OTPAuth URL") and common others. A name given twice counts the first
// time only.
std::vector<ImportColumn> detectImportColumns(const std::vector<std::string>& header);
// The columns name at least a password and one of a title, an address or
// a user name: the row is a header the import can go by without asking.
bool isKnownImportHeader(const std::vector<ImportColumn>& columns);

struct ImportItem
{
    // The row's line in the file; 0 for an item of another database.
    size_t line = 0;
    std::string title;
    std::string url;
    std::string userName;
    std::string password;
    std::string notes;
    // An otpauth URI or a base 32 key.
    std::string otp;
    // Of another database: the whole entry, with its history, attachments,
    // custom fields and times, and the groups it is in below that
    // database's root.
    std::optional<model::Entry> entry;
    std::vector<std::string> path;
};

struct ImportProblem
{
    enum class Kind {
        // Every field of the row is empty.
        Empty,
        // More fields than the header has columns: a value with an
        // unquoted delimiter shifts the others, so the row isn't imported.
        ExtraFields,
        // The one-time password isn't a key: the item is imported with the
        // value kept in a field of its own.
        InvalidOtp,
    };

    bool operator==(const ImportProblem&) const = default;

    Kind kind;
    size_t line = 0;
    // The item it concerns, for InvalidOtp; its title.
    std::string title;
};

struct ImportSource
{
    std::vector<ImportItem> items;
    std::vector<ImportProblem> problems;
    // The custom icons of another database that its items use.
    std::vector<model::CustomIcon> icons;
};

// The rows of the table as items, the header row skipped when there is
// one; a row with fewer fields than columns has the rest empty.
ImportSource itemsFromCsv(const CsvTable& table, const std::vector<ImportColumn>& columns, bool hasHeader);
// Every entry outside the source's recycle bin.
ImportSource itemsFromDatabase(const model::Database& source);

// What makes two items the same login: the address's host in lower case
// without "www.", a port or a path, or the title folded when there is no
// address; and the user name folded.
std::string importMatchKey(std::string_view url, std::string_view title, std::string_view userName);

struct ImportDuplicate
{
    bool operator==(const ImportDuplicate&) const = default;

    // Into ImportPlan::items.
    size_t item = 0;
    model::Uuid existing;
    bool samePassword = false;
};

struct ImportPlan
{
    std::vector<ImportItem> items;
    // Into items: those that match nothing in the database.
    std::vector<size_t> additions;
    // Those that match an entry outside the recycle bin.
    std::vector<ImportDuplicate> duplicates;
    std::vector<ImportProblem> problems;
    std::vector<model::CustomIcon> icons;
};

// Also finds the one-time passwords that aren't keys.
ImportPlan planImport(ImportSource source, const model::Database& target);

enum class DuplicatePolicy {
    Skip,
    // The entry there takes the imported password when it differs, the
    // old one going to its history.
    ReplacePassword,
    KeepBoth,
};

struct ImportTarget
{
    // A group of the database; nullopt: a new group in the root, named
    // `newGroupName`.
    std::optional<model::Uuid> group;
    std::string newGroupName;
};

struct ImportOutcome
{
    size_t added = 0;
    size_t replaced = 0;
    size_t skipped = 0;
    // Where the items went; nullopt when the target group is gone.
    std::optional<model::Uuid> group;
};

// Adds the plan's items under the target, in the groups of their path;
// an entry of another database keeps everything it has, and a new UUID
// only when its own is taken. A one-time password that isn't a key is
// kept, protected, in the field `otpField`. All at `now`.
ImportOutcome applyImport(model::Database& database, const ImportPlan& plan, const ImportTarget& target,
                          DuplicatePolicy policy, model::Time now, std::string_view otpField);

} // namespace passwords::vault
