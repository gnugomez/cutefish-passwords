// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <string>
#include <string_view>
#include <vector>

namespace passwords::ui {

// A group the entry can be put in, in the order the editor lists them.
struct EditGroup
{
    bool operator==(const EditGroup&) const = default;

    model::Uuid id;
    std::string title;
    // Below the root group, which is 0.
    int depth = 0;
};

// What the entry editor edits of one entry.
struct EntryEditData
{
    struct CustomField
    {
        bool operator==(const CustomField&) const = default;

        std::string key;
        std::string value;
        bool isProtected = false;
    };

    bool operator==(const EntryEditData&) const = default;

    // Null for a new entry.
    model::Uuid uuid;
    std::string title;
    std::string userName;
    std::string password;
    std::string url;
    std::string notes;
    // The one-time password's otpauth:// URI, or a bare secret, as typed.
    std::string otp;
    std::vector<std::string> tags;
    // The entry's group and those it can be moved to.
    model::Uuid group;
    std::vector<EditGroup> groups;
    // Every field other than the standard ones, in the entry's order.
    std::vector<CustomField> customFields;
};

// The entry as the editor starts out, in the given group.
EntryEditData entryEditData(const model::Entry& entry, const model::Uuid& group = {},
                            std::vector<EditGroup> groups = {});

// The entry with the editor's values, everything the editor does not show
// kept as it was: attachments, history, auto-type, custom data, unknown
// elements, times, icons and colours. A field left as it was is not touched,
// so an unedited round trip gives back an equal entry. The group is the
// caller's to apply, as moving an entry is a change to the database.
model::Entry applyEntryEdit(const EntryEditData& data, model::Entry entry);

// The groups below the root, the root first, depth first in file order,
// without the recycle bin and what it holds.
std::vector<EditGroup> editGroups(const model::Database& database);

// What keeps the editor from saving.
struct EditProblem
{
    enum class Kind {
        TitleMissing,
        // A custom field without a name.
        KeyEmpty,
        // A custom field named as an earlier one.
        KeyDuplicate,
        // A custom field named as one of the standard fields.
        KeyReserved,
    };

    bool operator==(const EditProblem&) const = default;

    Kind kind = Kind::TitleMissing;
    // The custom field's index; -1 for the title.
    int field = -1;
};

std::vector<EditProblem> editProblems(const EntryEditData& data);

// Whether the name is taken by a standard field, ignoring ASCII case.
bool isReservedFieldName(std::string_view key);

// "a, b": the tags as the editor's field shows them.
std::string joinTags(const std::vector<std::string>& tags);
// The tags in the text, split at commas and semicolons, trimmed, without
// empty or repeated ones.
std::vector<std::string> splitTags(std::string_view text);

} // namespace passwords::ui
