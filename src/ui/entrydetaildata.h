// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace passwords::ui {

// What the detail pane shows of one entry, in the order shown.
struct EntryDetailData
{
    struct Field
    {
        enum class Kind {
            UserName,
            Password,
            Url,
            Custom,
        };

        bool operator==(const Field&) const = default;

        Kind kind = Kind::Custom;
        // The entry's field name, which copyRequested() hands back.
        std::string key;
        std::string value;
        // Shown masked until revealed.
        bool isProtected = false;
    };

    struct Attachment
    {
        bool operator==(const Attachment&) const = default;

        std::string name;
        uint64_t size = 0;
    };

    bool operator==(const EntryDetailData&) const = default;

    model::Uuid uuid;
    std::string title;
    int iconId = 0;
    // The user name, the password and the website, those of them the entry
    // has a value for, then the other fields in the entry's order.
    std::vector<Field> fields;
    // The entry has a one-time password; the code itself comes separately.
    bool hasVerificationCode = false;
    std::string notes;
    std::vector<Attachment> attachments;
    std::vector<std::string> tags;
    model::Time created = 0;
    model::Time modified = 0;

    // Set by the caller, which knows more than the entry does.
    // The group the entry is in; empty in the root group.
    std::string group;
    // From vault::analyzeSecurity(): a recommendation to change the password.
    bool weakPassword = false;
    size_t reusedBy = 0;
    // In the recycle bin: Recover and Delete in place of Edit.
    bool inRecentlyDeleted = false;
};

EntryDetailData entryDetailData(const model::Entry& entry);

// Whether the field is one of those every entry has, or holds the one-time
// password's settings, which the pane shows in rows of their own.
bool isStandardField(std::string_view key);

// The code in groups of three digits ("123 456"), else of four ("1234 5678"),
// else in two halves, the first the longer; shorter than four digits, or not
// all digits, as it is.
std::string groupedCode(std::string_view code);

} // namespace passwords::ui
