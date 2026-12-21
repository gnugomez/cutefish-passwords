// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <cstdint>
#include <optional>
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
            Email,
            Password,
            Url,
            // A further website, under the first.
            ExtraUrl,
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

    // What may be shown of a passkey the entry holds: never its keys.
    struct Passkey
    {
        bool operator==(const Passkey&) const = default;

        // The site's domain, as the passkey was made for.
        std::string site;
        std::string userName;
        // When the entry first held it, as far as its history tells.
        model::Time created = 0;
    };

    struct Attachment
    {
        bool operator==(const Attachment&) const = default;

        std::string name;
        uint64_t size = 0;
    };

    // A program that may use a keyring item without asking.
    struct AppAccess
    {
        bool operator==(const AppAccess&) const = default;

        // What removeAppAccessRequested() hands back.
        std::string key;
        std::string name;
        // The path, small, under the name.
        std::string detail;
        // It may read the item but not change or delete it.
        bool readOnly = false;
    };

    bool operator==(const EntryDetailData&) const = default;

    model::Uuid uuid;
    std::string title;
    int iconId = 0;
    // The user name, the email address, the password, the website and the
    // further websites, those of them the entry has a value for, then the
    // other fields in the entry's order. Passkey fields are left out.
    std::vector<Field> fields;
    // The entry has a one-time password; the code itself comes separately.
    bool hasVerificationCode = false;
    std::optional<Passkey> passkey;
    // Tagged as a favourite (kFavouriteTag).
    bool favourite = false;
    // Weak and reused passwords are pointed out for it.
    bool qualityCheck = true;
    std::string notes;
    std::vector<Attachment> attachments;
    // As displayTags() gives them.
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
    // For an item of the keyring: the apps that use it without asking.
    // Nullopt for an entry the keyring does not serve.
    std::optional<std::vector<AppAccess>> appsWithAccess;
};

EntryDetailData entryDetailData(const model::Entry& entry);

// Whether the field is one the pane shows in a row of its own or not at
// all: those every entry has, the email address, the further websites, the
// one-time password's settings and the fields of a passkey.
bool isStandardField(std::string_view key);

// The custom field shown as the email address.
inline constexpr std::string_view kEmailField = "Email";
// The tag that makes an entry a favourite, as another program spells it.
inline constexpr std::string_view kFavouriteTag = "Favorite";

bool isFavourite(const model::Entry& entry);
// The entry's tags as another program reading the file shows them: each
// split at ':', ';' and ',', trimmed, blank and repeated ones left out, and
// without the favourite tag, nor the passkey tag on an entry with a
// passkey, which the sidebar shows as categories of their own.
std::vector<std::string> displayTags(const model::Entry& entry);
// The tags displayTags() leaves out that the entry has, to keep through an
// edit of the others.
std::vector<std::string> hiddenTags(const model::Entry& entry);
// What a tag typed in the editor must not hold, as those programs split
// tags there.
bool isValidTag(std::string_view tag);

// The code in groups of three digits ("123 456"), else of four ("1234 5678"),
// else in two halves, the first the longer; shorter than four digits, or not
// all digits, as it is.
std::string groupedCode(std::string_view code);

} // namespace passwords::ui
