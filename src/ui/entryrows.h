// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <string>
#include <string_view>

namespace passwords::ui {

// One row of the entry list.
struct EntryRow
{
    bool operator==(const EntryRow&) const = default;

    model::Uuid uuid;
    std::string title;
    // The user name, or the website's host when there is none.
    std::string subtitle;
    int iconId = 0;
    // What the quick access popup offers to copy besides the password.
    bool hasUserName = false;
    bool hasVerificationCode = false;
};

EntryRow entryRowFor(const model::Entry& entry);

// The host of a URL, without a user part, a port or a leading "www."; the
// text itself, trimmed, when it does not look like a URL.
std::string urlHost(std::string_view url);

// The first letter or digit of the text in upper case (ASCII only folds),
// as one UTF-8 character; empty when the text has none.
std::string monogram(std::string_view text);

} // namespace passwords::ui
