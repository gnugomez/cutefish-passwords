// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <string>
#include <string_view>
#include <vector>

namespace passwords::ui {

// One row of the entry list.
struct EntryRow
{
    bool operator==(const EntryRow&) const = default;

    model::Uuid uuid;
    std::string title;
    // The user name, or the website's host when there is none; what is wrong
    // with the password where the list shows security recommendations.
    std::string subtitle;
    // The subtitle is a recommendation, shown in the destructive colour.
    bool subtitleIsWarning = false;
    // The website's host, empty for none: what sorting by website uses.
    std::string website;
    model::Time created = 0;
    model::Time modified = 0;
    int iconId = 0;
    // What the quick access popup offers to copy besides the password.
    bool hasUserName = false;
    bool hasVerificationCode = false;
    // Shown with a small star.
    bool favourite = false;
    bool hasPasskey = false;
    // A passkey and no password: what the list says it is.
    bool onlyPasskey = false;
};

EntryRow entryRowFor(const model::Entry& entry);

// How the list orders its rows when it is not showing a search's results.
struct SortOrder
{
    enum class Key {
        Title,
        Website,
        DateCreated,
        DateEdited,
    };

    bool operator==(const SortOrder&) const = default;

    Key key = Key::Title;
    bool ascending = true;
};

// The order as kept in the preferences ("website-descending" and so on),
// and back; text that names no order gives the default.
std::string sortOrderPreference(SortOrder order);
SortOrder sortOrderFromPreference(std::string_view text);

// Orders rows that come in title order, as an empty search lists them: ties
// keep that order, rows without a website go last whatever the direction,
// and Title only turns the order round when descending.
void sortRows(std::vector<EntryRow>& rows, SortOrder order);

// The host of a URL, without a user part, a port or a leading "www."; the
// text itself, trimmed, when it does not look like a URL.
std::string urlHost(std::string_view url);

// The first letter or digit of the text in upper case (ASCII only folds),
// as one UTF-8 character; empty when the text has none.
std::string monogram(std::string_view text);

} // namespace passwords::ui
