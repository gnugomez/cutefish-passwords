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
    // The user name alone, empty for none: the compact list's column.
    std::string userName;
    // The website's host, empty for none: what sorting by website uses.
    std::string website;
    model::Time created = 0;
    model::Time modified = 0;
    int iconId = 0;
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
        UserName,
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
// keep that order, rows without a website or user name go last whatever the
// direction, and Title only turns the order round when descending. User Name
// goes by userNameCell().
void sortRows(std::vector<EntryRow>& rows, SortOrder order);

// What the compact list's User Name column shows: the recommendation where
// the row's subtitle is one, else the user name.
const std::string& userNameCell(const EntryRow& row);

// The compact list's columns across a row of the width, left to right:
// Title takes what the others leave, the others have fixed widths and are
// left out from the right while Title would get less than its minimum.
struct TableColumns
{
    enum Column {
        Title,
        UserName,
        Website,
        Modified,
    };
    static constexpr int count = 4;

    static constexpr double titleMinimum = 110;
    static constexpr double userNameWidth = 120;
    static constexpr double websiteWidth = 140;
    static constexpr double modifiedWidth = 90;

    bool operator==(const TableColumns&) const = default;

    bool shown[count] = {};
    double x[count] = {};
    double width[count] = {};
};

TableColumns tableColumns(double width);

// The direction a column's header starts in when clicked: newest first for
// dates, A to Z for the others.
bool startsAscending(SortOrder::Key key);

// The host of a URL, without a user part, a port or a leading "www."; the
// text itself, trimmed, when it does not look like a URL.
std::string urlHost(std::string_view url);

// The first letter or digit of the text in upper case (ASCII only folds),
// as one UTF-8 character; empty when the text has none.
std::string monogram(std::string_view text);

} // namespace passwords::ui
