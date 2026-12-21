// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support/sampledatabase.h"
#include "ui/entryrows.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

TEST(EntryRows, UserNameIsTheSubtitle)
{
    model::Entry entry = makeEntry(7, "  Mail  ", "sam@example.org", "https://mail.example.org");
    entry.iconId = 19;
    const EntryRow row = entryRowFor(entry);
    EXPECT_EQ(row.uuid, uuidOf(7));
    EXPECT_EQ(row.title, "Mail");
    EXPECT_EQ(row.subtitle, "sam@example.org");
    EXPECT_EQ(row.iconId, 19);
}

TEST(EntryRows, HostWithoutUserName)
{
    EXPECT_EQ(entryRowFor(makeEntry(1, "Recipes", {}, "https://www.recipes.example.com/a/b")).subtitle,
              "recipes.example.com");
    EXPECT_EQ(entryRowFor(makeEntry(1, "Nothing")).subtitle, "");
}

TEST(EntryRows, UrlHost)
{
    EXPECT_EQ(urlHost("https://mail.example.org/inbox?x=1"), "mail.example.org");
    EXPECT_EQ(urlHost("https://user:pw@www.example.com:8443/path"), "example.com");
    EXPECT_EQ(urlHost("ssh://staging.internal:2222"), "staging.internal");
    EXPECT_EQ(urlHost("vpn.corp.example"), "vpn.corp.example");
    EXPECT_EQ(urlHost("example.com/path"), "example.com");
    EXPECT_EQ(urlHost("not a url"), "not a url");
    EXPECT_EQ(urlHost("localhost"), "localhost");
    EXPECT_EQ(urlHost(""), "");
}

TEST(EntryRows, Monogram)
{
    EXPECT_EQ(monogram("mail"), "M");
    EXPECT_EQ(monogram("  (2) factor"), "2");
    EXPECT_EQ(monogram("Ünïcode"), "Ü");
    EXPECT_EQ(monogram("éé"), "é");
    EXPECT_EQ(monogram(""), "");
    EXPECT_EQ(monogram("   "), "");
}

TEST(EntryRows, CarryWhatSortingNeeds)
{
    model::Entry entry = makeEntry(1, "Mail", "sam", "https://www.mail.example.org/inbox");
    entry.times.creation = 100;
    entry.times.lastModification = 200;
    const EntryRow row = entryRowFor(entry);
    EXPECT_EQ(row.website, "mail.example.org");
    EXPECT_EQ(row.created, 100);
    EXPECT_EQ(row.modified, 200);
    EXPECT_FALSE(row.subtitleIsWarning);
    EXPECT_EQ(entryRowFor(makeEntry(2, "Nothing")).website, "");
}

static EntryRow sortable(uint32_t number, std::string title, std::string website, model::Time created,
                         model::Time modified)
{
    EntryRow row;
    row.uuid = uuidOf(number);
    row.title = std::move(title);
    row.website = std::move(website);
    row.created = created;
    row.modified = modified;
    return row;
}

static std::vector<std::string> titles(const std::vector<EntryRow>& rows)
{
    std::vector<std::string> result;
    for (const EntryRow& row : rows)
        result.push_back(row.title);
    return result;
}

TEST(EntryRows, SortOrders)
{
    // In title order, as an empty search lists them.
    const std::vector<EntryRow> rows = {
        sortable(1, "Alpha", "zeta.example", 30, 10),
        sortable(2, "Bravo", "", 10, 30),
        sortable(3, "Charlie", "Alpha.example", 20, 20),
        sortable(4, "Delta", "beta.example", 20, 40),
    };
    using Key = SortOrder::Key;
    const auto sorted = [&rows](Key key, bool ascending) {
        std::vector<EntryRow> copy = rows;
        sortRows(copy, {key, ascending});
        return titles(copy);
    };
    using Titles = std::vector<std::string>;
    EXPECT_EQ(sorted(Key::Title, true), (Titles{"Alpha", "Bravo", "Charlie", "Delta"}));
    EXPECT_EQ(sorted(Key::Title, false), (Titles{"Delta", "Charlie", "Bravo", "Alpha"}));
    // Without a website last, either way; case does not matter.
    EXPECT_EQ(sorted(Key::Website, true), (Titles{"Charlie", "Delta", "Alpha", "Bravo"}));
    EXPECT_EQ(sorted(Key::Website, false), (Titles{"Alpha", "Delta", "Charlie", "Bravo"}));
    // Ties keep title order.
    EXPECT_EQ(sorted(Key::DateCreated, true), (Titles{"Bravo", "Charlie", "Delta", "Alpha"}));
    EXPECT_EQ(sorted(Key::DateCreated, false), (Titles{"Alpha", "Charlie", "Delta", "Bravo"}));
    EXPECT_EQ(sorted(Key::DateEdited, false), (Titles{"Delta", "Bravo", "Charlie", "Alpha"}));
    EXPECT_EQ(sorted(Key::DateEdited, true), (Titles{"Alpha", "Charlie", "Bravo", "Delta"}));
}

TEST(EntryRows, UserNameSortsByTheTablesColumn)
{
    EntryRow alpha = sortable(1, "Alpha", "", 0, 0);
    alpha.userName = "zoe";
    EntryRow bravo = sortable(2, "Bravo", "", 0, 0);
    EntryRow charlie = sortable(3, "Charlie", "", 0, 0);
    charlie.userName = "Adam";
    EntryRow delta = sortable(4, "Delta", "", 0, 0);
    delta.userName = "bea";
    const std::vector<EntryRow> rows = {alpha, bravo, charlie, delta};
    const auto sorted = [&rows](bool ascending) {
        std::vector<EntryRow> copy = rows;
        sortRows(copy, {SortOrder::Key::UserName, ascending});
        return titles(copy);
    };
    using Titles = std::vector<std::string>;
    // Without a user name last, either way; case does not matter.
    EXPECT_EQ(sorted(true), (Titles{"Charlie", "Delta", "Alpha", "Bravo"}));
    EXPECT_EQ(sorted(false), (Titles{"Alpha", "Delta", "Charlie", "Bravo"}));

    // A recommendation is what the column shows, so what it sorts by.
    EntryRow warned = alpha;
    warned.subtitle = "Weak password";
    warned.subtitleIsWarning = true;
    EXPECT_EQ(userNameCell(warned), "Weak password");
    EXPECT_EQ(userNameCell(alpha), "zoe");

    EXPECT_EQ(entryRowFor(makeEntry(5, "Mail", " sam ", "https://mail.example.org")).userName, "sam");
    EXPECT_EQ(entryRowFor(makeEntry(6, "Recipes", {}, "https://recipes.example.com")).userName, "");
    EXPECT_EQ(sortOrderPreference({SortOrder::Key::UserName, false}), "username-descending");
    EXPECT_EQ(sortOrderFromPreference("username-ascending"), (SortOrder{SortOrder::Key::UserName, true}));
}

TEST(EntryRows, TableColumnsShowAsTheWidthAllows)
{
    using Column = TableColumns::Column;
    const double title = TableColumns::titleMinimum;
    const double userName = TableColumns::userNameWidth;
    const double website = TableColumns::websiteWidth;
    const double modified = TableColumns::modifiedWidth;
    const auto shown = [](double width) {
        const TableColumns columns = tableColumns(width);
        return std::vector<bool>(columns.shown, columns.shown + TableColumns::count);
    };
    using Shown = std::vector<bool>;
    EXPECT_EQ(shown(60), (Shown{true, false, false, false}));
    EXPECT_EQ(shown(title + userName - 1), (Shown{true, false, false, false}));
    EXPECT_EQ(shown(title + userName), (Shown{true, true, false, false}));
    EXPECT_EQ(shown(title + userName + website - 1), (Shown{true, true, false, false}));
    EXPECT_EQ(shown(title + userName + website), (Shown{true, true, true, false}));
    EXPECT_EQ(shown(title + userName + website + modified), (Shown{true, true, true, true}));

    // Title takes the rest; the others follow it without gaps.
    const TableColumns wide = tableColumns(700);
    EXPECT_DOUBLE_EQ(wide.x[Column::Title], 0);
    EXPECT_DOUBLE_EQ(wide.width[Column::Title], 700 - userName - website - modified);
    EXPECT_DOUBLE_EQ(wide.x[Column::UserName], wide.width[Column::Title]);
    EXPECT_DOUBLE_EQ(wide.x[Column::Website], wide.x[Column::UserName] + userName);
    EXPECT_DOUBLE_EQ(wide.x[Column::Modified], wide.x[Column::Website] + website);
    EXPECT_DOUBLE_EQ(wide.x[Column::Modified] + wide.width[Column::Modified], 700);
    // Alone, Title takes everything.
    EXPECT_DOUBLE_EQ(tableColumns(60).width[Column::Title], 60);

    EXPECT_TRUE(startsAscending(SortOrder::Key::Title));
    EXPECT_TRUE(startsAscending(SortOrder::Key::UserName));
    EXPECT_TRUE(startsAscending(SortOrder::Key::Website));
    EXPECT_FALSE(startsAscending(SortOrder::Key::DateEdited));
}
