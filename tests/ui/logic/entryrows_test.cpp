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

TEST(EntryRows, WhatCanBeCopied)
{
    const EntryRow plain = entryRowFor(makeEntry(1, "Plain"));
    EXPECT_FALSE(plain.hasUserName);
    EXPECT_FALSE(plain.hasVerificationCode);
    model::Entry entry = makeEntry(2, "Bank", "sam");
    entry.setValue(model::fields::Otp, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", true);
    const EntryRow row = entryRowFor(entry);
    EXPECT_TRUE(row.hasUserName);
    EXPECT_TRUE(row.hasVerificationCode);
    model::Entry legacy = makeEntry(3, "Old");
    legacy.setValue("TOTP Seed", "JBSWY3DPEHPK3PXP", true);
    EXPECT_TRUE(entryRowFor(legacy).hasVerificationCode);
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
