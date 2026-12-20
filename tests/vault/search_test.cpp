// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/search.h"

#include "support.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::vault;
using test::makeEntry;
using test::uuidOf;

namespace {

class SearchTest : public testing::Test
{
protected:
    void SetUp() override
    {
        m_database.root.uuid = uuidOf(1000);
        m_database.root.name = "Root";

        model::Group work;
        work.uuid = uuidOf(1001);
        work.name = "Work";
        model::Group hidden;
        hidden.uuid = uuidOf(1002);
        hidden.name = "Hidden";
        hidden.enableSearching = model::TriState::Disabled;
        model::Group shown;
        shown.uuid = uuidOf(1003);
        shown.name = "Shown again";
        shown.enableSearching = model::TriState::Enabled;
        model::Group inheritsHidden;
        inheritsHidden.uuid = uuidOf(1004);
        model::Group bin;
        bin.uuid = uuidOf(1005);
        bin.name = "Recycle Bin";

        add(m_database.root, 1, makeEntry("Mail", "alice", "https://mail.example.com"));
        add(m_database.root, 2, makeEntry("Bank", "alice@mail.example.com", "https://bank.example.com"));
        add(work, 3, makeEntry("Mailing list", "bob", "https://lists.example.org"));
        add(work, 4, makeEntry("Wiki", "carol", "https://wiki.example.org"));
        add(hidden, 5, makeEntry("Mail secret", "dave"));
        add(shown, 6, makeEntry("Mail shown", "erin"));
        add(inheritsHidden, 7, makeEntry("Mail inherited", "frank"));
        add(bin, 8, makeEntry("Mail recycled", "grace"));

        hidden.groups.push_back(shown);
        hidden.groups.push_back(inheritsHidden);
        m_database.root.groups.push_back(work);
        m_database.root.groups.push_back(hidden);
        m_database.root.groups.push_back(bin);
        m_database.meta.recycleBinUuid = bin.uuid;
    }

    static void add(model::Group& group, int n, model::Entry entry)
    {
        entry.uuid = uuidOf(n);
        group.entries.push_back(std::move(entry));
    }

    std::vector<std::string> titles(std::string_view query, const SearchOptions& options = {}) const
    {
        std::vector<std::string> out;
        for (const model::Entry* entry : search(m_database, query, options))
            out.emplace_back(entry->value(model::fields::Title));
        return out;
    }

    model::Entry* entry(int n) { return findEntry(m_database, uuidOf(n)).item; }

    model::Database m_database;
};

} // namespace

TEST_F(SearchTest, FindsEntriesAndGroups)
{
    EXPECT_EQ(findEntry(m_database, uuidOf(3)).parent->name, "Work");
    EXPECT_EQ(findEntry(std::as_const(m_database), uuidOf(1)).parent, &m_database.root);
    EXPECT_FALSE(findEntry(m_database, uuidOf(99)));
    EXPECT_EQ(findGroup(m_database, uuidOf(1003)).parent->name, "Hidden");
    EXPECT_EQ(findGroup(m_database, uuidOf(1000)).item, &m_database.root);
    EXPECT_EQ(findGroup(m_database, uuidOf(1000)).parent, nullptr);
    EXPECT_FALSE(findGroup(m_database, uuidOf(3)));

    EXPECT_EQ(recycleBin(m_database)->name, "Recycle Bin");
    EXPECT_TRUE(isInRecycleBin(m_database, uuidOf(8)));
    EXPECT_TRUE(isInRecycleBin(m_database, uuidOf(1005)));
    EXPECT_FALSE(isInRecycleBin(m_database, uuidOf(1)));
    m_database.meta.recycleBinUuid = uuidOf(77);
    EXPECT_EQ(recycleBin(m_database), nullptr);
    EXPECT_FALSE(isInRecycleBin(m_database, uuidOf(8)));
}

TEST_F(SearchTest, VisitsEveryEntryWithItsPath)
{
    std::vector<std::string> visited;
    forEachEntry(m_database, [&](const model::Entry& entry, std::span<const model::Group* const> path) {
        std::string line;
        for (const model::Group* group : path)
            line += group->name + "/";
        visited.push_back(line + std::string(entry.value(model::fields::Title)));
    });
    EXPECT_EQ(visited, (std::vector<std::string>{
                           "Root/Mail",
                           "Root/Bank",
                           "Root/Work/Mailing list",
                           "Root/Work/Wiki",
                           "Root/Hidden/Mail secret",
                           "Root/Hidden/Shown again/Mail shown",
                           "Root/Hidden//Mail inherited",
                           "Root/Recycle Bin/Mail recycled",
                       }));
}

TEST_F(SearchTest, RanksMatches)
{
    // Title prefix, then title, then user name, then URL.
    entry(4)->setValue(model::fields::Notes, "see the mail archive");
    EXPECT_EQ(titles("mail"), (std::vector<std::string>{"Mail", "Mail shown", "Mailing list", "Bank", "Wiki"}));
    EXPECT_EQ(titles("MAIL"), titles("mail"));
}

TEST_F(SearchTest, EveryTermMustMatch)
{
    // Both terms reach the user name at worst, so the two tie and sort by title.
    EXPECT_EQ(titles("mail alice"), (std::vector<std::string>{"Bank", "Mail"}));
    EXPECT_EQ(titles("  alice   bank  "), (std::vector<std::string>{"Bank"}));
    EXPECT_EQ(titles("mail zebra"), std::vector<std::string>());
    // The whole query as a prefix outranks terms found apart.
    entry(1)->setValue(model::fields::Title, "Mail list");
    EXPECT_EQ(titles("mail list"), (std::vector<std::string>{"Mail list", "Mailing list"}));
}

TEST_F(SearchTest, SearchedFields)
{
    entry(1)->tags = {"Personal"};
    entry(2)->setValue("Account number", "NL91 ABNA");
    entry(3)->setValue("PIN", "4711", true);
    entry(4)->setValue(model::fields::Notes, "Wombat notes", true);
    EXPECT_EQ(titles("personal"), (std::vector<std::string>{"Mail"}));
    EXPECT_EQ(titles("abna"), (std::vector<std::string>{"Bank"}));
    EXPECT_EQ(titles("4711"), std::vector<std::string>());
    EXPECT_EQ(titles("secret"), (std::vector<std::string>{}));
    EXPECT_EQ(titles("wombat"), (std::vector<std::string>{"Wiki"}));
}

TEST_F(SearchTest, NonAsciiCase)
{
    entry(4)->setValue(model::fields::Title, "Ελληνικά ΣΕΛΙΔΑ");
    entry(3)->setValue(model::fields::Title, "МОСКВА");
    entry(2)->setValue(model::fields::Title, "Café ÉTÉ");
    EXPECT_EQ(titles("σελιδα"), (std::vector<std::string>{"Ελληνικά ΣΕΛΙΔΑ"}));
    EXPECT_EQ(titles("москва"), (std::vector<std::string>{"МОСКВА"}));
    EXPECT_EQ(titles("été"), (std::vector<std::string>{"Café ÉTÉ"}));
}

TEST_F(SearchTest, SearchingDisabledGroups)
{
    // Hidden and its inheriting child are skipped, the child that enables searching is not.
    EXPECT_EQ(titles("inherited"), std::vector<std::string>());
    EXPECT_EQ(titles("shown"), (std::vector<std::string>{"Mail shown"}));
    // An empty query lists everything in scope anyway.
    EXPECT_EQ(titles(""), (std::vector<std::string>{"Bank", "Mail", "Mail inherited", "Mail secret", "Mail shown", "Mailing list", "Wiki"}));
}

TEST_F(SearchTest, RecycleBin)
{
    EXPECT_EQ(titles("recycled"), std::vector<std::string>());
    SearchOptions options;
    options.includeRecycleBin = true;
    EXPECT_EQ(titles("recycled", options), (std::vector<std::string>{"Mail recycled"}));
    SearchOptions inBin;
    inBin.group = uuidOf(1005);
    EXPECT_EQ(titles("", inBin), (std::vector<std::string>{"Mail recycled"}));
}

TEST_F(SearchTest, GroupScope)
{
    SearchOptions options;
    options.group = uuidOf(1001);
    EXPECT_EQ(titles("", options), (std::vector<std::string>{"Mailing list", "Wiki"}));
    EXPECT_EQ(titles("mail", options), (std::vector<std::string>{"Mailing list"}));

    // Inside a group that disables searching, its setting still applies.
    options.group = uuidOf(1004);
    EXPECT_EQ(titles("mail", options), std::vector<std::string>());
    EXPECT_EQ(titles("", options), (std::vector<std::string>{"Mail inherited"}));

    options.group = uuidOf(4242);
    EXPECT_EQ(titles("", options), std::vector<std::string>());
}

TEST_F(SearchTest, TagAndOtpFilters)
{
    entry(1)->tags = {"work", "mail"};
    entry(4)->tags = {"work"};
    entry(4)->setValue(model::fields::Otp, "otpauth://totp/x?secret=GEZDGNBV", true);
    entry(3)->setValue(model::fields::Otp, "not a uri", true);

    SearchOptions tagged;
    tagged.tag = "work";
    EXPECT_EQ(titles("", tagged), (std::vector<std::string>{"Mail", "Wiki"}));
    tagged.tag = "Work";
    EXPECT_EQ(titles("", tagged), std::vector<std::string>());

    SearchOptions otp;
    otp.onlyWithOtp = true;
    EXPECT_EQ(titles("", otp), (std::vector<std::string>{"Wiki"}));
}

TEST_F(SearchTest, TiesSortByTitleThenUuid)
{
    entry(1)->setValue(model::fields::Title, "same");
    entry(2)->setValue(model::fields::Title, "Same");
    const std::vector<const model::Entry*> results = search(m_database, "same");
    ASSERT_EQ(results.size(), 2u);
    EXPECT_EQ(results[0]->uuid, uuidOf(1));
    EXPECT_EQ(results[1]->uuid, uuidOf(2));
}

TEST_F(SearchTest, AllTags)
{
    entry(1)->tags = {"b", "a"};
    entry(4)->tags = {"a", "c"};
    entry(8)->tags = {"binned"};
    EXPECT_EQ(allTags(m_database), (std::vector<std::string>{"a", "b", "c"}));
}
