// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support/sampledatabase.h"
#include "ui/sidebaritems.h"

#include "browser/entry_fields.h"

#include <gtest/gtest.h>

#include <algorithm>

using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;
using Kind = SidebarItem::Kind;

static std::vector<std::string> ids(const std::vector<SidebarItem>& items)
{
    std::vector<std::string> result;
    for (const SidebarItem& item : items)
        result.push_back(item.id);
    return result;
}

static const SidebarItem* findTitle(const std::vector<SidebarItem>& items, const std::string& title)
{
    const auto it = std::find_if(items.begin(), items.end(), [&](const SidebarItem& item) { return item.title == title; });
    return it == items.end() ? nullptr : &*it;
}

TEST(SidebarItems, UuidHexRoundTrips)
{
    model::Uuid uuid;
    for (size_t i = 0; i < uuid.bytes.size(); ++i)
        uuid.bytes[i] = uint8_t(i * 17);
    const std::string hex = uuidToHex(uuid);
    EXPECT_EQ(hex, "00112233445566778899aabbccddeeff");
    EXPECT_EQ(uuidFromHex(hex), uuid);
    EXPECT_EQ(uuidFromHex("00112233445566778899AABBCCDDEEFF"), uuid);
    EXPECT_FALSE(uuidFromHex("0011"));
    EXPECT_FALSE(uuidFromHex("zz112233445566778899aabbccddeeff"));
}

TEST(SidebarItems, ItemIdsRoundTrip)
{
    const model::Uuid uuid = uuidOf(42);
    EXPECT_EQ(groupOfItemId(groupItemId(uuid)), uuid);
    EXPECT_FALSE(groupOfItemId("tag:x"));
    EXPECT_EQ(tagOfItemId(tagItemId("paper work")), "paper work");
    EXPECT_FALSE(tagOfItemId(groupItemId(uuid)));
    EXPECT_FALSE(tagOfItemId(std::string(sidebar_ids::AllItems)));
}

// The Groups heading stays, for its New Group button.
TEST(SidebarItems, EmptyDatabaseHasTheCategoriesAndTheGroupsHeading)
{
    model::Database database;
    database.meta.recycleBinEnabled = false;
    const std::vector<SidebarItem> items = buildSidebarItems(database);
    EXPECT_EQ(ids(items), (std::vector<std::string>{"all", "otp", "security", "section:groups"}));
    EXPECT_EQ(items[0].kind, Kind::AllItems);
    EXPECT_EQ(items[1].kind, Kind::OneTimeCodes);
    EXPECT_EQ(items[2].kind, Kind::Security);
    EXPECT_EQ(items[3].kind, Kind::Section);
    for (size_t i = 0; i < 3; ++i) {
        EXPECT_TRUE(isCategory(items[i].kind));
        EXPECT_EQ(items[i].count, size_t(0));
    }
    // No recommendation: the all-clear glyph.
    EXPECT_EQ(items[2].icon, "security-clear");
}

TEST(SidebarItems, RecentlyDeletedFollowsTheRecycleBin)
{
    model::Database database;
    database.meta.recycleBinEnabled = true;
    EXPECT_EQ(ids(buildSidebarItems(database)),
              (std::vector<std::string>{"all", "otp", "security", "deleted", "section:groups"}));
    database.meta.recycleBinEnabled = false;
    database.meta.recycleBinUuid = uuidOf(5);
    const std::vector<std::string> kept = ids(buildSidebarItems(database));
    EXPECT_EQ(kept[kept.size() - 2], "deleted");
}

TEST(SidebarItems, PasskeysShowOnlyWhileCounted)
{
    model::Database database;
    database.meta.recycleBinEnabled = true;
    SidebarCounts counts;
    counts.passkeys = 3;
    const std::vector<SidebarItem> items = buildSidebarItems(database, counts);
    // The tiles in the order they read, two to a row.
    EXPECT_EQ(ids(items), (std::vector<std::string>{"all", "passkeys", "otp", "security", "deleted", "section:groups"}));
    EXPECT_EQ(items[1].kind, Kind::Passkeys);
    EXPECT_EQ(items[1].count, size_t(3));
    EXPECT_EQ(items[1].icon, "passkey");
}

TEST(SidebarItems, SecurityTakesItsCountFromTheCaller)
{
    SidebarCounts counts;
    counts.securityRecommendations = 4;
    const std::vector<SidebarItem> items = buildSidebarItems(sampleDatabase(), counts);
    const auto security = std::find_if(items.begin(), items.end(),
                                       [](const SidebarItem& item) { return item.kind == Kind::Security; });
    ASSERT_NE(security, items.end());
    EXPECT_EQ(security->count, size_t(4));
    EXPECT_EQ(security->icon, "security");
}

TEST(SidebarItems, CountsFollowWhatEachPlaceLists)
{
    const model::Database database = sampleDatabase();
    const std::vector<SidebarItem> items = buildSidebarItems(database);
    const auto countOf = [&items](const std::string& id) -> std::optional<size_t> {
        for (const SidebarItem& item : items) {
            if (item.id == id)
                return item.count;
        }
        return std::nullopt;
    };
    EXPECT_EQ(countOf("all"), allEntries(database).size());
    size_t codes = 0;
    for (const model::Entry* entry : allEntries(database))
        codes += !entry->value(model::fields::Otp).empty();
    EXPECT_EQ(countOf("otp"), codes);
    EXPECT_EQ(countOf("deleted"), size_t(1));
    // A group counts the groups within it.
    const SidebarItem* work = findTitle(items, "Work");
    const SidebarItem* servers = findTitle(items, "Servers");
    const SidebarItem* legacy = findTitle(items, "Legacy");
    ASSERT_TRUE(work && servers && legacy);
    EXPECT_EQ(servers->count, size_t(4));
    EXPECT_EQ(legacy->count, size_t(1));
    EXPECT_EQ(work->count, size_t(10));
    EXPECT_EQ(countOf(tagItemId("important")), size_t(4));
    for (const SidebarItem& item : items) {
        if (item.kind == Kind::Section) {
            EXPECT_FALSE(item.count);
        }
    }
}

TEST(SidebarItems, AnEntryCountsOnceForATagItRepeats)
{
    model::Database database;
    database.meta.recycleBinEnabled = false;
    database.root.entries.push_back(makeEntry(1, "A"));
    database.root.entries.back().tags = {"x", "x"};
    for (const SidebarItem& item : buildSidebarItems(database)) {
        if (item.kind == Kind::Tag) {
            EXPECT_EQ(item.count, size_t(1));
        }
    }
}

// The tag the protocol gives a passkey's entry is the Passkeys category's;
// the same word on an entry without a passkey is the user's own tag.
TEST(SidebarItems, ThePasskeyTagIsNotListedUnderTags)
{
    model::Database database;
    database.meta.recycleBinEnabled = false;
    database.root.entries.push_back(makeEntry(1, "Forum"));
    database.root.entries.back().setValue(std::string(browser::passkey_fields::RelyingParty), "forum.example");
    database.root.entries.back().tags = {std::string(browser::kPasskeyTag), "work"};
    std::vector<std::string> tags;
    for (const SidebarItem& item : buildSidebarItems(database, {.passkeys = 1})) {
        if (item.kind == Kind::Tag)
            tags.push_back(item.title);
    }
    EXPECT_EQ(tags, std::vector<std::string>{"work"});

    database.root.entries.push_back(makeEntry(2, "Notes"));
    database.root.entries.back().tags = {std::string(browser::kPasskeyTag)};
    tags.clear();
    for (const SidebarItem& item : buildSidebarItems(database, {.passkeys = 1})) {
        if (item.kind == Kind::Tag)
            tags.push_back(item.title + ":" + std::to_string(item.count.value_or(0)));
    }
    EXPECT_EQ(tags, (std::vector<std::string>{"Passkey:1", "work:1"}));
}

TEST(SidebarItems, GroupsNestDepthFirstWithoutTheRecycleBin)
{
    const model::Database database = sampleDatabase();
    const std::vector<SidebarItem> items = buildSidebarItems(database);
    std::vector<std::pair<std::string, int>> groups;
    for (const SidebarItem& item : items) {
        if (item.kind == Kind::Group) {
            groups.emplace_back(item.title, item.depth);
            EXPECT_EQ(item.icon, "group");
        }
    }
    const std::vector<std::pair<std::string, int>> expected{
        {"Personal", 0}, {"Social", 1}, {"Finance", 0}, {"Cards", 1}, {"Work", 0},
        {"Servers", 1},  {"Legacy", 2}, {"Home", 0},
    };
    EXPECT_EQ(groups, expected);
    EXPECT_EQ(findTitle(items, "Recycle Bin"), nullptr);
    EXPECT_EQ(findTitle(items, "Household"), nullptr);

    const SidebarItem* work = findTitle(items, "Work");
    ASSERT_TRUE(work);
    EXPECT_EQ(groupOfItemId(work->id), uuidOf(0x10005));
}

TEST(SidebarItems, SectionsComeBeforeTheirItems)
{
    const std::vector<SidebarItem> items = buildSidebarItems(sampleDatabase());
    const std::vector<std::string> all = ids(items);
    const auto groups = std::find(all.begin(), all.end(), std::string(sidebar_ids::GroupsSection));
    const auto tags = std::find(all.begin(), all.end(), std::string(sidebar_ids::TagsSection));
    ASSERT_NE(groups, all.end());
    ASSERT_NE(tags, all.end());
    EXPECT_LT(groups, tags);
    EXPECT_EQ(items[size_t(groups - all.begin()) + 1].title, "Personal");
    EXPECT_EQ(items[size_t(groups - all.begin())].kind, Kind::Section);
}

TEST(SidebarItems, TagsAreSortedAndSkipTheRecycleBin)
{
    const std::vector<SidebarItem> items = buildSidebarItems(sampleDatabase());
    std::vector<std::string> tags;
    for (const SidebarItem& item : items) {
        if (item.kind == Kind::Tag) {
            tags.push_back(item.title);
            EXPECT_EQ(item.icon, "tag");
            EXPECT_EQ(tagOfItemId(item.id), item.title);
        }
    }
    EXPECT_EQ(tags, (std::vector<std::string>{"dev", "important", "learning", "paperwork"}));
}

TEST(SidebarItems, TagsSortIgnoringCaseAndAppearOnce)
{
    model::Database database;
    database.meta.recycleBinEnabled = false;
    database.root.entries.push_back(makeEntry(1, "A"));
    database.root.entries.back().tags = {"beta", "Alpha"};
    database.root.entries.push_back(makeEntry(2, "B"));
    database.root.entries.back().tags = {"beta", "gamma"};
    std::vector<std::string> tags;
    for (const SidebarItem& item : buildSidebarItems(database)) {
        if (item.kind == Kind::Tag)
            tags.push_back(item.title);
    }
    EXPECT_EQ(tags, (std::vector<std::string>{"Alpha", "beta", "gamma"}));
}

TEST(SidebarItems, OnlyTheGroupsSectionShowsWithoutChildren)
{
    model::Database database;
    database.meta.recycleBinEnabled = false;
    database.root.entries.push_back(makeEntry(1, "A"));
    const std::vector<std::string> all = ids(buildSidebarItems(database));
    EXPECT_EQ(std::count(all.begin(), all.end(), std::string(sidebar_ids::GroupsSection)), 1);
    EXPECT_EQ(all.back(), std::string(sidebar_ids::GroupsSection));
    EXPECT_EQ(std::count(all.begin(), all.end(), std::string(sidebar_ids::TagsSection)), 0);
}
