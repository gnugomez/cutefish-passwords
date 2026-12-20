// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support/sampledatabase.h"
#include "ui/sidebaritems.h"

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

TEST(SidebarItems, EmptyDatabaseHasTheFixedItemsOnly)
{
    model::Database database;
    database.meta.recycleBinEnabled = false;
    const std::vector<SidebarItem> items = buildSidebarItems(database);
    EXPECT_EQ(ids(items), (std::vector<std::string>{"all", "otp"}));
    EXPECT_EQ(items[0].kind, Kind::AllItems);
    EXPECT_EQ(items[1].kind, Kind::OneTimeCodes);
}

TEST(SidebarItems, RecentlyDeletedFollowsTheRecycleBin)
{
    model::Database database;
    database.meta.recycleBinEnabled = true;
    EXPECT_EQ(ids(buildSidebarItems(database)), (std::vector<std::string>{"all", "otp", "deleted"}));
    database.meta.recycleBinEnabled = false;
    database.meta.recycleBinUuid = uuidOf(5);
    EXPECT_EQ(ids(buildSidebarItems(database)).back(), "deleted");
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

TEST(SidebarItems, NoSectionWithoutChildren)
{
    model::Database database;
    database.meta.recycleBinEnabled = false;
    database.root.entries.push_back(makeEntry(1, "A"));
    const std::vector<std::string> all = ids(buildSidebarItems(database));
    EXPECT_EQ(std::count(all.begin(), all.end(), std::string(sidebar_ids::GroupsSection)), 0);
    EXPECT_EQ(std::count(all.begin(), all.end(), std::string(sidebar_ids::TagsSection)), 0);
}
