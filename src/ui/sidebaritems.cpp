// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/sidebaritems.h"

#include <algorithm>
#include <set>

namespace passwords::ui {

static char asciiLower(char c)
{
    return c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c;
}

static bool lessIgnoringCase(const std::string& a, const std::string& b)
{
    const auto lower = std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end(), [](char x, char y) {
        return asciiLower(x) < asciiLower(y);
    });
    if (lower)
        return true;
    const auto higher = std::lexicographical_compare(b.begin(), b.end(), a.begin(), a.end(), [](char x, char y) {
        return asciiLower(x) < asciiLower(y);
    });
    // Equal but for case: a fixed order all the same.
    return !higher && a < b;
}

std::string uuidToHex(const model::Uuid& uuid)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(32);
    for (const uint8_t byte : uuid.bytes) {
        hex.push_back(digits[byte >> 4]);
        hex.push_back(digits[byte & 0xf]);
    }
    return hex;
}

static int hexValue(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

std::optional<model::Uuid> uuidFromHex(std::string_view hex)
{
    if (hex.size() != 32)
        return std::nullopt;
    model::Uuid uuid;
    for (size_t i = 0; i < 16; ++i) {
        const int high = hexValue(hex[2 * i]);
        const int low = hexValue(hex[2 * i + 1]);
        if (high < 0 || low < 0)
            return std::nullopt;
        uuid.bytes[i] = uint8_t(high << 4 | low);
    }
    return uuid;
}

std::string groupItemId(const model::Uuid& uuid)
{
    return std::string(sidebar_ids::GroupPrefix) + uuidToHex(uuid);
}

std::string tagItemId(std::string_view tag)
{
    return std::string(sidebar_ids::TagPrefix) + std::string(tag);
}

std::optional<model::Uuid> groupOfItemId(std::string_view id)
{
    if (!id.starts_with(sidebar_ids::GroupPrefix))
        return std::nullopt;
    return uuidFromHex(id.substr(sidebar_ids::GroupPrefix.size()));
}

std::optional<std::string> tagOfItemId(std::string_view id)
{
    if (!id.starts_with(sidebar_ids::TagPrefix))
        return std::nullopt;
    return std::string(id.substr(sidebar_ids::TagPrefix.size()));
}

static bool isRecycleBin(const model::Database& database, const model::Group& group)
{
    return !database.meta.recycleBinUuid.isNull() && group.uuid == database.meta.recycleBinUuid;
}

static void addGroups(const model::Database& database, const model::Group& parent, int depth,
                      std::vector<SidebarItem>& items)
{
    for (const model::Group& group : parent.groups) {
        if (isRecycleBin(database, group))
            continue;
        items.push_back({groupItemId(group.uuid), SidebarItem::Kind::Group, group.name, "group", depth});
        addGroups(database, group, depth + 1, items);
    }
}

static void collectTags(const model::Database& database, const model::Group& group, std::set<std::string>& tags)
{
    if (isRecycleBin(database, group))
        return;
    for (const model::Entry& entry : group.entries) {
        for (const std::string& tag : entry.tags) {
            if (!tag.empty())
                tags.insert(tag);
        }
    }
    for (const model::Group& child : group.groups)
        collectTags(database, child, tags);
}

std::vector<SidebarItem> buildSidebarItems(const model::Database& database)
{
    using Kind = SidebarItem::Kind;
    std::vector<SidebarItem> items;
    items.push_back({std::string(sidebar_ids::AllItems), Kind::AllItems, "All Items", "all-items", 0});
    items.push_back({std::string(sidebar_ids::OneTimeCodes), Kind::OneTimeCodes, "One-Time Codes", "one-time-codes", 0});
    if (database.meta.recycleBinEnabled || !database.meta.recycleBinUuid.isNull()) {
        items.push_back(
            {std::string(sidebar_ids::RecentlyDeleted), Kind::RecentlyDeleted, "Recently Deleted", "recently-deleted", 0});
    }

    std::vector<SidebarItem> groups;
    addGroups(database, database.root, 0, groups);
    if (!groups.empty()) {
        items.push_back({std::string(sidebar_ids::GroupsSection), Kind::Section, "Groups", {}, 0});
        items.insert(items.end(), groups.begin(), groups.end());
    }

    std::set<std::string> found;
    collectTags(database, database.root, found);
    std::vector<std::string> tags(found.begin(), found.end());
    std::sort(tags.begin(), tags.end(), lessIgnoringCase);
    if (!tags.empty()) {
        items.push_back({std::string(sidebar_ids::TagsSection), Kind::Section, "Tags", {}, 0});
        for (const std::string& tag : tags)
            items.push_back({tagItemId(tag), Kind::Tag, tag, "tag", 0});
    }
    return items;
}

} // namespace passwords::ui
