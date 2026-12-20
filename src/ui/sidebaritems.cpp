// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/sidebaritems.h"

#include "ui/entrydetaildata.h"
#include "vault/totp.h"

#include <algorithm>
#include <map>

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

bool isCategory(SidebarItem::Kind kind)
{
    switch (kind) {
    case SidebarItem::Kind::AllItems:
    case SidebarItem::Kind::Favourites:
    case SidebarItem::Kind::Passkeys:
    case SidebarItem::Kind::OneTimeCodes:
    case SidebarItem::Kind::Security:
    case SidebarItem::Kind::RecentlyDeleted:
        return true;
    case SidebarItem::Kind::Section:
    case SidebarItem::Kind::Group:
    case SidebarItem::Kind::Tag:
        return false;
    }
    return false;
}

static bool isRecycleBin(const model::Database& database, const model::Group& group)
{
    return !database.meta.recycleBinUuid.isNull() && group.uuid == database.meta.recycleBinUuid;
}

static bool hasCode(const model::Entry& entry)
{
    return vault::totpConfig(entry).has_value();
}

static size_t countEntries(const model::Group& group)
{
    size_t count = group.entries.size();
    for (const model::Group& child : group.groups)
        count += countEntries(child);
    return count;
}

// Adds each group's line before those of the groups within it, and returns
// the entries of the groups it added.
static size_t addGroups(const model::Database& database, const model::Group& parent, int depth,
                        std::vector<SidebarItem>& items)
{
    size_t total = 0;
    for (const model::Group& group : parent.groups) {
        if (isRecycleBin(database, group))
            continue;
        const size_t index = items.size();
        items.push_back({groupItemId(group.uuid), SidebarItem::Kind::Group, group.name, "group", depth, std::nullopt});
        const size_t count = group.entries.size() + addGroups(database, group, depth + 1, items);
        items[index].count = count;
        total += count;
    }
    return total;
}

struct Census
{
    size_t entries = 0;
    size_t codes = 0;
    size_t favourites = 0;
    std::map<std::string, size_t> tags;
};

static void takeCensus(const model::Database& database, const model::Group& group, Census& census)
{
    if (isRecycleBin(database, group))
        return;
    for (const model::Entry& entry : group.entries) {
        ++census.entries;
        if (hasCode(entry))
            ++census.codes;
        if (isFavourite(entry))
            ++census.favourites;
        for (const std::string& tag : displayTags(entry))
            ++census.tags[tag];
    }
    for (const model::Group& child : group.groups)
        takeCensus(database, child, census);
}

static const model::Group* findGroup(const model::Group& group, const model::Uuid& uuid)
{
    if (group.uuid == uuid)
        return &group;
    for (const model::Group& child : group.groups) {
        if (const model::Group* found = findGroup(child, uuid))
            return found;
    }
    return nullptr;
}

std::vector<SidebarItem> buildSidebarItems(const model::Database& database, const SidebarCounts& counts)
{
    using Kind = SidebarItem::Kind;
    Census census;
    takeCensus(database, database.root, census);

    std::vector<SidebarItem> items;
    items.push_back({std::string(sidebar_ids::AllItems), Kind::AllItems, "All", "all-items", 0, census.entries});
    if (census.favourites > 0)
        items.push_back({std::string(sidebar_ids::Favourites), Kind::Favourites, "Favourites", "favourite-filled", 0,
                         census.favourites});
    if (counts.passkeys)
        items.push_back({std::string(sidebar_ids::Passkeys), Kind::Passkeys, "Passkeys", "passkey", 0, counts.passkeys});
    items.push_back({std::string(sidebar_ids::OneTimeCodes), Kind::OneTimeCodes, "Codes", "one-time-codes", 0, census.codes});
    items.push_back({std::string(sidebar_ids::Security), Kind::Security, "Security",
                     counts.securityRecommendations > 0 ? "security" : "security-clear", 0,
                     counts.securityRecommendations});
    if (database.meta.recycleBinEnabled || !database.meta.recycleBinUuid.isNull()) {
        const model::Group* bin =
            database.meta.recycleBinUuid.isNull() ? nullptr : findGroup(database.root, database.meta.recycleBinUuid);
        items.push_back({std::string(sidebar_ids::RecentlyDeleted), Kind::RecentlyDeleted, "Deleted",
                         "recently-deleted", 0, bin ? countEntries(*bin) : 0});
    }

    std::vector<SidebarItem> groups;
    addGroups(database, database.root, 0, groups);
    if (!groups.empty()) {
        items.push_back({std::string(sidebar_ids::GroupsSection), Kind::Section, "Groups", {}, 0, std::nullopt});
        items.insert(items.end(), groups.begin(), groups.end());
    }

    std::vector<std::pair<std::string, size_t>> tags(census.tags.begin(), census.tags.end());
    std::sort(tags.begin(), tags.end(), [](const auto& a, const auto& b) { return lessIgnoringCase(a.first, b.first); });
    if (!tags.empty()) {
        items.push_back({std::string(sidebar_ids::TagsSection), Kind::Section, "Tags", {}, 0, std::nullopt});
        for (const auto& [tag, count] : tags)
            items.push_back({tagItemId(tag), Kind::Tag, tag, "tag", 0, count});
    }
    return items;
}

} // namespace passwords::ui
