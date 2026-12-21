// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace passwords::ui {

// One place of the sidebar, in the order shown: the categories, which the
// sidebar shows as tiles, then the groups and the tags as lines under
// section headings, which cannot be selected.
struct SidebarItem
{
    enum class Kind {
        AllItems,
        Favourites,
        Passkeys,
        OneTimeCodes,
        Security,
        RecentlyDeleted,
        Section,
        Group,
        Tag,
    };

    bool operator==(const SidebarItem&) const = default;

    std::string id;
    Kind kind = Kind::AllItems;
    // The group's name or the tag; the English source text for the fixed
    // lines and the sections, which the sidebar shows translated.
    std::string title;
    // One of the application's glyphs; empty for a section.
    std::string icon;
    // A group's level below the database's root group, from 0.
    int depth = 0;
    // The entries the place lists; none for a section.
    std::optional<size_t> count;
};

// A category tile rather than a line.
bool isCategory(SidebarItem::Kind kind);

namespace sidebar_ids {
inline constexpr std::string_view AllItems = "all";
inline constexpr std::string_view Favourites = "favourites";
inline constexpr std::string_view Passkeys = "passkeys";
inline constexpr std::string_view OneTimeCodes = "otp";
inline constexpr std::string_view Security = "security";
inline constexpr std::string_view RecentlyDeleted = "deleted";
inline constexpr std::string_view GroupsSection = "section:groups";
inline constexpr std::string_view TagsSection = "section:tags";
inline constexpr std::string_view GroupPrefix = "group:";
inline constexpr std::string_view TagPrefix = "tag:";
}

// 32 lower case hex digits.
std::string uuidToHex(const model::Uuid& uuid);
std::optional<model::Uuid> uuidFromHex(std::string_view hex);

std::string groupItemId(const model::Uuid& uuid);
std::string tagItemId(std::string_view tag);
// The group a "group:" id names; nothing for another id.
std::optional<model::Uuid> groupOfItemId(std::string_view id);
// The tag a "tag:" id names; nothing for another id.
std::optional<std::string> tagOfItemId(std::string_view id);

// What the sidebar counts from outside the database's tree.
struct SidebarCounts
{
    // Entries with a weak or reused password (vault::analyzeSecurity()).
    size_t securityRecommendations = 0;
    // The Passkeys category's entries, once something can tell them; the
    // category shows only while this is set.
    std::optional<size_t> passkeys;
};

// The categories: All, Favourites while an entry is one, Passkeys while
// counted, Codes, Security and Deleted,
// Deleted only while the database keeps deleted entries or still has a
// recycle bin. Then the groups below the root as a tree, depth first in file
// order, without the recycle bin and what it holds, then the entries' tags
// outside the recycle bin as displayTags() gives them, sorted without regard
// to ASCII case. The Groups section shows always, for its New Group
// button; the Tags section only when it has something under it.
//
// Counts: All, Favourites and Codes count the entries outside the recycle bin, Deleted
// those inside it, a group its entries and those of the groups within it,
// a tag the entries outside the recycle bin that carry it.
std::vector<SidebarItem> buildSidebarItems(const model::Database& database, const SidebarCounts& counts = {});

} // namespace passwords::ui
