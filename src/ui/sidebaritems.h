// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace passwords::ui {

// One line of the sidebar, in the order shown. Section lines head the groups
// and the tags and cannot be selected.
struct SidebarItem
{
    enum class Kind {
        AllItems,
        OneTimeCodes,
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
};

namespace sidebar_ids {
inline constexpr std::string_view AllItems = "all";
inline constexpr std::string_view OneTimeCodes = "otp";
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

// The fixed lines, then the groups below the root as a tree, depth first in
// file order, without the recycle bin and what it holds, then the entries'
// tags outside the recycle bin, sorted without regard to ASCII case. A
// section shows only when it has something under it; Recently Deleted only
// while the database keeps deleted entries, or still has a recycle bin.
std::vector<SidebarItem> buildSidebarItems(const model::Database& database);

} // namespace passwords::ui
