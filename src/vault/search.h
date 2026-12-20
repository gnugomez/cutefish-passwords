// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Walking a database and finding entries in it.
namespace passwords::vault {

template<typename Item, typename Parent>
struct Location
{
    explicit operator bool() const { return item != nullptr; }

    Item* item = nullptr;
    // Null for the root group.
    Parent* parent = nullptr;
};

using EntryLocation = Location<model::Entry, model::Group>;
using ConstEntryLocation = Location<const model::Entry, const model::Group>;
using GroupLocation = Location<model::Group, model::Group>;
using ConstGroupLocation = Location<const model::Group, const model::Group>;

// Anywhere in the tree; history items are not looked at.
EntryLocation findEntry(model::Database& database, const model::Uuid& uuid);
ConstEntryLocation findEntry(const model::Database& database, const model::Uuid& uuid);
GroupLocation findGroup(model::Database& database, const model::Uuid& uuid);
ConstGroupLocation findGroup(const model::Database& database, const model::Uuid& uuid);

// True when `uuid` is `group` itself or any group or entry within it.
bool contains(const model::Group& group, const model::Uuid& uuid);

// Null when the bin is unset or names a group the database does not have.
model::Group* recycleBin(model::Database& database);
const model::Group* recycleBin(const model::Database& database);
// True for the recycle bin itself and every group and entry in it.
bool isInRecycleBin(const model::Database& database, const model::Uuid& uuid);

namespace detail {

template<typename Visit>
void forEachEntry(const model::Group& group, std::vector<const model::Group*>& path, Visit& visit)
{
    path.push_back(&group);
    for (const model::Entry& entry : group.entries)
        visit(entry, std::span<const model::Group* const>(path));
    for (const model::Group& child : group.groups)
        forEachEntry(child, path, visit);
    path.pop_back();
}

} // namespace detail

// Calls visit(const model::Entry&, std::span<const model::Group* const> path)
// for every entry, depth first in file order; the path runs from the root to
// the entry's own group.
template<typename Visit>
void forEachEntry(const model::Database& database, Visit&& visit)
{
    std::vector<const model::Group*> path;
    detail::forEachEntry(database.root, path, visit);
}

struct SearchOptions
{
    // Searching within the bin, through `group`, always includes it.
    bool includeRecycleBin = false;
    // Only this group and the groups within it; null for the whole database.
    model::Uuid group;
    // Only entries with exactly this tag; empty for any.
    std::string tag;
    // Only entries that give a one-time code.
    bool onlyWithOtp = false;
};

// The query is split on white space, and every term must occur, folded as
// casefold.h says, in the title, user name, URL, notes, a tag, or the value
// of a custom field that is not protected. The password and protected
// custom fields are never looked at.
//
// Ranking, best first: the title starts with the whole query (its terms
// joined by single spaces); every term is in the title; every term is in
// the title or user name; ... or URL; anywhere. Ties sort by folded title,
// then UUID.
//
// Groups whose effective enableSearching (inherited from the parent when
// unset, enabled at the root) is disabled are left out of a query search.
// An empty query lists every entry in scope, sorted by title.
std::vector<const model::Entry*> search(const model::Database& database, std::string_view query, const SearchOptions& options = {});

// Every tag of every entry outside the recycle bin, sorted and unique.
std::vector<std::string> allTags(const model::Database& database);

} // namespace passwords::vault
