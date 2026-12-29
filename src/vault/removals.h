// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Removed custom data items. KDBX records deleted entries and groups but
// not removed custom data, so a removal is kept as one more item of the
// same custom data, under this application's own name: one line per
// removed key, "<time> <key>". Other programs keep it as any item they do
// not know, and every reader of a key finds nothing, as the item itself is
// gone. Merging honors it (merge.h): a removal beats a value that is not
// newer, and a value set after it beats the removal.
namespace passwords::vault {

// Databases hold this name, so it stays when the application's changes.
inline constexpr std::string_view kRemovedCustomDataKey = "org.cutefish.Passwords.RemovedCustomData";

// How long a removal is remembered: a copy that has not been merged for
// longer may bring the item back.
inline constexpr model::Time kRemovalLifetime = 400 * 24 * 60 * 60;

// Removed keys and when they were removed.
using CustomDataRemovals = std::map<std::string, model::Time>;

// The removals `items` records; lines that do not parse are skipped.
CustomDataRemovals customDataRemovals(const std::vector<model::CustomDataItem>& items);

// Each key's later removal of the two.
void addRemovals(CustomDataRemovals& removals, const CustomDataRemovals& others);

// Drops every item whose removal is at or after the item's last
// modification (an item without a time is older than any removal), forgets
// the removals of items set after them, and writes what is left of
// `removals` as the record, or drops the record when nothing is.
void applyRemovals(std::vector<model::CustomDataItem>& items, CustomDataRemovals removals);

// Sets `key` to `value`, or removes it for nullopt and records that, dated
// `now`, or one second after the item's own time or its earlier removal
// when either is not before `now`, so that the change beats both on every
// device. Removals older than kRemovalLifetime are forgotten. False when
// the items already hold that, and for the record's own key.
bool setCustomDataItem(std::vector<model::CustomDataItem>& items, const std::string& key,
                       const std::optional<std::string>& value, model::Time now);

// The keys of the items but the record of removals, sorted, each once.
std::vector<std::string> liveCustomDataKeys(const std::vector<model::CustomDataItem>& items);

} // namespace passwords::vault
