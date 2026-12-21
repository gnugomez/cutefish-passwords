// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

// Every change the application makes to a database, so that timestamps,
// history, the recycle bin and deleted-object records stay right. Functions
// that return false or Refused have changed nothing.
namespace passwords::vault {

// Random (version 4) from the operating system's generator.
model::Uuid newUuid();

// A root group named `name`, no recycle bin yet (the first recycled item
// creates it), and every Meta timestamp at `now`.
model::Database createDatabase(std::string name, model::Time now);

// The database's own name, dated `now`; the root group keeps its own. False
// when it already has that name.
bool renameDatabase(model::Database& database, std::string name, model::Time now);

// Takes the draft's content; gives it a new UUID, every time at `now` but
// its expiry, and no history. Nullopt when the group does not exist.
std::optional<model::Uuid> addEntry(model::Database& database, const model::Uuid& parentGroup, model::Entry draft, model::Time now);

// As addEntry, for an entry another program kept before: its creation and
// last modification are the times that program recorded (`created`,
// `modified`), so an import does not make old items look new. A time of 0
// or after `now` is `now`, and the creation is never after the
// modification.
std::optional<model::Uuid> addEntryWithTimes(model::Database& database, const model::Uuid& parentGroup,
                                             model::Entry draft, model::Time created, model::Time modified,
                                             model::Time now);

// Replaces the entry's content with `edited`'s: fields, attachments, tags,
// icon, colors, override URL, auto-type, custom data, expiry. Its UUID,
// history, location and the rest of its times are kept. When anything
// differs the last modification and access become `now`, and the old state
// goes to the end of the history, which is trimmed, unless only its form
// changed (vault/digest.h) or the history holds that state already.
bool updateEntry(model::Database& database, const model::Uuid& uuid, const model::Entry& edited, model::Time now);

// Sets the entry's custom data item, or removes it for nullopt, with the
// item's and the entry's last modification at `now` but no history item:
// custom data is what programs keep for themselves, not the user's content.
// The entry's time must advance, or a merge with an older copy would undo
// the change; merging keeps no history of a state that differs from a
// newer one only in custom data either (merge.h). False when the entry is
// missing or already holds that.
bool setEntryCustomData(model::Database& database, const model::Uuid& uuid, const std::string& key,
                        const std::optional<std::string>& value, model::Time now);

// The database's own custom data item, in Meta, as above. Meta custom data
// merges item by item on the item's time, so nothing else changes.
bool setDatabaseCustomData(model::Database& database, const std::string& key, const std::optional<std::string>& value,
                           model::Time now);

// A use of the entry: last access and usage count, not a modification.
bool touchEntry(model::Database& database, const model::Uuid& uuid, model::Time now);

enum class Removal { Refused, Recycled, Deleted };

// Into the recycle bin, creating it when the bin is enabled but missing.
// An entry already in the bin, or any entry while the bin is disabled, is
// deleted permanently instead.
Removal recycleEntry(model::Database& database, const model::Uuid& uuid, model::Time now);
// Out of the bin to the group it was recycled from when that still exists
// outside the bin, else to the root. Refused for an entry not in the bin.
bool restoreEntry(model::Database& database, const model::Uuid& uuid, model::Time now);
// Refused when the target is missing or already the entry's group.
bool moveEntry(model::Database& database, const model::Uuid& uuid, const model::Uuid& targetGroup, model::Time now);
// Removes it and records the deletion.
bool deleteEntryPermanently(model::Database& database, const model::Uuid& uuid, model::Time now);

// Takes the draft's properties, not its entries or groups; gives it a new
// UUID and every time at `now` but its expiry.
std::optional<model::Uuid> addGroup(model::Database& database, const model::Uuid& parentGroup, model::Group draft, model::Time now);
// Name, notes, icon, auto-type and searching settings, tags, custom data
// and expiry from `edited`; a change sets the last modification.
bool updateGroup(model::Database& database, const model::Uuid& uuid, const model::Group& edited, model::Time now);
bool renameGroup(model::Database& database, const model::Uuid& uuid, std::string name, model::Time now);
// Refused for the root, a missing target, the current parent, and the group
// itself or any group within it.
bool moveGroup(model::Database& database, const model::Uuid& uuid, const model::Uuid& targetGroup, model::Time now);
// As recycleEntry. The bin itself is deleted permanently. Refused for the
// root and for a group that holds the bin.
Removal recycleGroup(model::Database& database, const model::Uuid& uuid, model::Time now);
// As restoreEntry.
bool restoreGroup(model::Database& database, const model::Uuid& uuid, model::Time now);
// Records the group and everything within it as deleted. Removing the bin
// or the entry templates group clears that Meta setting. Refused for the
// root.
bool deleteGroupPermanently(model::Database& database, const model::Uuid& uuid, model::Time now);
// Deletes everything in the bin, keeping the bin. The number of entries and
// groups removed.
size_t emptyRecycleBin(model::Database& database, model::Time now);

// The bytes a history item weighs against historyMaxSize: its field keys
// and values, attachment names and contents, tags, custom data, auto-type
// and unknown XML. Attachments shared between items count for each.
int64_t historySize(const model::Entry& item);
// Drops the oldest items until the entry's history is within
// meta.historyMaxItems and meta.historyMaxSize (negative: unlimited).
void trimHistory(model::Entry& entry, const model::Meta& meta);

} // namespace passwords::vault
