// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/editing.h"

#include "vault/digest.h"
#include "vault/removals.h"
#include "vault/search.h"

#include <botan/system_rng.h>

#include <algorithm>
#include <tuple>

namespace passwords::vault {

static constexpr int kRecycleBinIcon = 43;
static constexpr std::string_view kRecycleBinName = "Recycle Bin";
static constexpr std::string_view kGeneratorName = "Cutefish Passwords";

model::Uuid newUuid()
{
    model::Uuid uuid;
    Botan::system_rng().randomize(uuid.bytes.data(), uuid.bytes.size());
    uuid.bytes[6] = uint8_t((uuid.bytes[6] & 0x0F) | 0x40);
    uuid.bytes[8] = uint8_t((uuid.bytes[8] & 0x3F) | 0x80);
    return uuid;
}

// A time for an edit of something last changed at `previous`: now, unless
// that is not later, as when another device's clock ran ahead. An edit
// dated before what it replaces would lose to it in every merge.
static model::Time after(model::Time previous, model::Time now)
{
    return std::max(now, previous + 1);
}

static model::Time latestChange(const model::Times& times)
{
    return std::max(times.lastModification, times.locationChanged);
}

static model::Times newTimes(const model::Times& draft, model::Time now)
{
    model::Times times;
    times.creation = now;
    times.lastModification = now;
    times.lastAccess = now;
    times.locationChanged = now;
    times.expires = draft.expires;
    times.expiry = draft.expiry;
    return times;
}

model::Database createDatabase(std::string name, model::Time now)
{
    model::Database database;
    model::Meta& meta = database.meta;
    meta.generator = std::string(kGeneratorName);
    meta.settingsChanged = now;
    meta.databaseName = name;
    meta.databaseNameChanged = now;
    meta.databaseDescriptionChanged = now;
    meta.defaultUserNameChanged = now;
    meta.masterKeyChanged = now;
    meta.recycleBinEnabled = true;
    meta.recycleBinChanged = now;
    meta.entryTemplatesGroupChanged = now;

    database.root.uuid = newUuid();
    database.root.name = std::move(name);
    database.root.times = newTimes({}, now);
    return database;
}

// Merging removes an object only for a record later than its last change.
static void recordDeletion(model::Database& database, const model::Uuid& uuid, const model::Times& times,
                           model::Time now)
{
    const model::Time time = after(latestChange(times), now);
    for (model::DeletedObject& deleted : database.deletedObjects) {
        if (deleted.uuid == uuid) {
            deleted.deletionTime = std::max(deleted.deletionTime, time);
            return;
        }
    }
    database.deletedObjects.push_back({uuid, time});
}

static size_t recordGroupDeletion(model::Database& database, const model::Group& group, model::Time now)
{
    size_t count = 1;
    recordDeletion(database, group.uuid, group.times, now);
    for (const model::Entry& entry : group.entries) {
        recordDeletion(database, entry.uuid, entry.times, now);
        ++count;
    }
    for (const model::Group& child : group.groups)
        count += recordGroupDeletion(database, child, now);
    return count;
}

int64_t historySize(const model::Entry& item)
{
    int64_t size = 0;
    for (const model::StringField& field : item.strings)
        size += int64_t(field.key.size() + field.value.size());
    for (const model::Attachment& attachment : item.attachments)
        size += int64_t(attachment.name.size() + (attachment.data ? attachment.data->size() : 0));
    for (const std::string& tag : item.tags)
        size += int64_t(tag.size());
    for (const model::CustomDataItem& data : item.customData)
        size += int64_t(data.key.size() + data.value.size());
    size += int64_t(item.autoType.defaultSequence.size());
    for (const model::AutoTypeAssociation& association : item.autoType.associations)
        size += int64_t(association.window.size() + association.keystrokeSequence.size());
    for (const model::UnknownElement& unknown : item.unknown)
        size += int64_t(unknown.xml.size());
    return size;
}

void trimHistory(model::Entry& entry, const model::Meta& meta)
{
    std::vector<model::Entry>& history = entry.history;
    size_t drop = 0;
    if (meta.historyMaxItems >= 0 && history.size() > size_t(meta.historyMaxItems))
        drop = history.size() - size_t(meta.historyMaxItems);
    if (meta.historyMaxSize >= 0) {
        int64_t total = 0;
        for (size_t i = drop; i < history.size(); ++i)
            total += historySize(history[i]);
        while (drop < history.size() && total > meta.historyMaxSize) {
            total -= historySize(history[drop]);
            ++drop;
        }
    }
    history.erase(history.begin(), history.begin() + std::ptrdiff_t(drop));
}

std::optional<model::Uuid> addEntry(model::Database& database, const model::Uuid& parentGroup, model::Entry draft, model::Time now)
{
    model::Group* parent = findGroup(database, parentGroup).item;
    if (!parent)
        return std::nullopt;
    draft.uuid = newUuid();
    draft.times = newTimes(draft.times, now);
    draft.history.clear();
    draft.previousParentGroup = {};
    parent->entries.push_back(std::move(draft));
    return parent->entries.back().uuid;
}

std::optional<model::Uuid> addEntryWithTimes(model::Database& database, const model::Uuid& parentGroup,
                                             model::Entry draft, model::Time created, model::Time modified,
                                             model::Time now)
{
    const std::optional<model::Uuid> uuid = addEntry(database, parentGroup, std::move(draft), now);
    if (!uuid)
        return uuid;
    model::Entry* entry = findEntry(database, *uuid).item;
    const model::Time lastModification = modified > 0 && modified <= now ? modified : now;
    const model::Time creation = created > 0 && created <= lastModification ? created : lastModification;
    entry->times.creation = creation;
    entry->times.lastModification = lastModification;
    entry->times.lastAccess = lastModification;
    return uuid;
}

bool updateEntry(model::Database& database, const model::Uuid& uuid, const model::Entry& edited, model::Time now)
{
    model::Entry* current = findEntry(database, uuid).item;
    if (!current)
        return false;

    model::Entry next = edited;
    next.uuid = current->uuid;
    next.previousParentGroup = current->previousParentGroup;
    next.history.clear();
    next.times = current->times;
    next.times.expires = edited.times.expires;
    next.times.expiry = edited.times.expiry;

    std::vector<model::Entry> history = std::move(current->history);
    current->history.clear();
    if (next == *current) {
        current->history = std::move(history);
        return false;
    }

    // A change of form alone (digest.h) is not another version, and a
    // state the history holds already is not kept twice: merging would
    // fold either into one.
    model::Entry probe = next;
    probe.times.lastModification = current->times.lastModification;
    const detail::Digest state = detail::entryStateDigest(*current);
    const bool formOnly = detail::entryStateDigest(probe) == state;
    const bool held = std::any_of(history.begin(), history.end(), [&](const model::Entry& item) {
        return detail::entryStateDigest(item) == state;
    });
    if (!formOnly && !held) {
        // In the order merging gives a history, which clocks that disagree
        // would otherwise break.
        const auto position = std::upper_bound(history.begin(), history.end(), current->times.lastModification,
                                               [&](model::Time time, const model::Entry& item) {
            return std::make_tuple(time, state) < std::make_tuple(item.times.lastModification, detail::entryStateDigest(item));
        });
        history.insert(position, std::move(*current));
    }
    next.history = std::move(history);
    next.times.lastModification = after(current->times.lastModification, now);
    next.times.lastAccess = std::max(now, next.times.lastModification);
    *current = std::move(next);
    trimHistory(*current, database.meta);
    return true;
}

bool setEntryCustomData(model::Database& database, const model::Uuid& uuid, const std::string& key,
                        const std::optional<std::string>& value, model::Time now)
{
    model::Entry* entry = findEntry(database, uuid).item;
    if (!entry || !setCustomDataItem(entry->customData, key, value, now))
        return false;
    entry->times.lastModification = after(entry->times.lastModification, now);
    return true;
}

bool renameDatabase(model::Database& database, std::string name, model::Time now)
{
    if (database.meta.databaseName == name)
        return false;
    database.meta.databaseName = std::move(name);
    database.meta.databaseNameChanged = after(database.meta.databaseNameChanged, now);
    return true;
}

bool setDatabaseCustomData(model::Database& database, const std::string& key, const std::optional<std::string>& value,
                           model::Time now)
{
    return setCustomDataItem(database.meta.customData, key, value, now);
}

bool touchEntry(model::Database& database, const model::Uuid& uuid, model::Time now)
{
    model::Entry* entry = findEntry(database, uuid).item;
    if (!entry)
        return false;
    entry->times.lastAccess = now;
    ++entry->times.usageCount;
    return true;
}

// The bin's UUID, creating the group at the end of the root when missing.
// Adding to the root moves the root's groups: pointers into them are stale
// afterwards.
static model::Uuid ensureRecycleBin(model::Database& database, model::Time now)
{
    if (const model::Group* bin = recycleBin(database))
        return bin->uuid;
    model::Group bin;
    bin.uuid = newUuid();
    bin.name = std::string(kRecycleBinName);
    bin.iconId = kRecycleBinIcon;
    bin.times = newTimes({}, now);
    bin.enableAutoType = model::TriState::Disabled;
    bin.enableSearching = model::TriState::Disabled;
    database.root.groups.push_back(std::move(bin));
    database.meta.recycleBinUuid = database.root.groups.back().uuid;
    database.meta.recycleBinChanged = after(database.meta.recycleBinChanged, now);
    return database.meta.recycleBinUuid;
}

static void relocateEntry(model::Database& database, const model::Uuid& uuid, const model::Uuid& targetGroup, model::Time now)
{
    const EntryLocation found = findEntry(database, uuid);
    model::Group* target = findGroup(database, targetGroup).item;
    const auto position = found.parent->entries.begin() + (found.item - found.parent->entries.data());
    model::Entry entry = std::move(*position);
    found.parent->entries.erase(position);
    entry.previousParentGroup = found.parent->uuid;
    entry.times.locationChanged = after(entry.times.locationChanged, now);
    target->entries.push_back(std::move(entry));
}

static void eraseEntry(model::Database& database, const model::Uuid& uuid, model::Time now)
{
    const EntryLocation found = findEntry(database, uuid);
    const model::Times times = found.item->times;
    found.parent->entries.erase(found.parent->entries.begin() + (found.item - found.parent->entries.data()));
    recordDeletion(database, uuid, times, now);
}

Removal recycleEntry(model::Database& database, const model::Uuid& uuid, model::Time now)
{
    const EntryLocation found = findEntry(database, uuid);
    if (!found)
        return Removal::Refused;
    if (!database.meta.recycleBinEnabled || isInRecycleBin(database, found.parent->uuid)) {
        eraseEntry(database, uuid, now);
        return Removal::Deleted;
    }
    const model::Uuid bin = ensureRecycleBin(database, now);
    relocateEntry(database, uuid, bin, now);
    return Removal::Recycled;
}

// Where a recycled item goes back to: the group it came from when that is
// still outside the bin and not within the item itself, else the root.
static model::Uuid restoreTarget(const model::Database& database, const model::Uuid& previous, const model::Group* restored)
{
    const model::Group* target = previous.isNull() ? nullptr : findGroup(database, previous).item;
    if (!target || isInRecycleBin(database, target->uuid) || (restored && contains(*restored, target->uuid)))
        return database.root.uuid;
    return target->uuid;
}

bool restoreEntry(model::Database& database, const model::Uuid& uuid, model::Time now)
{
    const EntryLocation found = findEntry(database, uuid);
    if (!found || !isInRecycleBin(database, found.parent->uuid))
        return false;
    const model::Uuid target = restoreTarget(database, found.item->previousParentGroup, nullptr);
    relocateEntry(database, uuid, target, now);
    return true;
}

bool moveEntry(model::Database& database, const model::Uuid& uuid, const model::Uuid& targetGroup, model::Time now)
{
    const EntryLocation found = findEntry(database, uuid);
    if (!found || !findGroup(database, targetGroup) || found.parent->uuid == targetGroup)
        return false;
    relocateEntry(database, uuid, targetGroup, now);
    return true;
}

bool deleteEntryPermanently(model::Database& database, const model::Uuid& uuid, model::Time now)
{
    if (!findEntry(database, uuid))
        return false;
    eraseEntry(database, uuid, now);
    return true;
}

std::optional<model::Uuid> addGroup(model::Database& database, const model::Uuid& parentGroup, model::Group draft, model::Time now)
{
    model::Group* parent = findGroup(database, parentGroup).item;
    if (!parent)
        return std::nullopt;
    draft.uuid = newUuid();
    draft.times = newTimes(draft.times, now);
    draft.previousParentGroup = {};
    draft.entries.clear();
    draft.groups.clear();
    parent->groups.push_back(std::move(draft));
    return parent->groups.back().uuid;
}

bool updateGroup(model::Database& database, const model::Uuid& uuid, const model::Group& edited, model::Time now)
{
    model::Group* group = findGroup(database, uuid).item;
    if (!group)
        return false;
    const auto same = [&] {
        return group->name == edited.name && group->notes == edited.notes && group->iconId == edited.iconId
            && group->customIconUuid == edited.customIconUuid && group->defaultAutoTypeSequence == edited.defaultAutoTypeSequence
            && group->enableAutoType == edited.enableAutoType && group->enableSearching == edited.enableSearching
            && group->tags == edited.tags && group->customData == edited.customData && group->times.expires == edited.times.expires
            && group->times.expiry == edited.times.expiry;
    };
    if (same())
        return false;
    group->name = edited.name;
    group->notes = edited.notes;
    group->iconId = edited.iconId;
    group->customIconUuid = edited.customIconUuid;
    group->defaultAutoTypeSequence = edited.defaultAutoTypeSequence;
    group->enableAutoType = edited.enableAutoType;
    group->enableSearching = edited.enableSearching;
    group->tags = edited.tags;
    group->customData = edited.customData;
    group->times.expires = edited.times.expires;
    group->times.expiry = edited.times.expiry;
    group->times.lastModification = after(group->times.lastModification, now);
    group->times.lastAccess = std::max(now, group->times.lastModification);
    return true;
}

bool renameGroup(model::Database& database, const model::Uuid& uuid, std::string name, model::Time now)
{
    model::Group* group = findGroup(database, uuid).item;
    if (!group || group->name == name)
        return false;
    group->name = std::move(name);
    group->times.lastModification = after(group->times.lastModification, now);
    group->times.lastAccess = std::max(now, group->times.lastModification);
    return true;
}

static void relocateGroup(model::Database& database, const model::Uuid& uuid, const model::Uuid& targetGroup, model::Time now)
{
    const GroupLocation found = findGroup(database, uuid);
    const model::Uuid previousParent = found.parent->uuid;
    const auto position = found.parent->groups.begin() + (found.item - found.parent->groups.data());
    model::Group group = std::move(*position);
    // Erasing moves the siblings, so the target is looked up afterwards.
    found.parent->groups.erase(position);
    group.previousParentGroup = previousParent;
    group.times.locationChanged = after(group.times.locationChanged, now);
    findGroup(database, targetGroup).item->groups.push_back(std::move(group));
}

bool moveGroup(model::Database& database, const model::Uuid& uuid, const model::Uuid& targetGroup, model::Time now)
{
    const GroupLocation found = findGroup(database, uuid);
    if (!found || !found.parent || !findGroup(database, targetGroup) || found.parent->uuid == targetGroup)
        return false;
    if (contains(*found.item, targetGroup))
        return false;
    relocateGroup(database, uuid, targetGroup, now);
    return true;
}

static void eraseGroup(model::Database& database, const model::Uuid& uuid, model::Time now)
{
    const GroupLocation found = findGroup(database, uuid);
    recordGroupDeletion(database, *found.item, now);
    if (!database.meta.recycleBinUuid.isNull() && contains(*found.item, database.meta.recycleBinUuid)) {
        database.meta.recycleBinUuid = {};
        database.meta.recycleBinChanged = after(database.meta.recycleBinChanged, now);
    }
    if (!database.meta.entryTemplatesGroup.isNull() && contains(*found.item, database.meta.entryTemplatesGroup)) {
        database.meta.entryTemplatesGroup = {};
        database.meta.entryTemplatesGroupChanged = after(database.meta.entryTemplatesGroupChanged, now);
    }
    found.parent->groups.erase(found.parent->groups.begin() + (found.item - found.parent->groups.data()));
}

Removal recycleGroup(model::Database& database, const model::Uuid& uuid, model::Time now)
{
    const GroupLocation found = findGroup(database, uuid);
    if (!found || !found.parent)
        return Removal::Refused;
    const model::Group* bin = recycleBin(database);
    if (bin && bin->uuid == uuid) {
        eraseGroup(database, uuid, now);
        return Removal::Deleted;
    }
    if (!database.meta.recycleBinEnabled || isInRecycleBin(database, uuid)) {
        eraseGroup(database, uuid, now);
        return Removal::Deleted;
    }
    if (bin && contains(*found.item, bin->uuid))
        return Removal::Refused;
    const model::Uuid binUuid = ensureRecycleBin(database, now);
    relocateGroup(database, uuid, binUuid, now);
    return Removal::Recycled;
}

bool restoreGroup(model::Database& database, const model::Uuid& uuid, model::Time now)
{
    const GroupLocation found = findGroup(database, uuid);
    const model::Group* bin = recycleBin(database);
    if (!found || !bin || bin->uuid == uuid || !contains(*bin, uuid))
        return false;
    const model::Uuid target = restoreTarget(database, found.item->previousParentGroup, found.item);
    relocateGroup(database, uuid, target, now);
    return true;
}

bool deleteGroupPermanently(model::Database& database, const model::Uuid& uuid, model::Time now)
{
    const GroupLocation found = findGroup(database, uuid);
    if (!found || !found.parent)
        return false;
    eraseGroup(database, uuid, now);
    return true;
}

size_t emptyRecycleBin(model::Database& database, model::Time now)
{
    model::Group* bin = recycleBin(database);
    if (!bin)
        return 0;
    model::Group contents;
    contents.entries = std::move(bin->entries);
    contents.groups = std::move(bin->groups);
    bin->entries.clear();
    bin->groups.clear();
    size_t count = 0;
    for (const model::Entry& entry : contents.entries) {
        recordDeletion(database, entry.uuid, entry.times, now);
        ++count;
    }
    for (const model::Group& group : contents.groups) {
        count += recordGroupDeletion(database, group, now);
        if (!database.meta.entryTemplatesGroup.isNull() && contains(group, database.meta.entryTemplatesGroup)) {
            database.meta.entryTemplatesGroup = {};
            database.meta.entryTemplatesGroupChanged = after(database.meta.entryTemplatesGroupChanged, now);
        }
    }
    return count;
}

} // namespace passwords::vault
