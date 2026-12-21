// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/merge.h"

#include "vault/digest.h"
#include "vault/editing.h"
#include "vault/removals.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <optional>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace passwords::vault {

using detail::Digest;
using model::Time;
using model::Uuid;

static constexpr Time kNever = std::numeric_limits<Time>::min();

namespace {

struct UuidHash
{
    size_t operator()(const Uuid& uuid) const
    {
        uint64_t high = 0;
        uint64_t low = 0;
        std::memcpy(&high, uuid.bytes.data(), sizeof high);
        std::memcpy(&low, uuid.bytes.data() + sizeof high, sizeof low);
        return std::hash<uint64_t>()(high ^ (low * 0x9E3779B97F4A7C15ull));
    }
};

template<typename T>
using UuidMap = std::unordered_map<Uuid, T, UuidHash>;

// Where one side holds an object.
struct Node
{
    const model::Entry* entry = nullptr;
    const model::Group* group = nullptr;
    // Null for the root.
    Uuid parent;
    size_t index = 0;
};

using Index = UuidMap<Node>;

struct Placement
{
    Uuid parent;
    Uuid previous;
    Time changed = 0;
};

// An entry or group of the merged database before the tree is built.
struct Object
{
    const Node* local = nullptr;
    const Node* remote = nullptr;
    bool isGroup = false;
    Placement placement;
    // The latest modification or move on either side.
    Time changed = 0;
    bool removed = false;
    Time removedAt = 0;
    // Removed only because its group was, so it has no record yet.
    bool inherited = false;
    bool updated = false;
};

using Children = UuidMap<std::vector<Uuid>>;

} // namespace

// False when an object has no UUID or shares one with another.
static bool indexGroup(const model::Group& group, const Uuid& parent, size_t position, Index& index)
{
    bool unique = !group.uuid.isNull() && index.try_emplace(group.uuid, Node{nullptr, &group, parent, position}).second;
    for (size_t i = 0; i < group.entries.size(); ++i) {
        const Uuid& uuid = group.entries[i].uuid;
        const bool added =
            !uuid.isNull() && index.try_emplace(uuid, Node{&group.entries[i], nullptr, group.uuid, i}).second;
        unique = added && unique;
    }
    for (size_t i = 0; i < group.groups.size(); ++i)
        unique = indexGroup(group.groups[i], group.uuid, i, index) && unique;
    return unique;
}

static const model::Times& timesOf(const Node& node)
{
    return node.entry ? node.entry->times : node.group->times;
}

static Placement placementOf(const Node& node)
{
    const Uuid& previous = node.entry ? node.entry->previousParentGroup : node.group->previousParentGroup;
    return {node.parent, previous, timesOf(node).locationChanged};
}

static bool isLater(const Placement& a, const Placement& b)
{
    return std::tie(a.changed, a.parent, a.previous) > std::tie(b.changed, b.parent, b.previous);
}

static Time latestChange(const Node& node)
{
    const model::Times& times = timesOf(node);
    return std::max(times.lastModification, times.locationChanged);
}

template<typename T>
static void takeLater(T& value, Time& changed, const T& otherValue, Time otherChanged)
{
    if (std::tie(otherChanged, otherValue) > std::tie(changed, value)) {
        value = otherValue;
        changed = otherChanged;
    }
}

// Memory protection is left out: some programs write it incompletely
// without changing settingsChanged, so it reads back as the defaults.
static auto settingsKey(const model::Meta& meta)
{
    return std::make_tuple(meta.settingsChanged.value_or(kNever), meta.maintenanceHistoryDays, meta.color, meta.masterKeyChangeRec,
                           meta.masterKeyChangeForce, meta.masterKeyChangeForceOnce, meta.recycleBinEnabled, meta.historyMaxItems,
                           meta.historyMaxSize);
}

// Later settingsChanged first; at an equal time, the protection that sets
// more fields apart from the defaults, so a rewrite that lost it does not win.
static auto protectionKey(const model::Meta& meta)
{
    const model::MemoryProtection& protection = meta.memoryProtection;
    const model::MemoryProtection defaults;
    const int own = (protection.title != defaults.title) + (protection.userName != defaults.userName)
        + (protection.password != defaults.password) + (protection.url != defaults.url) + (protection.notes != defaults.notes);
    return std::make_tuple(meta.settingsChanged.value_or(kNever), own, protection.title, protection.userName, protection.password,
                           protection.url, protection.notes);
}

static void mergeCustomData(std::vector<model::CustomDataItem>& items, const std::vector<model::CustomDataItem>& others)
{
    CustomDataRemovals removals = customDataRemovals(items);
    addRemovals(removals, customDataRemovals(others));
    for (const model::CustomDataItem& other : others) {
        if (other.key == kRemovedCustomDataKey)
            continue;
        const auto found = std::find_if(items.begin(), items.end(), [&](const model::CustomDataItem& item) {
            return item.key == other.key;
        });
        if (found == items.end()) {
            items.push_back(other);
            continue;
        }
        const Time otherTime = other.lastModification.value_or(kNever);
        const Time time = found->lastModification.value_or(kNever);
        if (std::tie(otherTime, other.value) > std::tie(time, found->value))
            *found = other;
    }
    applyRemovals(items, std::move(removals));
}

static void mergeCustomIcons(std::vector<model::CustomIcon>& icons, const std::vector<model::CustomIcon>& others)
{
    for (const model::CustomIcon& other : others) {
        const auto found = std::find_if(icons.begin(), icons.end(), [&](const model::CustomIcon& icon) {
            return icon.uuid == other.uuid;
        });
        if (found == icons.end()) {
            icons.push_back(other);
            continue;
        }
        const Time otherTime = other.lastModification.value_or(kNever);
        const Time time = found->lastModification.value_or(kNever);
        if (std::tie(otherTime, other.data, other.name) > std::tie(time, found->data, found->name))
            *found = other;
    }
}

static model::Meta mergeMeta(const model::Meta& local, const model::Meta& remote)
{
    model::Meta meta = local;
    takeLater(meta.databaseName, meta.databaseNameChanged, remote.databaseName, remote.databaseNameChanged);
    takeLater(meta.databaseDescription, meta.databaseDescriptionChanged, remote.databaseDescription, remote.databaseDescriptionChanged);
    takeLater(meta.defaultUserName, meta.defaultUserNameChanged, remote.defaultUserName, remote.defaultUserNameChanged);
    takeLater(meta.recycleBinUuid, meta.recycleBinChanged, remote.recycleBinUuid, remote.recycleBinChanged);
    takeLater(meta.entryTemplatesGroup, meta.entryTemplatesGroupChanged, remote.entryTemplatesGroup, remote.entryTemplatesGroupChanged);
    meta.masterKeyChanged = std::max(meta.masterKeyChanged, remote.masterKeyChanged);

    if (settingsKey(remote) > settingsKey(meta)) {
        meta.settingsChanged = remote.settingsChanged;
        meta.maintenanceHistoryDays = remote.maintenanceHistoryDays;
        meta.color = remote.color;
        meta.masterKeyChangeRec = remote.masterKeyChangeRec;
        meta.masterKeyChangeForce = remote.masterKeyChangeForce;
        meta.masterKeyChangeForceOnce = remote.masterKeyChangeForceOnce;
        meta.recycleBinEnabled = remote.recycleBinEnabled;
        meta.historyMaxItems = remote.historyMaxItems;
        meta.historyMaxSize = remote.historyMaxSize;
    }
    if (protectionKey(remote) > protectionKey(local))
        meta.memoryProtection = remote.memoryProtection;

    mergeCustomData(meta.customData, remote.customData);
    mergeCustomIcons(meta.customIcons, remote.customIcons);
    return meta;
}

// Everything of a group but its entries and groups.
static model::Group properties(const model::Group& group)
{
    model::Group copy;
    copy.uuid = group.uuid;
    copy.name = group.name;
    copy.notes = group.notes;
    copy.iconId = group.iconId;
    copy.customIconUuid = group.customIconUuid;
    copy.times = group.times;
    copy.isExpanded = group.isExpanded;
    copy.defaultAutoTypeSequence = group.defaultAutoTypeSequence;
    copy.enableAutoType = group.enableAutoType;
    copy.enableSearching = group.enableSearching;
    copy.lastTopVisibleEntry = group.lastTopVisibleEntry;
    copy.previousParentGroup = group.previousParentGroup;
    copy.tags = group.tags;
    copy.customData = group.customData;
    copy.unknown = group.unknown;
    return copy;
}

static model::Group mergedGroup(const Object& object)
{
    const model::Group* a = object.local ? object.local->group : nullptr;
    const model::Group* b = object.remote ? object.remote->group : nullptr;
    model::Group merged;
    if (!a && !b) {
        // Unreachable: merge() refuses a root that is not a group, and any
        // other object keeps the kind of the side it is attached from.
    } else if (a && b) {
        const Digest digestA = detail::groupStateDigest(*a);
        const Digest digestB = detail::groupStateDigest(*b);
        const detail::Richness richnessA = detail::groupRichness(*a);
        const detail::Richness richnessB = detail::groupRichness(*b);
        // Equal states keep the richer form, and the local one of two
        // equally rich, so a rewrite of the same state changes nothing.
        const bool aWins = std::tie(a->times.lastModification, digestA, richnessA)
            >= std::tie(b->times.lastModification, digestB, richnessB);
        merged = properties(aWins ? *a : *b);
        merged.times.lastAccess = std::max(a->times.lastAccess, b->times.lastAccess);
        merged.times.usageCount = std::max(a->times.usageCount, b->times.usageCount);
    } else {
        merged = properties(a ? *a : *b);
    }
    merged.previousParentGroup = object.placement.previous;
    merged.times.locationChanged = object.placement.changed;
    return merged;
}

static model::Entry withoutHistory(const model::Entry& entry)
{
    model::Entry copy = entry;
    copy.history.clear();
    return copy;
}

static bool recordsRemovals(const model::Entry& entry)
{
    return std::any_of(entry.customData.begin(), entry.customData.end(), [](const model::CustomDataItem& item) {
        return item.key == kRemovedCustomDataKey;
    });
}

static model::Entry mergedEntry(const Object& object, const model::Meta& meta)
{
    const model::Entry* a = object.local ? object.local->entry : nullptr;
    const model::Entry* b = object.remote ? object.remote->entry : nullptr;
    // A custom data item removed on one side goes from both before they are
    // compared, so that an edit of anything else does not bring it back.
    model::Entry withRemovalsA;
    model::Entry withRemovalsB;
    if (a && b && (recordsRemovals(*a) || recordsRemovals(*b))) {
        CustomDataRemovals removals = customDataRemovals(a->customData);
        addRemovals(removals, customDataRemovals(b->customData));
        withRemovalsA = *a;
        withRemovalsB = *b;
        applyRemovals(withRemovalsA.customData, removals);
        applyRemovals(withRemovalsB.customData, std::move(removals));
        a = &withRemovalsA;
        b = &withRemovalsB;
    }
    model::Entry merged;
    if (!a || !b || *a == *b) {
        merged = a ? *a : *b;
    } else {
        const Digest digestA = detail::entryStateDigest(*a);
        const Digest digestB = detail::entryStateDigest(*b);
        const detail::Richness richnessA = detail::entryRichness(*a);
        const detail::Richness richnessB = detail::entryRichness(*b);
        // Equal states keep the richer form, and the local one of two
        // equally rich, so a rewrite of the same state changes nothing.
        const bool aWins = std::tie(a->times.lastModification, digestA, richnessA)
            >= std::tie(b->times.lastModification, digestB, richnessB);
        const model::Entry& winner = aWins ? *a : *b;
        const model::Entry& loser = aWins ? *b : *a;
        const Digest& winnerDigest = aWins ? digestA : digestB;

        merged = withoutHistory(winner);
        merged.times.lastAccess = std::max(a->times.lastAccess, b->times.lastAccess);
        merged.times.usageCount = std::max(a->times.usageCount, b->times.usageCount);

        struct Item
        {
            Time modified;
            Digest state;
            detail::Richness richness;
            Digest canonical;
            bool local;
            Digest full;
            const model::Entry* entry;
        };
        std::vector<Item> pool;
        const auto add = [&](const model::Entry& item, const Digest& state, bool local) {
            pool.push_back({item.times.lastModification, state, detail::entryRichness(item), detail::entryCanonicalDigest(item), local,
                            detail::entryFullDigest(item), &item});
        };
        // A history item may hold the current state in another form, left
        // by an edit of the form alone within the same second.
        for (const model::Entry& item : a->history)
            add(item, detail::entryStateDigest(item), true);
        for (const model::Entry& item : b->history)
            add(item, detail::entryStateDigest(item), false);
        // An older state that differs only in custom data is not a version
        // of the content: changes to custom data make no history either.
        const Digest& loserDigest = aWins ? digestB : digestA;
        const bool onlyCustomData = loser.times.lastModification < winner.times.lastModification
            && detail::entryContentDigest(loser) == detail::entryContentDigest(winner);
        if (loserDigest != winnerDigest && !onlyCustomData)
            add(loser, loserDigest, !aWins);

        std::sort(pool.begin(), pool.end(), [](const Item& x, const Item& y) {
            return std::tie(x.modified, x.state, x.richness, x.canonical, x.local, x.full)
                < std::tie(y.modified, y.state, y.richness, y.canonical, y.local, y.full);
        });
        // Equal states have equal modification times, so they sort next to
        // each other; the last copy of each is kept: the richest, and of
        // copies that differ only in form the local one.
        for (size_t i = 0; i < pool.size(); ++i) {
            if (i + 1 < pool.size() && pool[i + 1].state == pool[i].state)
                continue;
            merged.history.push_back(withoutHistory(*pool[i].entry));
        }
        trimHistory(merged, meta);
    }
    merged.previousParentGroup = object.placement.previous;
    merged.times.locationChanged = object.placement.changed;
    return merged;
}

// Equal but for the form of the entry and of its history items.
static bool sameInformation(const model::Entry& a, const model::Entry& b)
{
    if (detail::entryCanonicalDigest(a) != detail::entryCanonicalDigest(b) || a.history.size() != b.history.size())
        return false;
    for (size_t i = 0; i < a.history.size(); ++i) {
        if (detail::entryCanonicalDigest(a.history[i]) != detail::entryCanonicalDigest(b.history[i]))
            return false;
    }
    return true;
}

// Moves that close a cycle put the group of the cycle whose move is oldest
// at the root, as a move of the merge's own one second after the latest
// placement it had: merged again with either side, that placement wins over
// the sides' own, where a tie with the root as parent would let another
// side's placement in. Cycles are disjoint, so the outcome does not depend
// on the order they are found in.
static void breakCycles(UuidMap<Object>& objects, const Uuid& root)
{
    enum State { Unknown, Visiting, Rooted };
    UuidMap<State> states;
    for (const auto& [uuid, object] : objects) {
        if (!object.isGroup)
            continue;
        std::vector<Uuid> path;
        Uuid current = uuid;
        while (current != root) {
            State& state = states[current];
            if (state == Rooted)
                break;
            if (state == Visiting) {
                const auto start = std::find(path.begin(), path.end(), current);
                Uuid oldest = *start;
                for (auto member = start; member != path.end(); ++member) {
                    const Time time = objects.at(*member).placement.changed;
                    const Time oldestTime = objects.at(oldest).placement.changed;
                    if (std::tie(time, *member) < std::tie(oldestTime, oldest))
                        oldest = *member;
                }
                Object& broken = objects.at(oldest);
                broken.placement.previous = broken.placement.parent;
                broken.placement.parent = root;
                broken.placement.changed += 1;
                broken.changed = std::max(broken.changed, broken.placement.changed);
                for (const Uuid& member : path)
                    states[member] = Unknown;
                path.clear();
                current = uuid;
                continue;
            }
            state = Visiting;
            path.push_back(current);
            current = objects.at(current).placement.parent;
        }
        for (const Uuid& member : path)
            states[member] = Rooted;
    }
}

static void decideRemovals(const Uuid& group, std::optional<Time> groupRemovedAt, UuidMap<Object>& objects, const Children& children,
                           const UuidMap<Time>& deletions)
{
    const auto found = children.find(group);
    if (found == children.end())
        return;
    for (const Uuid& uuid : found->second) {
        Object& object = objects.at(uuid);
        const auto record = deletions.find(uuid);
        if (record != deletions.end() && record->second > object.changed) {
            object.removed = true;
            object.removedAt = record->second;
        }
        // Strictly earlier, as for a record of its own: the inherited
        // removal becomes one, and must remove it again on the next merge.
        if (groupRemovedAt && object.changed < *groupRemovedAt) {
            object.inherited = !object.removed;
            object.removedAt = object.removed ? std::max(object.removedAt, *groupRemovedAt) : *groupRemovedAt;
            object.removed = true;
        }
        if (object.isGroup)
            decideRemovals(uuid, object.removed ? std::optional<Time>(object.removedAt) : std::nullopt, objects, children, deletions);
    }
}

static std::tuple<int, size_t, Uuid> orderKey(const Object& object, const Uuid& uuid, const Uuid& parent)
{
    if (object.local && object.local->parent == parent)
        return {0, object.local->index, uuid};
    if (object.remote && object.remote->parent == parent)
        return {1, object.remote->index, uuid};
    return {2, 0, uuid};
}

static model::Group build(const Uuid& uuid, UuidMap<Object>& objects, const Children& children, const model::Meta& meta)
{
    Object& object = objects.at(uuid);
    model::Group group = mergedGroup(object);
    if (object.local && object.local->group)
        object.updated = detail::groupCanonicalDigest(*object.local->group) != detail::groupCanonicalDigest(group);

    const auto found = children.find(uuid);
    if (found == children.end())
        return group;
    std::vector<std::pair<std::tuple<int, size_t, Uuid>, Uuid>> kept;
    for (const Uuid& child : found->second) {
        const Object& childObject = objects.at(child);
        if (!childObject.removed)
            kept.emplace_back(orderKey(childObject, child, uuid), child);
    }
    std::sort(kept.begin(), kept.end());
    for (const auto& [key, child] : kept) {
        Object& childObject = objects.at(child);
        if (childObject.isGroup) {
            group.groups.push_back(build(child, objects, children, meta));
            continue;
        }
        model::Entry entry = mergedEntry(childObject, meta);
        if (childObject.local && childObject.local->entry)
            childObject.updated = !sameInformation(entry, *childObject.local->entry);
        group.entries.push_back(std::move(entry));
    }
    return group;
}

static MergeReport refused(MergeRefusal reason)
{
    MergeReport report;
    report.refused = reason;
    return report;
}

MergeReport merge(model::Database& local, const model::Database& remote)
{
    Index localIndex;
    Index remoteIndex;
    if (!indexGroup(remote.root, {}, 0, remoteIndex))
        return refused(MergeRefusal::RemoteUuids);
    if (!indexGroup(local.root, {}, 0, localIndex))
        return refused(MergeRefusal::LocalUuids);
    const Uuid root = std::min(local.root.uuid, remote.root.uuid);
    for (const Index* index : {&localIndex, &remoteIndex}) {
        const auto found = index->find(root);
        if (found != index->end() && !found->second.group)
            return refused(MergeRefusal::RootKind);
    }
    const model::Meta meta = mergeMeta(local.meta, remote.meta);

    UuidMap<Object> objects;
    objects.reserve(localIndex.size() + remoteIndex.size());
    for (const auto& [uuid, node] : localIndex) {
        Object& object = objects[uuid];
        object.local = &node;
        object.isGroup = node.group != nullptr;
    }
    for (const auto& [uuid, node] : remoteIndex) {
        const auto [found, inserted] = objects.try_emplace(uuid);
        Object& object = found->second;
        if (inserted)
            object.isGroup = node.group != nullptr;
        if (object.isGroup == (node.group != nullptr))
            object.remote = &node;
    }

    for (auto& [uuid, object] : objects) {
        if (object.local && object.remote) {
            const Placement localPlacement = placementOf(*object.local);
            const Placement remotePlacement = placementOf(*object.remote);
            object.placement = isLater(remotePlacement, localPlacement) ? remotePlacement : localPlacement;
            object.changed = std::max(latestChange(*object.local), latestChange(*object.remote));
        } else {
            const Node& node = object.local ? *object.local : *object.remote;
            object.placement = placementOf(node);
            object.changed = latestChange(node);
        }
        if (uuid == root) {
            object.placement.parent = {};
            continue;
        }
        const auto parent = objects.find(object.placement.parent);
        if (parent == objects.end() || !parent->second.isGroup || object.placement.parent == uuid)
            object.placement.parent = root;
    }
    breakCycles(objects, root);

    UuidMap<Time> deletions;
    const model::Database& localDatabase = local;
    for (const model::Database* database : {&localDatabase, &remote}) {
        for (const model::DeletedObject& record : database->deletedObjects) {
            const auto [found, inserted] = deletions.try_emplace(record.uuid, record.deletionTime);
            if (!inserted)
                found->second = std::max(found->second, record.deletionTime);
        }
    }

    Children children;
    for (const auto& [uuid, object] : objects) {
        if (uuid != root)
            children[object.placement.parent].push_back(uuid);
    }
    decideRemovals(root, std::nullopt, objects, children, deletions);

    // A removed group that still holds something is kept, with its parents.
    for (const auto& [uuid, object] : objects) {
        if (object.removed)
            continue;
        Uuid parent = object.placement.parent;
        while (!parent.isNull()) {
            Object& parentObject = objects.at(parent);
            if (!parentObject.removed)
                break;
            parentObject.removed = false;
            parentObject.inherited = false;
            parent = parentObject.placement.parent;
        }
    }

    std::vector<model::DeletedObject> records;
    UuidMap<size_t> recordPositions;
    const auto record = [&](const Uuid& uuid, Time time) {
        const auto object = objects.find(uuid);
        if (object != objects.end() && !object->second.removed)
            return;
        const auto [found, inserted] = recordPositions.try_emplace(uuid, records.size());
        if (inserted)
            records.push_back({uuid, time});
        else
            records[found->second].deletionTime = std::max(records[found->second].deletionTime, time);
    };
    for (const model::DeletedObject& deleted : local.deletedObjects)
        record(deleted.uuid, deleted.deletionTime);
    for (const model::DeletedObject& deleted : remote.deletedObjects)
        record(deleted.uuid, deleted.deletionTime);
    std::vector<Uuid> inherited;
    for (const auto& [uuid, object] : objects) {
        if (object.removed && object.inherited)
            inherited.push_back(uuid);
    }
    std::sort(inherited.begin(), inherited.end());
    for (const Uuid& uuid : inherited)
        record(uuid, objects.at(uuid).removedAt);

    model::Group mergedRoot = build(root, objects, children, meta);

    MergeReport report;
    for (const auto& [uuid, object] : objects) {
        if (object.local && object.removed) {
            ++report.deleted;
        } else if (!object.local && !object.removed) {
            ++report.added;
        } else if (object.local) {
            if (uuid != root && object.placement.parent != object.local->parent)
                ++report.moved;
            if (object.updated)
                ++report.updated;
        }
    }
    // Other programs write items of the database's custom data anew on
    // every save (the time of the save, random padding): a new value alone
    // is no change worth a save, and the items still converge. An item that
    // came or went, or a removal, is one.
    model::Meta withoutCustomData = meta;
    withoutCustomData.customData = local.meta.customData;
    report.customData = liveCustomDataKeys(local.meta.customData) != liveCustomDataKeys(meta.customData)
        || customDataRemovals(local.meta.customData) != customDataRemovals(meta.customData);
    report.changed = report.customData || !(local.meta == withoutCustomData) || !(local.deletedObjects == records)
        || !(local.root == mergedRoot);

    local.meta = meta;
    local.deletedObjects = std::move(records);
    local.root = std::move(mergedRoot);
    return report;
}

static void repairGroup(model::Group& group, std::unordered_set<Uuid, UuidHash>& seen, size_t& repaired)
{
    const auto repair = [&](Uuid& uuid) {
        while (uuid.isNull() || !seen.insert(uuid).second) {
            uuid = newUuid();
            ++repaired;
        }
    };
    repair(group.uuid);
    for (model::Entry& entry : group.entries) {
        repair(entry.uuid);
        for (model::Entry& item : entry.history)
            item.uuid = entry.uuid;
    }
    for (model::Group& child : group.groups)
        repairGroup(child, seen, repaired);
}

size_t repairUuids(model::Database& database)
{
    std::unordered_set<Uuid, UuidHash> seen;
    size_t repaired = 0;
    repairGroup(database.root, seen, repaired);
    return repaired;
}

} // namespace passwords::vault
