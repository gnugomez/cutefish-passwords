// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <algorithm>
#include <map>
#include <string>

namespace passwords::vault::test {

// A UUID that sorts by `n`.
inline model::Uuid uuidOf(int n)
{
    model::Uuid uuid;
    uuid.bytes[0] = 0xA0;
    uuid.bytes[13] = uint8_t(n >> 16);
    uuid.bytes[14] = uint8_t(n >> 8);
    uuid.bytes[15] = uint8_t(n);
    return uuid;
}

inline model::Entry makeEntry(const std::string& title, const std::string& userName = {}, const std::string& url = {})
{
    model::Entry entry;
    entry.setValue(model::fields::Title, title);
    entry.setValue(model::fields::UserName, userName);
    entry.setValue(model::fields::Password, "secret", true);
    entry.setValue(model::fields::Url, url);
    entry.setValue(model::fields::Notes, "");
    return entry;
}

// The database with every list whose order merging leaves to the local
// side sorted, and what it keeps from the local side blanked.
inline void canonicalize(model::Group& group)
{
    std::sort(group.entries.begin(), group.entries.end(), [](const model::Entry& a, const model::Entry& b) {
        return a.uuid < b.uuid;
    });
    std::sort(group.groups.begin(), group.groups.end(), [](const model::Group& a, const model::Group& b) {
        return a.uuid < b.uuid;
    });
    for (model::Group& child : group.groups)
        canonicalize(child);
}

inline model::Database canonical(model::Database database)
{
    canonicalize(database.root);
    std::sort(database.deletedObjects.begin(), database.deletedObjects.end(), [](const auto& a, const auto& b) {
        return a.uuid < b.uuid;
    });
    std::sort(database.meta.customData.begin(), database.meta.customData.end(), [](const auto& a, const auto& b) {
        return a.key < b.key;
    });
    std::sort(database.meta.customIcons.begin(), database.meta.customIcons.end(), [](const auto& a, const auto& b) {
        return a.uuid < b.uuid;
    });
    database.meta.generator.clear();
    database.meta.lastSelectedGroup = {};
    database.meta.lastTopVisibleGroup = {};
    database.meta.unknown.clear();
    database.unknownRootChildren.clear();
    return database;
}

inline std::string hex(const model::Uuid& uuid)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const uint8_t byte : uuid.bytes) {
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 0x0F]);
    }
    return out;
}

struct Located
{
    const model::Entry* entry = nullptr;
    const model::Group* group = nullptr;
    model::Uuid parent;
};

inline void locate(const model::Group& group, const model::Uuid& parent, std::map<model::Uuid, Located>& out)
{
    out[group.uuid] = {nullptr, &group, parent};
    for (const model::Entry& entry : group.entries)
        out[entry.uuid] = {&entry, nullptr, group.uuid};
    for (const model::Group& child : group.groups)
        locate(child, group.uuid, out);
}

// What differs between two databases, for failure messages.
inline std::string differences(const model::Database& a, const model::Database& b)
{
    std::string out;
    if (!(a.meta == b.meta))
        out += "meta differs\n";
    if (!(a.deletedObjects == b.deletedObjects)) {
        out += "deleted objects differ:";
        for (const model::DeletedObject& deleted : a.deletedObjects)
            out += " a:" + hex(deleted.uuid).substr(24) + "@" + std::to_string(deleted.deletionTime);
        for (const model::DeletedObject& deleted : b.deletedObjects)
            out += " b:" + hex(deleted.uuid).substr(24) + "@" + std::to_string(deleted.deletionTime);
        out += "\n";
    }
    std::map<model::Uuid, Located> left;
    std::map<model::Uuid, Located> right;
    locate(a.root, {}, left);
    locate(b.root, {}, right);
    for (const auto& [uuid, located] : left) {
        const std::string name = hex(uuid).substr(24) + (located.entry ? " entry" : " group");
        const auto other = right.find(uuid);
        if (other == right.end()) {
            out += name + " only in a\n";
            continue;
        }
        if (located.parent != other->second.parent)
            out += name + " parent " + hex(located.parent).substr(24) + " vs " + hex(other->second.parent).substr(24) + "\n";
        if (located.entry && other->second.entry) {
            const model::Entry& x = *located.entry;
            const model::Entry& y = *other->second.entry;
            if (!(x.times == y.times))
                out += name + " times differ (mod " + std::to_string(x.times.lastModification) + " vs "
                    + std::to_string(y.times.lastModification) + ", loc " + std::to_string(x.times.locationChanged) + " vs "
                    + std::to_string(y.times.locationChanged) + ")\n";
            if (x.history.size() != y.history.size())
                out += name + " history " + std::to_string(x.history.size()) + " vs " + std::to_string(y.history.size()) + "\n";
            else if (!(x.history == y.history))
                out += name + " history content differs\n";
            if (!(x.strings == y.strings) || !(x.attachments == y.attachments))
                out += name + " fields differ\n";
            if (x.previousParentGroup != y.previousParentGroup)
                out += name + " previous parent differs\n";
        }
        if (located.group && other->second.group) {
            const model::Group& x = *located.group;
            const model::Group& y = *other->second.group;
            if (!(x.times == y.times) || x.name != y.name || x.previousParentGroup != y.previousParentGroup)
                out += name + " group properties differ\n";
        }
    }
    for (const auto& [uuid, located] : right) {
        if (!left.contains(uuid))
            out += hex(uuid).substr(24) + (located.entry ? " entry" : " group") + " only in b\n";
    }
    return out;
}

} // namespace passwords::vault::test
