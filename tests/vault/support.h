// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"
#include "vault/digest.h"

#include <algorithm>
#include <map>
#include <random>
#include <string>
#include <string_view>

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

inline bool isStandardField(std::string_view key)
{
    return key == model::fields::Title || key == model::fields::UserName || key == model::fields::Password
        || key == model::fields::Url || key == model::fields::Notes;
}

// An item some programs add with the time the others last changed.
inline constexpr std::string_view kLastModifiedItem = "_LAST_MODIFIED";

inline void normalizeForm(std::vector<model::CustomDataItem>& items)
{
    std::erase_if(items, [](const model::CustomDataItem& item) { return item.key == kLastModifiedItem; });
    for (model::CustomDataItem& item : items)
        item.lastModification.reset();
    std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) { return a.key < b.key; });
}

// The canonical form merging compares states in (vault/digest.h), which
// is all a rewrite by another program keeps.
inline void normalizeForm(model::Entry& entry)
{
    entry.tags = vault::detail::canonicalTags(entry.tags);
    std::erase_if(entry.strings, [](const model::StringField& field) {
        return field.value.empty() && isStandardField(field.key);
    });
    for (model::StringField& field : entry.strings) {
        if (isStandardField(field.key))
            field.isProtected = field.key == model::fields::Password;
    }
    std::sort(entry.strings.begin(), entry.strings.end(), [](const auto& a, const auto& b) { return a.key < b.key; });
    std::sort(entry.attachments.begin(), entry.attachments.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
    for (model::Attachment& attachment : entry.attachments)
        attachment.isProtected = false;
    normalizeForm(entry.customData);
    if (!entry.times.expires)
        entry.times.expiry = 0;
    if (!entry.customIconUuid.isNull())
        entry.iconId = 0;
    entry.unknown.clear();
    for (model::Entry& item : entry.history)
        normalizeForm(item);
}

inline void normalizeForm(model::Group& group)
{
    group.tags = vault::detail::canonicalTags(group.tags);
    normalizeForm(group.customData);
    if (!group.times.expires)
        group.times.expiry = 0;
    if (!group.customIconUuid.isNull())
        group.iconId = 48;
    group.unknown.clear();
    for (model::Entry& entry : group.entries)
        normalizeForm(entry);
    for (model::Group& child : group.groups)
        normalizeForm(child);
}

// What a program that rewrites the whole file from its own model on every
// save does to it, without changing any modification time: tags split also
// on ':', trimmed and de-duplicated, and tags, fields, custom data and
// attachments in an order of its own; the expiry time dropped when the
// object does not expire; the standard fields given its default
// protection, and the empty unprotected ones dropped; unknown XML dropped;
// the icon number reset beside a custom icon; Meta's memory protection
// read back as the defaults. Also what another kind of program does:
// attachments protected as it pleases, custom data items without times and
// with an item of its own holding the time of the save. With `partial`
// each rewrite is applied to each object or not at random.
class Rewriter
{
public:
    explicit Rewriter(uint32_t seed, bool partial = false)
        : m_random(seed)
        , m_partial(partial)
    {
    }

    void rewrite(model::Database& database)
    {
        if (apply())
            database.meta.memoryProtection = {};
        if (apply())
            database.meta.unknown.clear();
        rewrite(database.root);
    }

    void rewrite(model::Group& group)
    {
        if (apply())
            group.tags = shuffledTags(group.tags);
        if (apply())
            shuffle(group.customData);
        if (apply())
            rewriteCustomData(group.customData);
        if (apply() && !group.times.expires)
            group.times.expiry = 0;
        if (apply() && !group.customIconUuid.isNull())
            group.iconId = 48;
        if (apply())
            group.unknown.clear();
        for (model::Entry& entry : group.entries)
            rewrite(entry);
        for (model::Group& child : group.groups)
            rewrite(child);
    }

    void rewrite(model::Entry& entry)
    {
        if (apply())
            entry.tags = shuffledTags(entry.tags);
        if (apply())
            shuffle(entry.customData);
        if (apply())
            shuffle(entry.attachments);
        if (apply()) {
            for (model::Attachment& attachment : entry.attachments)
                attachment.isProtected = m_random() % 2 == 0;
        }
        if (apply())
            rewriteCustomData(entry.customData);
        if (apply() && !entry.times.expires)
            entry.times.expiry = 0;
        if (apply()) {
            for (model::StringField& field : entry.strings) {
                if (isStandardField(field.key))
                    field.isProtected = field.key == model::fields::Password;
            }
        }
        if (apply()) {
            std::erase_if(entry.strings, [](const model::StringField& field) {
                return field.value.empty() && !field.isProtected && isStandardField(field.key);
            });
        }
        if (apply())
            shuffle(entry.strings);
        if (apply() && !entry.customIconUuid.isNull())
            entry.iconId = 0;
        if (apply())
            entry.unknown.clear();
        for (model::Entry& item : entry.history)
            rewrite(item);
    }

private:
    bool apply() { return !m_partial || m_random() % 2 == 0; }

    // As a program writing the older format does: no times on the items,
    // and an item of its own with the time of this save.
    void rewriteCustomData(std::vector<model::CustomDataItem>& items)
    {
        for (model::CustomDataItem& item : items)
            item.lastModification.reset();
        std::erase_if(items, [](const model::CustomDataItem& item) { return item.key == kLastModifiedItem; });
        if (!items.empty())
            items.push_back({std::string(kLastModifiedItem), "saved at " + std::to_string(m_random()), std::nullopt});
    }

    template<typename T>
    void shuffle(std::vector<T>& items)
    {
        std::shuffle(items.begin(), items.end(), m_random);
    }

    std::vector<std::string> shuffledTags(const std::vector<std::string>& tags)
    {
        std::vector<std::string> out;
        for (const std::string& tag : tags) {
            size_t start = 0;
            while (start <= tag.size()) {
                size_t end = tag.find_first_of(";,:", start);
                if (end == std::string::npos)
                    end = tag.size();
                std::string piece = tag.substr(start, end - start);
                piece.erase(0, piece.find_first_not_of(" \t"));
                piece.erase(piece.find_last_not_of(" \t") + 1);
                if (!piece.empty() && std::find(out.begin(), out.end(), piece) == out.end())
                    out.push_back(piece);
                start = end + 1;
            }
        }
        shuffle(out);
        return out;
    }

    std::mt19937 m_random;
    bool m_partial = false;
};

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
    normalizeForm(database.root);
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
