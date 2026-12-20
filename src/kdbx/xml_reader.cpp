// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/xml_document.h"

#include "kdbx/bytes.h"
#include "kdbx/encoding.h"

#include <limits>
#include <span>

namespace passwords::kdbx {

using model::UnknownElement;
using Unknowns = std::vector<UnknownElement>;

using KnownNames = std::span<const std::string_view>;

static constexpr std::string_view EntryNames[] = {
    "UUID", "IconID", "CustomIconUUID", "ForegroundColor", "BackgroundColor", "OverrideURL", "QualityCheck", "Tags",
    "PreviousParentGroup", "Times", "String", "Binary", "AutoType", "CustomData", "History",
};
static constexpr std::string_view GroupNames[] = {
    "UUID", "Name", "Notes", "IconID", "CustomIconUUID", "Times", "IsExpanded", "DefaultAutoTypeSequence",
    "EnableAutoType", "EnableSearching", "LastTopVisibleEntry", "PreviousParentGroup", "Tags", "CustomData", "Entry",
    "Group",
};
static constexpr std::string_view MetaNames[] = {
    "Generator", "SettingsChanged", "DatabaseName", "DatabaseNameChanged", "DatabaseDescription",
    "DatabaseDescriptionChanged", "DefaultUserName", "DefaultUserNameChanged", "MaintenanceHistoryDays", "Color",
    "MasterKeyChanged", "MasterKeyChangeRec", "MasterKeyChangeForce", "MasterKeyChangeForceOnce", "MemoryProtection",
    "CustomIcons", "RecycleBinEnabled", "RecycleBinUUID", "RecycleBinChanged", "EntryTemplatesGroup",
    "EntryTemplatesGroupChanged", "HistoryMaxItems", "HistoryMaxSize", "LastSelectedGroup", "LastTopVisibleGroup",
    "CustomData",
};
// The unknown children of the database are written into Root, after its
// first group, where only this name would be read as a field again.
static constexpr std::string_view RootNames[] = {"DeletedObjects"};

static void keep(Unknowns& unknown, const XmlNode& node)
{
    unknown.push_back({serializeElement(node)});
}

// For an element found inside a child that has no unknown list of its own:
// it is kept in the parent's, unless the parent would read it back as one of
// its own fields, in which case it cannot be kept.
static void keepElsewhere(Unknowns& unknown, const XmlNode& node, KnownNames taken)
{
    for (const std::string_view name : taken) {
        if (node.name == name)
            return;
    }
    keep(unknown, node);
}

static void readTime(const XmlNode& node, model::Time& time)
{
    if (const std::optional<model::Time> value = decodeTime(node.text))
        time = *value;
}

static void readOptionalTime(const XmlNode& node, std::optional<model::Time>& time)
{
    if (const std::optional<model::Time> value = decodeTime(node.text))
        time = *value;
}

static void readBool(const XmlNode& node, bool& value)
{
    if (const std::optional<bool> parsed = decodeBool(node.text))
        value = *parsed;
}

static void readUuid(const XmlNode& node, model::Uuid& uuid)
{
    if (const std::optional<model::Uuid> parsed = decodeUuid(node.text))
        uuid = *parsed;
}

template <typename Integer>
static void readInteger(const XmlNode& node, Integer& value)
{
    const std::optional<int64_t> parsed = decodeInteger(node.text);
    if (!parsed)
        return;
    if (*parsed < int64_t(std::numeric_limits<Integer>::min()))
        return;
    if (uint64_t(*parsed) > uint64_t(std::numeric_limits<Integer>::max()) && *parsed > 0)
        return;
    value = Integer(*parsed);
}

static void readTriState(const XmlNode& node, model::TriState& value)
{
    const std::optional<bool> parsed = decodeBool(node.text);
    if (!parsed)
        value = model::TriState::Inherit;
    else
        value = *parsed ? model::TriState::Enabled : model::TriState::Disabled;
}

static std::vector<std::string> readTags(const XmlNode& node)
{
    std::vector<std::string> tags;
    std::string_view rest = node.text;
    while (!rest.empty()) {
        const size_t end = rest.find_first_of(";,");
        const std::string_view tag = trimmed(rest.substr(0, end));
        if (!tag.empty())
            tags.emplace_back(tag);
        if (end == std::string_view::npos)
            break;
        rest.remove_prefix(end + 1);
    }
    return tags;
}

static void readTimes(const XmlNode& node, model::Times& times, Unknowns& unknown, KnownNames taken)
{
    for (const XmlNode& child : node.children) {
        if (child.name == "CreationTime")
            readTime(child, times.creation);
        else if (child.name == "LastModificationTime")
            readTime(child, times.lastModification);
        else if (child.name == "LastAccessTime")
            readTime(child, times.lastAccess);
        else if (child.name == "ExpiryTime")
            readTime(child, times.expiry);
        else if (child.name == "Expires")
            readBool(child, times.expires);
        else if (child.name == "UsageCount")
            readInteger(child, times.usageCount);
        else if (child.name == "LocationChanged")
            readTime(child, times.locationChanged);
        else
            keepElsewhere(unknown, child, taken);
    }
}

static void readCustomData(const XmlNode& node, std::vector<model::CustomDataItem>& items, Unknowns& unknown,
                           KnownNames taken)
{
    for (const XmlNode& itemNode : node.children) {
        if (itemNode.name != "Item") {
            keepElsewhere(unknown, itemNode, taken);
            continue;
        }
        model::CustomDataItem item;
        for (const XmlNode& child : itemNode.children) {
            if (child.name == "Key")
                item.key = child.text;
            else if (child.name == "Value")
                item.value = child.text;
            else if (child.name == "LastModificationTime")
                readOptionalTime(child, item.lastModification);
            else
                keepElsewhere(unknown, child, taken);
        }
        items.push_back(std::move(item));
    }
}

static std::shared_ptr<const std::string> poolData(const XmlNode& value, const std::vector<PoolItem>& pool,
                                                   bool& isProtected)
{
    const std::string* ref = value.attribute("Ref");
    if (!ref) {
        // An attachment stored in the XML itself, as older files do.
        if (value.isProtected())
            return std::make_shared<const std::string>(value.text);
        std::optional<std::string> data = decodeBase64(value.text);
        if (!data)
            fail(ErrorCode::Corrupted, "attachment that is not base64");
        return std::make_shared<const std::string>(std::move(*data));
    }
    const std::optional<int64_t> index = decodeInteger(*ref);
    if (!index || *index < 0 || uint64_t(*index) >= pool.size())
        fail(ErrorCode::Corrupted, "attachment refers outside the pool");
    isProtected = pool[size_t(*index)].isProtected;
    return pool[size_t(*index)].data;
}

static void readString(const XmlNode& node, model::Entry& entry)
{
    model::StringField field;
    for (const XmlNode& child : node.children) {
        if (child.name == "Key") {
            field.key = child.text;
        } else if (child.name == "Value") {
            field.value = child.text;
            const std::string* inMemory = child.attribute("ProtectInMemory");
            field.isProtected = child.isProtected() || (inMemory && equalsIgnoringCase(trimmed(*inMemory), "true"));
        } else {
            keepElsewhere(entry.unknown, child, EntryNames);
        }
    }
    entry.strings.push_back(std::move(field));
}

static void readBinary(const XmlNode& node, model::Entry& entry, const std::vector<PoolItem>& pool)
{
    model::Attachment attachment;
    for (const XmlNode& child : node.children) {
        if (child.name == "Key")
            attachment.name = child.text;
        else if (child.name == "Value")
            attachment.data = poolData(child, pool, attachment.isProtected);
        else
            keepElsewhere(entry.unknown, child, EntryNames);
    }
    if (!attachment.data)
        attachment.data = std::make_shared<const std::string>();
    entry.attachments.push_back(std::move(attachment));
}

static void readAutoType(const XmlNode& node, model::AutoType& autoType, Unknowns& unknown, KnownNames taken)
{
    for (const XmlNode& child : node.children) {
        if (child.name == "Enabled") {
            readBool(child, autoType.enabled);
        } else if (child.name == "DataTransferObfuscation") {
            readInteger(child, autoType.dataTransferObfuscation);
        } else if (child.name == "DefaultSequence") {
            autoType.defaultSequence = child.text;
        } else if (child.name == "Association") {
            model::AutoTypeAssociation association;
            for (const XmlNode& part : child.children) {
                if (part.name == "Window")
                    association.window = part.text;
                else if (part.name == "KeystrokeSequence")
                    association.keystrokeSequence = part.text;
                else
                    keepElsewhere(unknown, part, taken);
            }
            autoType.associations.push_back(std::move(association));
        } else {
            keepElsewhere(unknown, child, taken);
        }
    }
}

static model::Entry readEntry(const XmlNode& node, const std::vector<PoolItem>& pool)
{
    model::Entry entry;
    for (const XmlNode& child : node.children) {
        const std::string& name = child.name;
        if (name == "UUID") {
            readUuid(child, entry.uuid);
        } else if (name == "IconID") {
            readInteger(child, entry.iconId);
        } else if (name == "CustomIconUUID") {
            readUuid(child, entry.customIconUuid);
        } else if (name == "ForegroundColor") {
            entry.foregroundColor = child.text;
        } else if (name == "BackgroundColor") {
            entry.backgroundColor = child.text;
        } else if (name == "OverrideURL") {
            entry.overrideUrl = child.text;
        } else if (name == "QualityCheck") {
            readBool(child, entry.qualityCheck);
        } else if (name == "Tags") {
            entry.tags = readTags(child);
        } else if (name == "PreviousParentGroup") {
            readUuid(child, entry.previousParentGroup);
        } else if (name == "Times") {
            readTimes(child, entry.times, entry.unknown, EntryNames);
        } else if (name == "String") {
            readString(child, entry);
        } else if (name == "Binary") {
            readBinary(child, entry, pool);
        } else if (name == "AutoType") {
            readAutoType(child, entry.autoType, entry.unknown, EntryNames);
        } else if (name == "CustomData") {
            readCustomData(child, entry.customData, entry.unknown, EntryNames);
        } else if (name == "History") {
            for (const XmlNode& item : child.children) {
                if (item.name == "Entry")
                    entry.history.push_back(readEntry(item, pool));
                else
                    keepElsewhere(entry.unknown, item, EntryNames);
            }
        } else {
            keep(entry.unknown, child);
        }
    }
    return entry;
}

static model::Group readGroup(const XmlNode& node, const std::vector<PoolItem>& pool)
{
    model::Group group;
    for (const XmlNode& child : node.children) {
        const std::string& name = child.name;
        if (name == "UUID")
            readUuid(child, group.uuid);
        else if (name == "Name")
            group.name = child.text;
        else if (name == "Notes")
            group.notes = child.text;
        else if (name == "IconID")
            readInteger(child, group.iconId);
        else if (name == "CustomIconUUID")
            readUuid(child, group.customIconUuid);
        else if (name == "Times")
            readTimes(child, group.times, group.unknown, GroupNames);
        else if (name == "IsExpanded")
            readBool(child, group.isExpanded);
        else if (name == "DefaultAutoTypeSequence")
            group.defaultAutoTypeSequence = child.text;
        else if (name == "EnableAutoType")
            readTriState(child, group.enableAutoType);
        else if (name == "EnableSearching")
            readTriState(child, group.enableSearching);
        else if (name == "LastTopVisibleEntry")
            readUuid(child, group.lastTopVisibleEntry);
        else if (name == "PreviousParentGroup")
            readUuid(child, group.previousParentGroup);
        else if (name == "Tags")
            group.tags = readTags(child);
        else if (name == "CustomData")
            readCustomData(child, group.customData, group.unknown, GroupNames);
        else if (name == "Entry")
            group.entries.push_back(readEntry(child, pool));
        else if (name == "Group")
            group.groups.push_back(readGroup(child, pool));
        else
            keep(group.unknown, child);
    }
    return group;
}

static void readMemoryProtection(const XmlNode& node, model::MemoryProtection& protection, Unknowns& unknown)
{
    for (const XmlNode& child : node.children) {
        if (child.name == "ProtectTitle")
            readBool(child, protection.title);
        else if (child.name == "ProtectUserName")
            readBool(child, protection.userName);
        else if (child.name == "ProtectPassword")
            readBool(child, protection.password);
        else if (child.name == "ProtectURL")
            readBool(child, protection.url);
        else if (child.name == "ProtectNotes")
            readBool(child, protection.notes);
        else
            keepElsewhere(unknown, child, MetaNames);
    }
}

static void readCustomIcons(const XmlNode& node, std::vector<model::CustomIcon>& icons, Unknowns& unknown)
{
    for (const XmlNode& iconNode : node.children) {
        if (iconNode.name != "Icon") {
            keepElsewhere(unknown, iconNode, MetaNames);
            continue;
        }
        model::CustomIcon icon;
        for (const XmlNode& child : iconNode.children) {
            if (child.name == "UUID") {
                readUuid(child, icon.uuid);
            } else if (child.name == "Data") {
                std::optional<std::string> data = decodeBase64(child.text);
                if (!data)
                    fail(ErrorCode::Corrupted, "custom icon that is not base64");
                icon.data = std::move(*data);
            } else if (child.name == "Name") {
                icon.name = child.text;
            } else if (child.name == "LastModificationTime") {
                readOptionalTime(child, icon.lastModification);
            } else {
                keepElsewhere(unknown, child, MetaNames);
            }
        }
        icons.push_back(std::move(icon));
    }
}

static model::Meta readMeta(const XmlNode& node)
{
    model::Meta meta;
    for (const XmlNode& child : node.children) {
        const std::string& name = child.name;
        if (name == "Generator")
            meta.generator = child.text;
        else if (name == "SettingsChanged")
            readOptionalTime(child, meta.settingsChanged);
        else if (name == "DatabaseName")
            meta.databaseName = child.text;
        else if (name == "DatabaseNameChanged")
            readTime(child, meta.databaseNameChanged);
        else if (name == "DatabaseDescription")
            meta.databaseDescription = child.text;
        else if (name == "DatabaseDescriptionChanged")
            readTime(child, meta.databaseDescriptionChanged);
        else if (name == "DefaultUserName")
            meta.defaultUserName = child.text;
        else if (name == "DefaultUserNameChanged")
            readTime(child, meta.defaultUserNameChanged);
        else if (name == "MaintenanceHistoryDays")
            readInteger(child, meta.maintenanceHistoryDays);
        else if (name == "Color")
            meta.color = child.text;
        else if (name == "MasterKeyChanged")
            readTime(child, meta.masterKeyChanged);
        else if (name == "MasterKeyChangeRec")
            readInteger(child, meta.masterKeyChangeRec);
        else if (name == "MasterKeyChangeForce")
            readInteger(child, meta.masterKeyChangeForce);
        else if (name == "MasterKeyChangeForceOnce")
            readBool(child, meta.masterKeyChangeForceOnce);
        else if (name == "MemoryProtection")
            readMemoryProtection(child, meta.memoryProtection, meta.unknown);
        else if (name == "CustomIcons")
            readCustomIcons(child, meta.customIcons, meta.unknown);
        else if (name == "RecycleBinEnabled")
            readBool(child, meta.recycleBinEnabled);
        else if (name == "RecycleBinUUID")
            readUuid(child, meta.recycleBinUuid);
        else if (name == "RecycleBinChanged")
            readTime(child, meta.recycleBinChanged);
        else if (name == "EntryTemplatesGroup")
            readUuid(child, meta.entryTemplatesGroup);
        else if (name == "EntryTemplatesGroupChanged")
            readTime(child, meta.entryTemplatesGroupChanged);
        else if (name == "HistoryMaxItems")
            readInteger(child, meta.historyMaxItems);
        else if (name == "HistoryMaxSize")
            readInteger(child, meta.historyMaxSize);
        else if (name == "LastSelectedGroup")
            readUuid(child, meta.lastSelectedGroup);
        else if (name == "LastTopVisibleGroup")
            readUuid(child, meta.lastTopVisibleGroup);
        else if (name == "CustomData")
            readCustomData(child, meta.customData, meta.unknown, MetaNames);
        else
            keep(meta.unknown, child);
    }
    return meta;
}

static void readDeletedObjects(const XmlNode& node, model::Database& database)
{
    for (const XmlNode& objectNode : node.children) {
        if (objectNode.name != "DeletedObject") {
            keepElsewhere(database.unknownRootChildren, objectNode, RootNames);
            continue;
        }
        model::DeletedObject object;
        for (const XmlNode& child : objectNode.children) {
            if (child.name == "UUID")
                readUuid(child, object.uuid);
            else if (child.name == "DeletionTime")
                readTime(child, object.deletionTime);
            else
                keepElsewhere(database.unknownRootChildren, child, RootNames);
        }
        database.deletedObjects.push_back(object);
    }
}

model::Database databaseFromXml(const XmlNode& root, const std::vector<PoolItem>& pool)
{
    if (root.name != "KeePassFile")
        fail(ErrorCode::Corrupted, "XML is not a KeePassFile document");

    model::Database database;
    bool hasRootGroup = false;
    for (const XmlNode& child : root.children) {
        if (child.name == "Meta") {
            database.meta = readMeta(child);
        } else if (child.name == "Root") {
            for (const XmlNode& part : child.children) {
                if (part.name == "Group" && !hasRootGroup) {
                    database.root = readGroup(part, pool);
                    hasRootGroup = true;
                } else if (part.name == "DeletedObjects") {
                    readDeletedObjects(part, database);
                } else {
                    keep(database.unknownRootChildren, part);
                }
            }
        } else {
            keepElsewhere(database.unknownRootChildren, child, RootNames);
        }
    }
    return database;
}

} // namespace passwords::kdbx
