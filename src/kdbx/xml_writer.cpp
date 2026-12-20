// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/xml_document.h"

#include "kdbx/bytes.h"
#include "kdbx/encoding.h"

#include <cstdint>
#include <map>

namespace passwords::kdbx {

using model::UnknownElement;

// Attachments larger than this cannot be stored in the inner header.
static constexpr size_t MaxAttachmentSize = INT32_MAX - 1;

namespace {

class Writer
{
public:
    explicit Writer(std::vector<PoolItem>& pool)
        : m_pool(pool)
    {
    }

    XmlNode document(const model::Database& database);

private:
    void meta(XmlNode& parent, const model::Meta& meta);
    void group(XmlNode& parent, const model::Group& group);
    void entry(XmlNode& parent, const model::Entry& entry, bool isHistory);
    size_t poolIndex(const model::Attachment& attachment);

    std::vector<PoolItem>& m_pool;
    std::map<std::pair<bool, std::string_view>, size_t> m_poolIndex;
};

} // namespace

static void addUnknown(XmlNode& parent, const std::vector<UnknownElement>& unknown)
{
    for (const UnknownElement& element : unknown) {
        try {
            parent.children.push_back(parseXml(element.xml, nullptr));
        } catch (const FormatError& error) {
            fail(ErrorCode::Corrupted, "kept element that is not well-formed XML: " + error.detail());
        }
    }
}

static void addTime(XmlNode& parent, std::string name, model::Time time)
{
    parent.add(std::move(name), encodeTime(time));
}

static void addUuid(XmlNode& parent, std::string name, const model::Uuid& uuid)
{
    parent.add(std::move(name), encodeUuid(uuid));
}

static void addBool(XmlNode& parent, std::string name, bool value)
{
    parent.add(std::move(name), encodeBool(value));
}

static void addInteger(XmlNode& parent, std::string name, int64_t value)
{
    parent.add(std::move(name), std::to_string(value));
}

static const char* triStateText(model::TriState value)
{
    switch (value) {
    case model::TriState::Enabled:
        return "true";
    case model::TriState::Disabled:
        return "false";
    case model::TriState::Inherit:
        break;
    }
    return "null";
}

static std::string joinTags(const std::vector<std::string>& tags)
{
    std::string text;
    for (const std::string& tag : tags) {
        if (!text.empty())
            text += ';';
        text += tag;
    }
    return text;
}

static void addTimes(XmlNode& parent, const model::Times& times)
{
    XmlNode& node = parent.add("Times");
    addTime(node, "CreationTime", times.creation);
    addTime(node, "LastModificationTime", times.lastModification);
    addTime(node, "LastAccessTime", times.lastAccess);
    addTime(node, "ExpiryTime", times.expiry);
    addBool(node, "Expires", times.expires);
    node.add("UsageCount", std::to_string(times.usageCount));
    addTime(node, "LocationChanged", times.locationChanged);
}

static void addCustomData(XmlNode& parent, const std::vector<model::CustomDataItem>& items)
{
    if (items.empty())
        return;
    XmlNode& node = parent.add("CustomData");
    for (const model::CustomDataItem& item : items) {
        XmlNode& itemNode = node.add("Item");
        itemNode.add("Key", item.key);
        itemNode.add("Value", item.value);
        if (item.lastModification)
            addTime(itemNode, "LastModificationTime", *item.lastModification);
    }
}

void Writer::meta(XmlNode& parent, const model::Meta& meta)
{
    XmlNode& node = parent.add("Meta");
    node.add("Generator", meta.generator);
    if (meta.settingsChanged)
        addTime(node, "SettingsChanged", *meta.settingsChanged);
    node.add("DatabaseName", meta.databaseName);
    addTime(node, "DatabaseNameChanged", meta.databaseNameChanged);
    node.add("DatabaseDescription", meta.databaseDescription);
    addTime(node, "DatabaseDescriptionChanged", meta.databaseDescriptionChanged);
    node.add("DefaultUserName", meta.defaultUserName);
    addTime(node, "DefaultUserNameChanged", meta.defaultUserNameChanged);
    addInteger(node, "MaintenanceHistoryDays", meta.maintenanceHistoryDays);
    node.add("Color", meta.color);
    addTime(node, "MasterKeyChanged", meta.masterKeyChanged);
    addInteger(node, "MasterKeyChangeRec", meta.masterKeyChangeRec);
    addInteger(node, "MasterKeyChangeForce", meta.masterKeyChangeForce);
    if (meta.masterKeyChangeForceOnce)
        addBool(node, "MasterKeyChangeForceOnce", true);

    XmlNode& protection = node.add("MemoryProtection");
    addBool(protection, "ProtectTitle", meta.memoryProtection.title);
    addBool(protection, "ProtectUserName", meta.memoryProtection.userName);
    addBool(protection, "ProtectPassword", meta.memoryProtection.password);
    addBool(protection, "ProtectURL", meta.memoryProtection.url);
    addBool(protection, "ProtectNotes", meta.memoryProtection.notes);

    if (!meta.customIcons.empty()) {
        XmlNode& icons = node.add("CustomIcons");
        for (const model::CustomIcon& icon : meta.customIcons) {
            XmlNode& iconNode = icons.add("Icon");
            addUuid(iconNode, "UUID", icon.uuid);
            iconNode.add("Data", encodeBase64(icon.data));
            if (!icon.name.empty())
                iconNode.add("Name", icon.name);
            if (icon.lastModification)
                addTime(iconNode, "LastModificationTime", *icon.lastModification);
        }
    }

    addBool(node, "RecycleBinEnabled", meta.recycleBinEnabled);
    addUuid(node, "RecycleBinUUID", meta.recycleBinUuid);
    addTime(node, "RecycleBinChanged", meta.recycleBinChanged);
    addUuid(node, "EntryTemplatesGroup", meta.entryTemplatesGroup);
    addTime(node, "EntryTemplatesGroupChanged", meta.entryTemplatesGroupChanged);
    addInteger(node, "HistoryMaxItems", meta.historyMaxItems);
    addInteger(node, "HistoryMaxSize", meta.historyMaxSize);
    addUuid(node, "LastSelectedGroup", meta.lastSelectedGroup);
    addUuid(node, "LastTopVisibleGroup", meta.lastTopVisibleGroup);
    addCustomData(node, meta.customData);
    addUnknown(node, meta.unknown);
}

size_t Writer::poolIndex(const model::Attachment& attachment)
{
    static const std::string empty;
    const std::string& data = attachment.data ? *attachment.data : empty;
    if (data.size() > MaxAttachmentSize)
        fail(ErrorCode::Corrupted, "attachment too large for the format");
    const auto key = std::make_pair(attachment.isProtected, std::string_view(data));
    const auto found = m_poolIndex.find(key);
    if (found != m_poolIndex.end())
        return found->second;
    const size_t index = m_pool.size();
    m_pool.push_back({attachment.data ? attachment.data : std::make_shared<const std::string>(),
                      attachment.isProtected});
    m_poolIndex.emplace(key, index);
    return index;
}

void Writer::entry(XmlNode& parent, const model::Entry& entry, bool isHistory)
{
    XmlNode& node = parent.add("Entry");
    addUuid(node, "UUID", entry.uuid);
    addInteger(node, "IconID", entry.iconId);
    if (!entry.customIconUuid.isNull())
        addUuid(node, "CustomIconUUID", entry.customIconUuid);
    node.add("ForegroundColor", entry.foregroundColor);
    node.add("BackgroundColor", entry.backgroundColor);
    node.add("OverrideURL", entry.overrideUrl);
    if (!entry.qualityCheck)
        addBool(node, "QualityCheck", false);
    node.add("Tags", joinTags(entry.tags));
    if (!entry.previousParentGroup.isNull())
        addUuid(node, "PreviousParentGroup", entry.previousParentGroup);
    addTimes(node, entry.times);

    for (const model::StringField& field : entry.strings) {
        XmlNode& string = node.add("String");
        string.add("Key", field.key);
        XmlNode& value = string.add("Value", field.value);
        if (field.isProtected)
            value.setAttribute("Protected", "True");
    }

    for (const model::Attachment& attachment : entry.attachments) {
        XmlNode& binary = node.add("Binary");
        binary.add("Key", attachment.name);
        binary.add("Value").setAttribute("Ref", std::to_string(poolIndex(attachment)));
    }

    XmlNode& autoType = node.add("AutoType");
    addBool(autoType, "Enabled", entry.autoType.enabled);
    addInteger(autoType, "DataTransferObfuscation", entry.autoType.dataTransferObfuscation);
    if (!entry.autoType.defaultSequence.empty())
        autoType.add("DefaultSequence", entry.autoType.defaultSequence);
    for (const model::AutoTypeAssociation& association : entry.autoType.associations) {
        XmlNode& associationNode = autoType.add("Association");
        associationNode.add("Window", association.window);
        associationNode.add("KeystrokeSequence", association.keystrokeSequence);
    }

    addCustomData(node, entry.customData);

    if (!isHistory || !entry.history.empty()) {
        XmlNode& history = node.add("History");
        for (const model::Entry& item : entry.history)
            this->entry(history, item, true);
    }
    addUnknown(node, entry.unknown);
}

void Writer::group(XmlNode& parent, const model::Group& group)
{
    XmlNode& node = parent.add("Group");
    addUuid(node, "UUID", group.uuid);
    node.add("Name", group.name);
    node.add("Notes", group.notes);
    addInteger(node, "IconID", group.iconId);
    if (!group.customIconUuid.isNull())
        addUuid(node, "CustomIconUUID", group.customIconUuid);
    addTimes(node, group.times);
    addBool(node, "IsExpanded", group.isExpanded);
    node.add("DefaultAutoTypeSequence", group.defaultAutoTypeSequence);
    node.add("EnableAutoType", triStateText(group.enableAutoType));
    node.add("EnableSearching", triStateText(group.enableSearching));
    addUuid(node, "LastTopVisibleEntry", group.lastTopVisibleEntry);
    if (!group.previousParentGroup.isNull())
        addUuid(node, "PreviousParentGroup", group.previousParentGroup);
    if (!group.tags.empty())
        node.add("Tags", joinTags(group.tags));
    addCustomData(node, group.customData);
    for (const model::Entry& item : group.entries)
        entry(node, item, false);
    for (const model::Group& child : group.groups)
        this->group(node, child);
    addUnknown(node, group.unknown);
}

XmlNode Writer::document(const model::Database& database)
{
    XmlNode root;
    root.name = "KeePassFile";
    meta(root, database.meta);

    XmlNode& rootNode = root.add("Root");
    group(rootNode, database.root);
    XmlNode& deleted = rootNode.add("DeletedObjects");
    for (const model::DeletedObject& object : database.deletedObjects) {
        XmlNode& objectNode = deleted.add("DeletedObject");
        addUuid(objectNode, "UUID", object.uuid);
        addTime(objectNode, "DeletionTime", object.deletionTime);
    }
    addUnknown(rootNode, database.unknownRootChildren);
    return root;
}

XmlNode xmlFromDatabase(const model::Database& database, std::vector<PoolItem>& pool)
{
    Writer writer(pool);
    return writer.document(database);
}

static bool customDataNeeds41(const std::vector<model::CustomDataItem>& items)
{
    for (const model::CustomDataItem& item : items) {
        if (item.lastModification)
            return true;
    }
    return false;
}

static bool entryNeeds41(const model::Entry& entry)
{
    if (!entry.qualityCheck || !entry.previousParentGroup.isNull() || customDataNeeds41(entry.customData))
        return true;
    for (const model::Entry& item : entry.history) {
        if (entryNeeds41(item))
            return true;
    }
    return false;
}

static bool groupNeeds41(const model::Group& group)
{
    if (!group.tags.empty() || !group.previousParentGroup.isNull() || customDataNeeds41(group.customData))
        return true;
    for (const model::Entry& entry : group.entries) {
        if (entryNeeds41(entry))
            return true;
    }
    for (const model::Group& child : group.groups) {
        if (groupNeeds41(child))
            return true;
    }
    return false;
}

bool needsMinorVersion1(const model::Database& database)
{
    for (const model::CustomIcon& icon : database.meta.customIcons) {
        if (!icon.name.empty() || icon.lastModification)
            return true;
    }
    return customDataNeeds41(database.meta.customData) || groupNeeds41(database.root);
}

} // namespace passwords::kdbx
