// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/session_store.h"

#include "app/session.h"
#include "secrets/compat.h"
#include "secrets/protocol.h"

#include <utility>

namespace passwords::secrets {

namespace {

// The group and whether it or a group above it is the recycle bin.
const model::Group* findGroup(const model::Group& group, const model::Uuid& uuid, const model::Uuid& bin,
                              bool insideBin, bool& foundInBin)
{
    const bool inBin = insideBin || (!bin.isNull() && group.uuid == bin);
    if (group.uuid == uuid) {
        foundInBin = inBin;
        return &group;
    }
    for (const model::Group& child : group.groups) {
        if (const model::Group* found = findGroup(child, uuid, bin, inBin, foundInBin))
            return found;
    }
    return nullptr;
}

void collect(const model::Group& group, const std::string& path, const model::Uuid& bin,
             std::vector<StoredEntry>& into)
{
    if (!bin.isNull() && group.uuid == bin)
        return;
    for (const model::Entry& entry : group.entries)
        into.push_back(StoredEntry{&entry, path});
    for (const model::Group& child : group.groups)
        collect(child, path + "/" + child.name, bin, into);
}

const std::string* customData(const std::vector<model::CustomDataItem>& items, std::string_view key)
{
    for (const model::CustomDataItem& item : items) {
        if (item.key == key)
            return &item.value;
    }
    return nullptr;
}

} // namespace

SessionStore::SessionStore(app::Session& session, GroupChoice choice)
    : m_session(session)
    , m_choice(std::move(choice))
    , m_unlocked(session.state() == app::State::Unlocked)
{
    m_subscriptions.push_back(m_session.stateChanged.connect([this](app::State state) {
        const bool unlocked = state == app::State::Unlocked;
        if (unlocked == m_unlocked)
            return;
        m_unlocked = unlocked;
        lockStateChanged.emit(unlocked);
    }));
    m_subscriptions.push_back(m_session.databaseChanged.connect([this](const app::DatabaseChange&) {
        changed.emit();
    }));
    m_subscriptions.push_back(m_session.saveStateChanged.connect([this](app::SaveState) {
        writeStateChanged.emit();
    }));
    m_subscriptions.push_back(m_session.keyWaitChanged.connect([this](app::KeyWait) {
        writeStateChanged.emit();
    }));
}

SessionStore::~SessionStore() = default;

bool SessionStore::isUnlocked() const
{
    return m_session.state() == app::State::Unlocked;
}

const model::Group* SessionStore::servedGroup() const
{
    if (!isUnlocked())
        return nullptr;
    const model::Database& database = m_session.database();
    const model::Uuid& bin = database.meta.recycleBinUuid;
    if (m_choice.followExposedGroupSetting) {
        const std::string* setting = customData(database.meta.customData, compat::ExposedGroupKey);
        const std::optional<model::Uuid> uuid = setting ? protocol::uuidFromText(*setting) : std::nullopt;
        if (uuid && *uuid != database.root.uuid) {
            bool inBin = false;
            const model::Group* group = findGroup(database.root, *uuid, bin, false, inBin);
            if (group && !inBin)
                return group;
        }
    }
    for (const model::Group& group : database.root.groups) {
        if (group.name == m_choice.name && (bin.isNull() || group.uuid != bin))
            return &group;
    }
    return nullptr;
}

std::vector<StoredEntry> SessionStore::entries() const
{
    std::vector<StoredEntry> result;
    if (const model::Group* group = servedGroup())
        collect(*group, "", m_session.database().meta.recycleBinUuid, result);
    return result;
}

std::optional<StoredEntry> SessionStore::entry(const model::Uuid& uuid) const
{
    for (const StoredEntry& stored : entries()) {
        if (stored.entry->uuid == uuid)
            return stored;
    }
    return std::nullopt;
}

CollectionInfo SessionStore::collection() const
{
    CollectionInfo info;
    info.label = m_choice.name;
    if (const model::Group* group = servedGroup()) {
        info.label = group->name;
        info.created = group->times.creation;
        info.modified = group->times.lastModification;
    }
    return info;
}

std::optional<model::Uuid> SessionStore::ensureGroup()
{
    if (const model::Group* group = servedGroup())
        return group->uuid;
    if (!isUnlocked())
        return std::nullopt;
    model::Group draft;
    draft.name = m_choice.name;
    const std::optional<model::Uuid> created = m_session.addGroup(m_session.database().root.uuid, std::move(draft));
    if (!created || !m_choice.followExposedGroupSetting)
        return created;

    // Named for the other program too, unless the setting names the root:
    // that is the user's choice there, only not followed here. A setting
    // naming a missing or recycled group is stale.
    const model::Database& database = m_session.database();
    const std::string* setting = customData(database.meta.customData, compat::ExposedGroupKey);
    const std::optional<model::Uuid> named = setting ? protocol::uuidFromText(*setting) : std::nullopt;
    if (!named || *named != database.root.uuid)
        m_session.setCustomData(std::string(compat::ExposedGroupKey), protocol::uuidToBraced(*created));
    return created;
}

std::optional<model::Uuid> SessionStore::addEntry(model::Entry draft)
{
    const std::optional<model::Uuid> group = ensureGroup();
    if (!group)
        return std::nullopt;
    return m_session.addEntry(*group, std::move(draft));
}

bool SessionStore::updateEntry(const model::Uuid& uuid, const model::Entry& edited)
{
    return entry(uuid) && m_session.updateEntry(uuid, edited);
}

std::optional<model::Uuid> SessionStore::addImportedEntry(model::Entry draft, model::Time created, model::Time modified)
{
    const std::optional<model::Uuid> group = ensureGroup();
    if (!group)
        return std::nullopt;
    return m_session.addImportedEntry(*group, std::move(draft), created, modified);
}

bool SessionStore::updateImportedEntry(const model::Uuid& uuid, const model::Entry& edited, model::Time modified)
{
    return entry(uuid) && m_session.updateImportedEntry(uuid, edited, modified);
}

bool SessionStore::removeEntry(const model::Uuid& uuid)
{
    return entry(uuid) && m_session.recycleEntry(uuid) != vault::Removal::Refused;
}

bool SessionStore::setEntryCustomData(const model::Uuid& uuid, const std::string& key,
                                      std::optional<std::string> value)
{
    return entry(uuid) && m_session.setEntryCustomData(uuid, key, std::move(value));
}

bool SessionStore::setCollectionLabel(const std::string& label)
{
    const model::Group* group = servedGroup();
    if (!group || label.empty())
        return false;
    if (group->name == label)
        return true;
    return m_session.renameGroup(group->uuid, label);
}

void SessionStore::lock()
{
    m_session.lock();
}

WriteState SessionStore::writeState() const
{
    if (m_session.keyWait() == app::KeyWait::Save)
        return WriteState{WriteState::Kind::Pending, "waiting for the hardware key"};
    if (m_session.saveState() == app::SaveState::Failed)
        return WriteState{WriteState::Kind::Failed, m_session.saveFailure().detail};
    if (m_session.saveState() == app::SaveState::Saving || m_session.hasUnsavedEdits())
        return WriteState{WriteState::Kind::Pending, {}};
    return WriteState{};
}

void SessionStore::retryWrite()
{
    m_session.retrySave();
}

} // namespace passwords::secrets
