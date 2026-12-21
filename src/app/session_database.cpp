// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/session.h"

#include "app/wipe.h"
#include "vault/totp.h"

#include <utility>

namespace passwords::app {

// Reading -----------------------------------------------------------------

const model::Database& Session::database() const
{
    static const model::Database empty;
    return m_database ? *m_database : empty;
}

std::vector<const model::Entry*> Session::search(std::string_view query, const vault::SearchOptions& options) const
{
    if (!isUnlocked())
        return {};
    return vault::search(*m_database, query, options);
}

const model::Entry* Session::findEntry(const model::Uuid& uuid) const
{
    return isUnlocked() ? vault::findEntry(*m_database, uuid).item : nullptr;
}

const model::Group* Session::findGroup(const model::Uuid& uuid) const
{
    return isUnlocked() ? vault::findGroup(*m_database, uuid).item : nullptr;
}

bool Session::isInRecycleBin(const model::Uuid& uuid) const
{
    return isUnlocked() && vault::isInRecycleBin(*m_database, uuid);
}

std::vector<std::string> Session::tags() const
{
    return isUnlocked() ? vault::allTags(*m_database) : std::vector<std::string>();
}

std::optional<OneTimeCode> Session::oneTimeCode(const model::Uuid& uuid) const
{
    const model::Entry* entry = findEntry(uuid);
    if (!entry)
        return std::nullopt;
    const std::optional<vault::TotpConfig> config = vault::totpConfig(*entry);
    if (!config)
        return std::nullopt;
    const model::Time now = m_environment.clock();
    OneTimeCode code{vault::totpCode(*config, now), vault::totpSecondsRemaining(*config, now), config->period};
    if (code.code.empty())
        return std::nullopt;
    return code;
}

// Editing -----------------------------------------------------------------

template<typename Edit>
bool Session::edit(std::vector<model::Uuid> affected, Edit apply)
{
    if (!isUnlocked() || !apply(*m_database, m_environment.clock()))
        return false;
    edited(std::move(affected));
    return true;
}

bool Session::importEntries(const std::function<bool(model::Database&, model::Time)>& apply)
{
    return edit({}, [&](model::Database& database, model::Time now) { return apply(database, now); });
}

void Session::edited(std::vector<model::Uuid> affected)
{
    ++m_editGeneration;
    restartIdleTimer();
    scheduleSave();
    databaseChanged.emit(DatabaseChange{DatabaseChange::Source::Edit, std::move(affected)});
}

std::optional<model::Uuid> Session::addEntry(const model::Uuid& group, model::Entry draft)
{
    if (!isUnlocked())
        return std::nullopt;
    const std::optional<model::Uuid> uuid = vault::addEntry(*m_database, group, std::move(draft), m_environment.clock());
    if (uuid)
        edited({*uuid, group});
    return uuid;
}

bool Session::updateEntry(const model::Uuid& uuid, const model::Entry& edited)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        return vault::updateEntry(database, uuid, edited, now);
    });
}

std::optional<model::Uuid> Session::addImportedEntry(const model::Uuid& group, model::Entry draft,
                                                     model::Time created, model::Time modified)
{
    if (!isUnlocked())
        return std::nullopt;
    const std::optional<model::Uuid> uuid =
        vault::addEntryWithTimes(*m_database, group, std::move(draft), created, modified, m_environment.clock());
    if (uuid)
        edited({*uuid, group});
    return uuid;
}

bool Session::updateImportedEntry(const model::Uuid& uuid, const model::Entry& edited, model::Time modified)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        const model::Entry* current = findEntry(uuid);
        const bool dated = current && modified > current->times.lastModification && modified <= now;
        return vault::updateEntry(database, uuid, edited, dated ? modified : now);
    });
}

bool Session::touchEntry(const model::Uuid& uuid)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        return vault::touchEntry(database, uuid, now);
    });
}

vault::Removal Session::recycleEntry(const model::Uuid& uuid)
{
    vault::Removal removal = vault::Removal::Refused;
    edit({uuid}, [&](model::Database& database, model::Time now) {
        removal = vault::recycleEntry(database, uuid, now);
        return removal != vault::Removal::Refused;
    });
    return removal;
}

bool Session::restoreEntry(const model::Uuid& uuid)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        return vault::restoreEntry(database, uuid, now);
    });
}

bool Session::moveEntry(const model::Uuid& uuid, const model::Uuid& group)
{
    return edit({uuid, group}, [&](model::Database& database, model::Time now) {
        return vault::moveEntry(database, uuid, group, now);
    });
}

bool Session::deleteEntryPermanently(const model::Uuid& uuid)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        return vault::deleteEntryPermanently(database, uuid, now);
    });
}

size_t Session::emptyRecycleBin()
{
    size_t removed = 0;
    std::vector<model::Uuid> affected;
    if (isUnlocked()) {
        if (const model::Group* bin = vault::recycleBin(*m_database))
            affected.push_back(bin->uuid);
    }
    edit(std::move(affected), [&](model::Database& database, model::Time now) {
        removed = vault::emptyRecycleBin(database, now);
        return removed > 0;
    });
    return removed;
}

std::optional<model::Uuid> Session::addGroup(const model::Uuid& parent, model::Group draft)
{
    if (!isUnlocked())
        return std::nullopt;
    const std::optional<model::Uuid> uuid = vault::addGroup(*m_database, parent, std::move(draft), m_environment.clock());
    if (uuid)
        edited({*uuid, parent});
    return uuid;
}

bool Session::updateGroup(const model::Uuid& uuid, const model::Group& edited)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        return vault::updateGroup(database, uuid, edited, now);
    });
}

bool Session::renameGroup(const model::Uuid& uuid, std::string name)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        return vault::renameGroup(database, uuid, std::move(name), now);
    });
}

bool Session::moveGroup(const model::Uuid& uuid, const model::Uuid& target)
{
    return edit({uuid, target}, [&](model::Database& database, model::Time now) {
        return vault::moveGroup(database, uuid, target, now);
    });
}

vault::Removal Session::recycleGroup(const model::Uuid& uuid)
{
    vault::Removal removal = vault::Removal::Refused;
    edit({uuid}, [&](model::Database& database, model::Time now) {
        removal = vault::recycleGroup(database, uuid, now);
        return removal != vault::Removal::Refused;
    });
    return removal;
}

bool Session::restoreGroup(const model::Uuid& uuid)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        return vault::restoreGroup(database, uuid, now);
    });
}

bool Session::deleteGroupPermanently(const model::Uuid& uuid)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        return vault::deleteGroupPermanently(database, uuid, now);
    });
}

bool Session::setCustomData(const std::string& key, std::optional<std::string> value)
{
    return edit({}, [&](model::Database& database, model::Time now) {
        return vault::setDatabaseCustomData(database, key, value, now);
    });
}

bool Session::setEntryCustomData(const model::Uuid& uuid, const std::string& key, std::optional<std::string> value)
{
    return edit({uuid}, [&](model::Database& database, model::Time now) {
        return vault::setEntryCustomData(database, uuid, key, value, now);
    });
}

bool Session::renameDatabase(std::string name)
{
    return edit({}, [&](model::Database& database, model::Time now) {
        return vault::renameDatabase(database, std::move(name), now);
    });
}

} // namespace passwords::app
