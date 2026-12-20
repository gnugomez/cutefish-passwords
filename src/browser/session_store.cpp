// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/session_store.h"

#include "app/session.h"

#include <utility>

namespace passwords::browser {

SessionStore::SessionStore(app::Session& session, app::Clock clock)
    : m_session(session)
    , m_clock(std::move(clock))
    , m_unlocked(session.state() == app::State::Unlocked)
{
    m_stateChanged = m_session.stateChanged.connect([this](app::State state) {
        const bool unlocked = state == app::State::Unlocked;
        if (unlocked == m_unlocked)
            return;
        m_unlocked = unlocked;
        lockStateChanged.emit(unlocked);
    });
}

SessionStore::~SessionStore() = default;

bool SessionStore::isUnlocked() const
{
    return m_session.state() == app::State::Unlocked;
}

const model::Database* SessionStore::database() const
{
    return isUnlocked() ? &m_session.database() : nullptr;
}

model::Time SessionStore::now() const
{
    return m_clock();
}

std::optional<model::Uuid> SessionStore::addEntry(const model::Uuid& group, model::Entry draft)
{
    return isUnlocked() ? m_session.addEntry(group, std::move(draft)) : std::nullopt;
}

bool SessionStore::updateEntry(const model::Uuid& uuid, const model::Entry& edited)
{
    return isUnlocked() && m_session.updateEntry(uuid, edited);
}

std::optional<model::Uuid> SessionStore::addGroup(const model::Uuid& parent, model::Group draft)
{
    return isUnlocked() ? m_session.addGroup(parent, std::move(draft)) : std::nullopt;
}

bool SessionStore::setCustomData(const std::string& key, const std::optional<std::string>& value)
{
    return isUnlocked() && m_session.setCustomData(key, value);
}

bool SessionStore::setEntryCustomData(const model::Uuid& entry, const std::string& key,
                                      const std::optional<std::string>& value)
{
    return isUnlocked() && m_session.setEntryCustomData(entry, key, value);
}

void SessionStore::lock()
{
    m_session.lock();
}

} // namespace passwords::browser
