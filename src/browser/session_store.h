// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"
#include "browser/store.h"

#include "base/signal.h"

#include <functional>
#include <optional>
#include <string>

namespace passwords::app {
class Session;
}

namespace passwords::browser {

// The store over the application's session. The session has no method for
// the database's own custom data yet, which associations live in: until it
// does, the caller hands in a writer for it, and without one storing an
// association fails (and the browser is told it was refused).
class SessionStore final : public Store
{
public:
    using CustomDataWriter = std::function<bool(const std::string& key, const std::optional<std::string>& value)>;

    // `clock` should be the session's own.
    SessionStore(app::Session& session, app::Clock clock, CustomDataWriter writeCustomData = {});
    ~SessionStore() override;

    SessionStore(const SessionStore&) = delete;
    SessionStore& operator=(const SessionStore&) = delete;

    bool isUnlocked() const override;
    const model::Database* database() const override;
    model::Time now() const override;
    std::optional<model::Uuid> addEntry(const model::Uuid& group, model::Entry draft) override;
    bool updateEntry(const model::Uuid& uuid, const model::Entry& edited) override;
    std::optional<model::Uuid> addGroup(const model::Uuid& parent, model::Group draft) override;
    bool setCustomData(const std::string& key, const std::optional<std::string>& value) override;
    void lock() override;

private:
    app::Session& m_session;
    app::Clock m_clock;
    CustomDataWriter m_writeCustomData;
    bool m_unlocked = false;
    cutefish::base::Subscription m_stateChanged;
};

} // namespace passwords::browser
