// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "secrets/store.h"

#include "base/signal.h"

#include <optional>
#include <string>
#include <vector>

namespace passwords::app {
class Session;
}

namespace passwords::secrets {

// Which group is served. Its entries and those of its subgroups are; the
// recycle bin never is, nor is the root: the rest of the database stays
// out of reach of every program on the bus.
struct GroupChoice
{
    // The group made on the first write when none is found, directly
    // under the root, and looked for there by name.
    std::string name = "Keyring";
    // Look first for the group named by compat::ExposedGroupKey in the
    // database's custom data, and name the group made there, so that a
    // file opened by an independent program too serves one group in both.
    // A setting naming the root, the recycle bin or a group in it is not
    // followed, and is left as it is.
    bool followExposedGroupSetting = true;
};

// The store over the application's session.
class SessionStore final : public Store
{
public:
    explicit SessionStore(app::Session& session, GroupChoice choice = {});
    ~SessionStore() override;

    SessionStore(const SessionStore&) = delete;
    SessionStore& operator=(const SessionStore&) = delete;

    bool isUnlocked() const override;
    std::vector<StoredEntry> entries() const override;
    std::optional<StoredEntry> entry(const model::Uuid& uuid) const override;
    CollectionInfo collection() const override;
    std::optional<model::Uuid> addEntry(model::Entry draft) override;
    bool updateEntry(const model::Uuid& uuid, const model::Entry& edited) override;
    std::optional<model::Uuid> addImportedEntry(model::Entry draft, model::Time created, model::Time modified) override;
    bool updateImportedEntry(const model::Uuid& uuid, const model::Entry& edited, model::Time modified) override;
    bool removeEntry(const model::Uuid& uuid) override;
    bool setEntryCustomData(const model::Uuid& uuid, const std::string& key, std::optional<std::string> value) override;
    bool setCollectionLabel(const std::string& label) override;
    void lock() override;
    WriteState writeState() const override;
    void retryWrite() override;

    // The served group, or null when there is none yet (or locked).
    const model::Group* servedGroup() const;

private:
    std::optional<model::Uuid> ensureGroup();

    app::Session& m_session;
    GroupChoice m_choice;
    bool m_unlocked = false;
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::secrets
