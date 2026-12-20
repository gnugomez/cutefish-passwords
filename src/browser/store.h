// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include "base/signal.h"

#include <optional>
#include <string>

// What the browser integration needs of the open database. The
// application's implementation goes through app::Session, so every change
// gets its history, timestamps and save.
namespace passwords::browser {

class Store
{
public:
    virtual ~Store() = default;

    virtual bool isUnlocked() const = 0;
    // Null unless unlocked. Valid until the next change through the store,
    // and until control returns to the event loop.
    virtual const model::Database* database() const = 0;
    // Seconds since the Unix epoch.
    virtual model::Time now() const = 0;

    virtual std::optional<model::Uuid> addEntry(const model::Uuid& group, model::Entry draft) = 0;
    virtual bool updateEntry(const model::Uuid& uuid, const model::Entry& edited) = 0;
    virtual std::optional<model::Uuid> addGroup(const model::Uuid& parent, model::Group draft) = 0;
    // The database's own custom data: sets the item, or removes it for
    // nullopt. False when nothing was changed.
    virtual bool setCustomData(const std::string& key, const std::optional<std::string>& value) = 0;
    // An entry's custom data, the same way, without a history item: for
    // what the browser integration remembers about the entry.
    virtual bool setEntryCustomData(const model::Uuid& entry, const std::string& key,
                                    const std::optional<std::string>& value) = 0;
    virtual void lock() = 0;

    // True when the database became unlocked, false when it locked.
    cutefish::base::Signal<bool> lockStateChanged;
};

} // namespace passwords::browser
