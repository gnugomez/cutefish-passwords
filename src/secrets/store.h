// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include "base/signal.h"

#include <optional>
#include <string>
#include <vector>

// What the Secret Service needs of the open database: the entries of one
// group and nothing else. The application's implementation goes through
// app::Session, so every change gets its history, timestamps and save.
namespace passwords::secrets {

struct StoredEntry
{
    const model::Entry* entry = nullptr;
    // Below the served group: "" for an entry directly in it, "/Sub" for
    // one in its subgroup "Sub".
    std::string groupPath;
};

struct CollectionInfo
{
    std::string label;
    model::Time created = 0;
    model::Time modified = 0;
};

struct WriteState
{
    enum class Kind {
        // Everything is on disk.
        Saved,
        // Edits wait to be written, or are being written.
        Pending,
        // The last save failed; `detail` says why, in English. The edits
        // are kept in memory and the next save tries again.
        Failed,
    };

    Kind kind = Kind::Saved;
    std::string detail;
};

class Store
{
public:
    virtual ~Store() = default;

    virtual bool isUnlocked() const = 0;
    // The served entries, never one in the recycle bin; empty unless
    // unlocked. Pointers are valid until the next change or lock, and
    // until control returns to the event loop.
    virtual std::vector<StoredEntry> entries() const = 0;
    // A served entry, or nullopt.
    virtual std::optional<StoredEntry> entry(const model::Uuid& uuid) const = 0;
    virtual CollectionInfo collection() const = 0;

    // Only while unlocked, and only on served entries; false or nullopt
    // with nothing changed otherwise. A new entry goes into the served
    // group, which is made if it is missing.
    virtual std::optional<model::Uuid> addEntry(model::Entry draft) = 0;
    virtual bool updateEntry(const model::Uuid& uuid, const model::Entry& edited) = 0;
    // The same for an item imported from another provider: the entry
    // keeps the times the source recorded (app::Session::addImportedEntry).
    virtual std::optional<model::Uuid> addImportedEntry(model::Entry draft, model::Time created,
                                                        model::Time modified) = 0;
    virtual bool updateImportedEntry(const model::Uuid& uuid, const model::Entry& edited, model::Time modified) = 0;
    // Into the recycle bin when the database has one.
    virtual bool removeEntry(const model::Uuid& uuid) = 0;
    // Sets or removes one custom data item of a served entry, with no
    // history item (the access lists, secrets/access.h).
    virtual bool setEntryCustomData(const model::Uuid& uuid, const std::string& key,
                                    std::optional<std::string> value) = 0;
    virtual bool setCollectionLabel(const std::string& label) = 0;

    virtual void lock() = 0;

    virtual WriteState writeState() const = 0;
    // After a failure: tries the save again now.
    virtual void retryWrite() = 0;

    // True when the database became unlocked, false when it locked.
    cutefish::base::Signal<bool> lockStateChanged;
    // The served entries or the collection may have changed, through this
    // store or any other way (the user, another program's save).
    cutefish::base::Signal<> changed;
    cutefish::base::Signal<> writeStateChanged;
};

} // namespace passwords::secrets
