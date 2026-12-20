// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/session.h"
#include "model/model.h"

#include "base/signal.h"

#include <optional>
#include <string>
#include <vector>

namespace passwords::app {

// The copies of the database left beside it that hold edits it may lack:
// the unmerged copies this application writes, and the conflict files of
// the usual sync services, by their naming patterns. Sorted by name.
std::vector<std::string> findUnmergedCopies(const std::string& databasePath);

// Moves the file into the directory, made if need be, under a name not
// taken there yet; the new path, or nullopt when it could not move.
std::optional<std::string> moveIntoDirectory(const std::string& path, const std::string& directory);

struct CopiesMerged
{
    // The copies taken in, and where each went (moved to the backups, or
    // left where they were without a backup directory).
    std::vector<std::string> merged;
    std::vector<std::string> movedTo;
    // The copies that would not open with the database's keys, left alone.
    std::vector<std::string> unreadable;
    // Merged, but still where they were: the move failed.
    std::vector<std::string> notMoved;
};

// Offers the unmerged copies of the open database and merges them on the
// user's word: each is read with the keys in use off the loop, merged in,
// and once the database is saved with what they held, moved to the backup
// directory. Nothing is ever deleted.
class CopyMerger
{
public:
    explicit CopyMerger(Session& session);
    ~CopyMerger();

    CopyMerger(const CopyMerger&) = delete;
    CopyMerger& operator=(const CopyMerger&) = delete;

    // The copies found and not merged yet; empty while locked.
    const std::vector<std::string>& copies() const { return m_copies; }
    // Looks beside the database again.
    void rescan();
    // False when there is nothing to merge, the database is locked or a
    // merge is already running.
    bool merge();
    bool isMerging() const { return m_merging; }

    // The copies found changed.
    cutefish::base::Signal<> copiesChanged;
    cutefish::base::Signal<const CopiesMerged&> finished;

private:
    void merged(CopiesMerged result);
    void moveMerged();
    void setCopies(std::vector<std::string> copies);

    Session& m_session;
    std::vector<std::string> m_copies;
    bool m_merging = false;
    // Merged, waiting for the save before they move.
    std::optional<CopiesMerged> m_waiting;
    std::vector<std::string> m_passedOver;
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::app
