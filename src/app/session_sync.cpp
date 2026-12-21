// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/session.h"

#include "vault/merge.h"

#include <memory>
#include <utility>

namespace passwords::app {

bool Session::mergeCopy(const std::string& path, std::function<void(const CopyMerge&)> done)
{
    if (!isUnlocked() || m_copyJob.isPending())
        return false;
    std::vector<work::Keys> keys{*m_key};
    if (m_previousKey)
        keys.push_back(*m_previousKey);
    std::optional<work::KeyAccess> access;
    if (m_key->hardware || (m_previousKey && m_previousKey->hardware))
        access = keyAccess(true);
    auto result = std::make_shared<std::function<void(const CopyMerge&)>>(std::move(done));
    m_copyJob = m_environment.pool->run(
        [path, keys = std::move(keys), access = std::move(access), limit = m_copyLimit]() {
            return work::readCopy(path, keys, access ? &*access : nullptr, limit);
        },
        [this, result](work::CopyRead read) {
            setWaitingForTouch(false);
            if (!isUnlocked())
                return;
            CopyMerge merge;
            if (!read.database) {
                merge.error = read.error.value_or(UnlockError::UnreadableFile);
                if (merge.error == UnlockError::HeavierCopy)
                    m_heavierCopyRefused = true;
                (*result)(merge);
                return;
            }
            // Every program keeps the root group's UUID, which is made with
            // the database; a copy with another is not this database's.
            if (read.database->root.uuid != m_database->root.uuid) {
                merge.otherDatabase = true;
                (*result)(merge);
                return;
            }
            const vault::MergeReport report = vault::merge(*m_database, *read.database);
            if (report.refused != vault::MergeRefusal::None) {
                merge.error = UnlockError::Corrupted;
                (*result)(merge);
                return;
            }
            merge.changed = report.changed;
            merge.copyLacks = vault::merge(*read.database, *m_database).changed;
            if (merge.changed) {
                databaseChanged.emit(DatabaseChange{DatabaseChange::Source::Merge, {}});
                ++m_editGeneration;
                scheduleSave();
            }
            (*result)(merge);
        });
    return true;
}

} // namespace passwords::app
