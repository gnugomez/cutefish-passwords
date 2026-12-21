// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/session.h"

#include "app/wipe.h"

#include "base/event_loop.h"

#include <memory>
#include <utility>

namespace passwords::app {

bool Session::readDatabase(const std::string& path, Credentials credentials,
                           std::function<void(std::optional<UnlockError>, std::optional<model::Database>)> done)
{
    if (m_readJob.isPending())
        return false;
    std::optional<work::KeyAccess> access;
    if (credentials.hardwareKey)
        access = keyAccess(true);
    auto result = std::make_shared<decltype(done)>(std::move(done));
    m_readJob = m_environment.pool->run(
        [path, credentials = std::move(credentials), access = std::move(access)]() {
            return work::unlock(path, credentials, access ? &*access : nullptr);
        },
        [this, result](work::UnlockResult read) {
            setWaitingForTouch(false);
            if (read.error || !read.opened) {
                (*result)(read.error.value_or(UnlockError::UnreadableFile), std::nullopt);
                return;
            }
            (*result)(std::nullopt, std::move(read.opened->database));
        });
    return true;
}

bool Session::saveCopy(const std::string& path, std::function<void(vault::StorageError)> done)
{
    if (!isUnlocked() || m_saveCopyJob.isPending())
        return false;
    auto result = std::make_shared<decltype(done)>(std::move(done));
    m_saveCopyJob = m_environment.pool->run(
        [path, snapshot = *m_database, key = m_key->transformed]() mutable {
            const vault::SaveResult saved = vault::saveDatabase(path, snapshot, key, vault::SaveCondition::absent());
            wipe(snapshot);
            return saved.error;
        },
        [result](vault::StorageError error) { (*result)(error); });
    return true;
}

} // namespace passwords::app
