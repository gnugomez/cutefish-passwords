// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/session.h"

#include "app/system_events.h"
#include "app/wipe.h"
#include "vault/merge.h"
#include "vault/totp.h"

#include <filesystem>
#include <sys/stat.h>
#include <utility>

namespace passwords::app {

namespace {

bool fileExists(const std::string& path)
{
    struct stat status{};
    return !path.empty() && ::stat(path.c_str(), &status) == 0;
}

// The file a symbolic link leads to, for watching its directory.
std::string resolved(const std::string& path)
{
    std::error_code error;
    const std::filesystem::path target = std::filesystem::weakly_canonical(path, error);
    return error ? path : target.string();
}

bool changesContent(const vault::MergeReport& report)
{
    return report.added + report.updated + report.moved + report.deleted > 0;
}

} // namespace

Session::Session(SessionEnvironment environment)
    : m_environment(std::move(environment))
{
    m_saveTimer = m_environment.timers();
    m_saveTimer->onTimeout = [this] { startSave(); };
    m_reloadTimer = m_environment.timers();
    m_reloadTimer->onTimeout = [this] { startReload(); };
    m_idleTimer = m_environment.timers();
    m_idleTimer->onTimeout = [this] { lock(); };
    if (SystemEvents* events = m_environment.systemEvents) {
        const auto lockIfWanted = [this] {
            if (m_lockOnSystemEvents)
                lock();
        };
        m_screenLocked = events->screenLocked.connect(lockIfWanted);
        m_aboutToSleep = events->aboutToSleep.connect(lockIfWanted);
    }
}

Session::~Session()
{
    // Without shutdown() first, what is unsaved still goes to the pool, which
    // writes it if it runs before the pool is shut down.
    if (isUnlocked() && (m_editGeneration > m_savedGeneration || m_previousKey))
        m_finalSave = std::make_unique<work::SaveRequest>(saveRequest(true));
    if (m_finalSave) {
        std::shared_ptr<work::SaveRequest> request = std::move(m_finalSave);
        m_environment.pool->post([request] { work::save(*request); });
    }
    if (!m_unwritten.empty()) {
        m_environment.pool->post([path = m_unwrittenPath, bytes = m_unwritten, now = m_environment.clock()] {
            work::saveUnwritten(path, bytes, now);
        });
    }
    m_job.cancel();
    m_copiesJob.cancel();
    dropDatabase();
}

std::string Session::fileName() const
{
    const size_t slash = m_path.rfind('/');
    return slash == std::string::npos ? m_path : m_path.substr(slash + 1);
}

void Session::setState(State state)
{
    if (m_state == state)
        return;
    m_state = state;
    stateChanged.emit(state);
}

void Session::setSaveState(SaveState state)
{
    if (state != SaveState::Failed)
        m_saveFailure = {};
    if (m_saveState == state)
        return;
    m_saveState = state;
    saveStateChanged.emit(state);
}

bool Session::isBusy() const
{
    return m_jobKind != Job::None;
}

bool Session::setDatabasePath(const std::string& path)
{
    if (m_state == State::Unlocked || m_state == State::Unlocking)
        lock();
    m_path = path;
    const bool exists = fileExists(path);
    setState(exists ? State::Locked : State::NoDatabase);
    return exists;
}

bool Session::createDatabase(const std::string& path, std::string name, Credentials credentials)
{
    if (m_state == State::Unlocking || m_state == State::Unlocked || isBusy() || path.empty() || fileExists(path))
        return false;
    const State before = m_state;
    m_path = path;
    model::Database database = vault::createDatabase(std::move(name), m_environment.clock());
    const kdbx::KdfParameters parameters = m_environment.newKdfParameters();
    setState(State::Unlocking);
    m_jobKind = Job::Create;
    m_job = m_environment.pool->run(
        [path, database = std::move(database), credentials = std::move(credentials), parameters]() mutable {
            return work::create(path, std::move(database), credentials, parameters);
        },
        [this, before](work::CreateResult result) { createDone(std::move(result), before); });
    return true;
}

void Session::createDone(work::CreateResult result, State before)
{
    m_jobKind = Job::None;
    if (!result.opened) {
        setState(before == State::Locked && fileExists(m_path) ? State::Locked : State::NoDatabase);
        createFailed.emit(CreateFailure{result.keyError.has_value(), result.storageError, result.detail});
        runPending();
        return;
    }
    becomeUnlocked(*result.opened);
}

bool Session::unlock(Credentials credentials)
{
    if (m_state != State::Locked)
        return false;
    if (isBusy()) {
        // The last save of the previous unlock is still writing: what it
        // writes is what the unlock must read.
        m_deferredUnlock = std::move(credentials);
        setState(State::Unlocking);
        return true;
    }
    startUnlock(std::move(credentials));
    return true;
}

void Session::startUnlock(Credentials credentials)
{
    setState(State::Unlocking);
    m_jobKind = Job::Unlock;
    m_job = m_environment.pool->run(
        [path = m_path, credentials = std::move(credentials)]() mutable {
            work::UnlockResult result = work::unlock(path, credentials);
            credentials = Credentials();
            return result;
        },
        [this](work::UnlockResult result) { unlockDone(std::move(result)); });
}

void Session::unlockDone(work::UnlockResult result)
{
    m_jobKind = Job::None;
    if (!result.opened) {
        setState(State::Locked);
        unlockFailed.emit(result.error.value_or(UnlockError::UnreadableFile));
        runPending();
        return;
    }
    becomeUnlocked(*result.opened);
}

void Session::becomeUnlocked(work::Opened& opened)
{
    m_database = std::make_unique<model::Database>(std::move(opened.database));
    m_key = opened.keys;
    m_previousKey.reset();
    m_identity = opened.identity;
    m_editGeneration = 0;
    m_savedGeneration = 0;
    m_keyGeneration = 0;
    m_saveWanted = false;
    m_reloadWanted = false;
    if (m_unwritten.empty())
        setSaveState(SaveState::Idle);
    watchFile();
    restartIdleTimer();
    setState(State::Unlocked);
    runPending();
}

void Session::dropDatabase()
{
    m_copiesJob.cancel();
    if (m_database) {
        wipe(*m_database);
        m_database.reset();
    }
    m_key.reset();
    m_previousKey.reset();
}

void Session::lock()
{
    m_deferredUnlock.reset();
    if (m_state == State::Unlocking) {
        if (m_jobKind == Job::Unlock || m_jobKind == Job::Create) {
            m_job.cancel();
            m_jobKind = Job::None;
        }
        setState(fileExists(m_path) ? State::Locked : State::NoDatabase);
        runPending();
        return;
    }
    if (m_state != State::Unlocked)
        return;

    m_saveTimer->stop();
    m_reloadTimer->stop();
    m_idleTimer->stop();
    m_watch.reset();
    m_saveWanted = false;
    m_reloadWanted = false;
    const bool credentialsDropped = m_jobKind == Job::Credentials || m_deferredCredentials;
    m_deferredCredentials.reset();
    if (m_jobKind == Job::Reload || m_jobKind == Job::Credentials) {
        m_job.cancel();
        m_jobKind = Job::None;
    }

    const bool unsaved = m_editGeneration > m_savedGeneration || m_previousKey;
    if (unsaved) {
        work::SaveRequest request = saveRequest(true);
        if (m_jobKind == Job::Save) {
            m_finalSave = std::make_unique<work::SaveRequest>(std::move(request));
            m_finalSaveGeneration = m_editGeneration;
            m_finalSaveKeyGeneration = m_keyGeneration;
        } else {
            runSave(std::move(request), true);
        }
    }
    dropDatabase();
    setState(State::Locked);
    if (credentialsDropped)
        credentialsChanged.emit(false);
}

void Session::lockForKeyChange()
{
    const bool unsaved = m_editGeneration > m_savedGeneration || m_previousKey;
    if (unsaved && m_jobKind == Job::None) {
        work::SaveRequest request = saveRequest(true);
        request.copyOnly = true;
        runSave(std::move(request), true);
    }
    // Written to the copy, or nothing to write: the lock has no save to add.
    m_editGeneration = m_savedGeneration;
    m_previousKey.reset();
    lock();
    keyChangedElsewhere.emit();
}

void Session::shutdown(std::function<void()> done)
{
    lock();
    if (!isBusy()) {
        if (done)
            done();
        return;
    }
    m_shutdownDone = std::move(done);
}

void Session::setAutoLockMinutes(int minutes)
{
    m_autoLockMinutes = minutes < 0 ? 0 : minutes;
    restartIdleTimer();
}

void Session::setLockOnSystemEvents(bool enabled)
{
    m_lockOnSystemEvents = enabled;
}

void Session::noteActivity()
{
    restartIdleTimer();
}

void Session::restartIdleTimer()
{
    if (!m_database) {
        m_idleTimer->stop();
        return;
    }
    if (m_autoLockMinutes > 0)
        m_idleTimer->start(std::chrono::minutes(m_autoLockMinutes));
    else
        m_idleTimer->stop();
}

void Session::watchFile()
{
    m_watch.reset();
    if (m_environment.watches)
        m_watch = m_environment.watches(resolved(m_path), [this] { fileChanged(); });
}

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

// Saving ------------------------------------------------------------------

void Session::scheduleSave()
{
    if (isUnlocked())
        m_saveTimer->start(m_environment.saveDelay);
}

work::SaveRequest Session::saveRequest(bool final) const
{
    work::SaveRequest request;
    request.path = m_path;
    request.snapshot = *m_database;
    request.keys = *m_key;
    request.previousKeys = m_previousKey;
    request.base = m_identity;
    request.now = m_environment.clock();
    request.backupDirectory = m_environment.backupDirectory;
    request.final = final;
    return request;
}

void Session::startSave()
{
    if (!isUnlocked())
        return;
    if (isBusy()) {
        m_saveWanted = true;
        return;
    }
    m_saveWanted = false;
    if (m_editGeneration == m_savedGeneration && !m_previousKey)
        return;
    runSave(saveRequest(false), false);
}

void Session::runSave(work::SaveRequest request, bool final)
{
    m_jobKind = Job::Save;
    m_runningGeneration = m_editGeneration;
    m_runningKeyGeneration = m_keyGeneration;
    m_runningFinal = final;
    m_runningCopyOnly = request.copyOnly;
    if (!final)
        setSaveState(SaveState::Saving);
    auto shared = std::make_shared<work::SaveRequest>(std::move(request));
    m_job = m_environment.pool->run([shared]() { return work::save(*shared); },
                                    [this](work::SaveOutcome outcome) { saveDone(std::move(outcome)); });
}

void Session::saveDone(work::SaveOutcome outcome)
{
    m_jobKind = Job::None;
    const bool final = m_runningFinal;
    if (!isUnlocked()) {
        finalSaveDone(outcome, final);
        return;
    }

    switch (outcome.kind) {
    case work::SaveOutcome::Kind::Saved:
        m_identity = outcome.identity;
        m_savedGeneration = std::max(m_savedGeneration, m_runningGeneration);
        if (m_previousKey && m_runningKeyGeneration == m_keyGeneration)
            m_previousKey.reset();
        setSaveState(SaveState::Idle);
        if (outcome.merged && vault::merge(*m_database, outcome.database).changed)
            databaseChanged.emit(DatabaseChange{DatabaseChange::Source::Merge, {}});
        break;
    case work::SaveOutcome::Kind::KeyChanged:
        lockForKeyChange();
        return;
    case work::SaveOutcome::Kind::Failed:
        m_saveFailure = SaveFailure{outcome.error, outcome.detail};
        setSaveState(SaveState::Failed);
        break;
    }
    runPending();
}

// A save that ended after the lock: either the save running when the lock
// came, or the lock's last save.
void Session::finalSaveDone(work::SaveOutcome& outcome, bool final)
{
    const bool saved = outcome.kind == work::SaveOutcome::Kind::Saved;
    if (outcome.kind == work::SaveOutcome::Kind::KeyChanged && !m_runningCopyOnly)
        keyChangedElsewhere.emit();

    if (m_finalSave) {
        std::unique_ptr<work::SaveRequest> request = std::move(m_finalSave);
        if (saved && m_runningGeneration == m_finalSaveGeneration && m_runningKeyGeneration == m_finalSaveKeyGeneration) {
            // The save running at the lock held every edit already.
            setSaveState(SaveState::Idle);
            runPending();
            return;
        }
        if (saved) {
            // The disk now holds what the save running at the lock wrote,
            // merged with anything it met; the last save starts from there.
            if (outcome.merged)
                vault::merge(request->snapshot, outcome.database);
            request->base = outcome.identity;
        }
        if (outcome.kind == work::SaveOutcome::Kind::KeyChanged)
            request->copyOnly = true;
        runSave(std::move(*request), true);
        return;
    }

    if (final) {
        if (!outcome.conflictCopy.empty())
            conflictCopySaved.emit(outcome.conflictCopy);
        if (!outcome.unwritten.empty()) {
            m_unwritten = std::move(outcome.unwritten);
            m_unwrittenPath = m_path;
        }
        if (saved || !outcome.conflictCopy.empty()) {
            setSaveState(m_unwritten.empty() ? SaveState::Idle : SaveState::Failed);
        } else {
            m_saveFailure = SaveFailure{outcome.error, outcome.detail};
            setSaveState(SaveState::Failed);
        }
    } else if (saved) {
        setSaveState(SaveState::Idle);
    }
    runPending();
}

void Session::retrySave()
{
    if (!m_unwritten.empty()) {
        if (!isBusy())
            startUnwritten();
        return;
    }
    if (isUnlocked() && m_saveState == SaveState::Failed)
        startSave();
}

void Session::startUnwritten()
{
    m_jobKind = Job::Unwritten;
    m_runningFinal = true;
    m_runningCopyOnly = false;
    const std::string bytes = std::exchange(m_unwritten, {});
    m_job = m_environment.pool->run(
        [path = m_unwrittenPath, bytes, now = m_environment.clock()]() {
            return work::saveUnwritten(path, bytes, now);
        },
        [this](work::SaveOutcome outcome) {
            m_jobKind = Job::None;
            finalSaveDone(outcome, true);
        });
}

void Session::runPending()
{
    if (isBusy())
        return;
    if (m_deferredUnlock && m_state == State::Unlocking) {
        Credentials credentials = std::move(*m_deferredUnlock);
        m_deferredUnlock.reset();
        startUnlock(std::move(credentials));
        return;
    }
    if (isUnlocked()) {
        if (m_deferredCredentials) {
            Credentials credentials = std::move(*m_deferredCredentials);
            m_deferredCredentials.reset();
            startCredentials(std::move(credentials));
            return;
        }
        if (m_saveWanted) {
            startSave();
            if (isBusy())
                return;
        }
        if (m_reloadWanted) {
            startReload();
            return;
        }
    }
    if (!isBusy() && m_shutdownDone)
        std::exchange(m_shutdownDone, nullptr)();
}

// Reloading ---------------------------------------------------------------

void Session::fileChanged()
{
    if (isUnlocked())
        m_reloadTimer->start(m_environment.reloadDelay);
}

void Session::startReload()
{
    if (!isUnlocked())
        return;
    if (isBusy()) {
        m_reloadWanted = true;
        return;
    }
    m_reloadWanted = false;
    m_jobKind = Job::Reload;
    m_job = m_environment.pool->run(
        [path = m_path, known = m_identity, keys = *m_key]() { return work::reload(path, known, keys); },
        [this](work::ReloadOutcome outcome) { reloadDone(std::move(outcome)); });
}

void Session::reloadDone(work::ReloadOutcome outcome)
{
    m_jobKind = Job::None;
    switch (outcome.kind) {
    case work::ReloadOutcome::Kind::Unchanged:
    case work::ReloadOutcome::Kind::Unreadable:
        break;
    case work::ReloadOutcome::Kind::SameContent:
        m_identity = outcome.identity;
        break;
    case work::ReloadOutcome::Kind::Missing:
        m_identity.reset();
        break;
    case work::ReloadOutcome::Kind::KeyChanged:
        lockForKeyChange();
        return;
    case work::ReloadOutcome::Kind::Loaded: {
        m_identity = outcome.identity;
        const vault::MergeReport report = vault::merge(*m_database, outcome.database);
        // What the file lacks of the merged database: only then is it saved.
        const vault::MergeReport back = vault::merge(outcome.database, *m_database);
        if (report.changed)
            databaseChanged.emit(DatabaseChange{DatabaseChange::Source::Reload, {}});
        if (changesContent(back)) {
            ++m_editGeneration;
            scheduleSave();
        }
        break;
    }
    }
    runPending();
}

// Unmerged copies ---------------------------------------------------------

namespace {

struct CopiesRead
{
    CopiesRead() = default;
    CopiesRead(CopiesRead&&) = default;
    CopiesRead& operator=(CopiesRead&&) = default;
    ~CopiesRead()
    {
        for (model::Database& database : databases)
            wipe(database);
    }

    std::vector<std::string> merged;
    std::vector<model::Database> databases;
    std::vector<std::string> unreadable;
};

} // namespace

bool Session::mergeCopies(std::vector<std::string> paths,
                          std::function<void(std::vector<std::string>, std::vector<std::string>)> done)
{
    if (!isUnlocked() || m_copiesJob.isPending())
        return false;
    std::vector<work::Keys> keys{*m_key};
    if (m_previousKey)
        keys.push_back(*m_previousKey);
    auto result = std::make_shared<std::function<void(std::vector<std::string>, std::vector<std::string>)>>(
        std::move(done));
    m_copiesJob = m_environment.pool->run(
        [paths = std::move(paths), keys = std::move(keys)]() {
            CopiesRead read;
            for (const std::string& path : paths) {
                const vault::FileRead file = vault::readFile(path);
                std::optional<model::Database> opened;
                if (file.error == vault::StorageError::None) {
                    for (const work::Keys& key : keys) {
                        kdbx::Result<model::Database> database = work::decrypt(file.bytes, key);
                        if (database) {
                            opened = std::move(*database.value);
                            break;
                        }
                    }
                }
                if (opened) {
                    read.merged.push_back(path);
                    read.databases.push_back(std::move(*opened));
                } else {
                    read.unreadable.push_back(path);
                }
            }
            return read;
        },
        [this, result](CopiesRead read) {
            if (!isUnlocked())
                return;
            bool changed = false;
            for (const model::Database& copy : read.databases)
                changed = vault::merge(*m_database, copy).changed || changed;
            if (changed) {
                databaseChanged.emit(DatabaseChange{DatabaseChange::Source::Merge, {}});
                ++m_editGeneration;
                scheduleSave();
            }
            (*result)(std::move(read.merged), std::move(read.unreadable));
        });
    return true;
}

// Credentials -------------------------------------------------------------

bool Session::changeCredentials(Credentials credentials)
{
    if (!isUnlocked())
        return false;
    if (isBusy()) {
        m_deferredCredentials = std::move(credentials);
        return true;
    }
    startCredentials(std::move(credentials));
    return true;
}

void Session::startCredentials(Credentials credentials)
{
    kdbx::KdfParameters parameters = m_key->transformed.kdf;
    parameters.seed = m_environment.newKdfParameters().seed;
    m_jobKind = Job::Credentials;
    m_job = m_environment.pool->run(
        [credentials = std::move(credentials), parameters]() mutable {
            work::KeyResult result = work::deriveKey(credentials, parameters);
            credentials = Credentials();
            return result;
        },
        [this](work::KeyResult result) { credentialsDone(std::move(result)); });
}

void Session::credentialsDone(work::KeyResult result)
{
    m_jobKind = Job::None;
    if (!result.keys) {
        credentialsChanged.emit(false);
        runPending();
        return;
    }
    // The file stays encrypted with the oldest key until a save gets through.
    if (!m_previousKey)
        m_previousKey = m_key;
    m_key = *result.keys;
    ++m_keyGeneration;
    m_database->meta.masterKeyChanged = m_environment.clock();
    ++m_editGeneration;
    credentialsChanged.emit(true);
    m_saveWanted = true;
    runPending();
}

} // namespace passwords::app
