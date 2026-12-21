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
    m_deviceTimer = m_environment.timers();
    m_deviceTimer->onTimeout = [this] { devicesChanged(); };
    if (m_environment.authorizer)
        m_environment.authorizer->availabilityChanged = [this] { quickUnlockChanged.emit(); };
    if (m_environment.hardwareKeys && m_environment.hardwareKeys->isSupported() && m_environment.deviceWatches) {
        m_deviceWatch = m_environment.deviceWatches(m_environment.hardwareKeys->deviceDirectories(), [this] {
            m_deviceTimer->start(m_environment.deviceSettleDelay);
        });
    }
    if (SystemEvents* events = m_environment.systemEvents) {
        const auto lockIfWanted = [this] {
            if (m_lockOnSystemEvents)
                lock();
        };
        m_screenLocked = events->screenLocked.connect(lockIfWanted);
        m_aboutToSleep = events->aboutToSleep.connect([this, events] {
            if (m_lockOnSystemEvents)
                lock();
            // A hibernation image would hold both the sealed key and the
            // kernel's key that opens it.
            const bool mayHibernate = !events->mayHibernate || events->mayHibernate();
            if (mayHibernate && m_environment.keptKeys && m_environment.keptKeys->holdsSecret())
                forgetQuickUnlock();
        });
        m_resumed = events->resumed.connect([this] { resumed(); });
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
    if (m_cancel)
        m_cancel->store(true);
    m_job.cancel();
    m_copiesJob.cancel();
    m_copyJob.cancel();
    m_listJob.cancel();
    dropDatabase();
    if (m_environment.keptKeys)
        m_environment.keptKeys->forget();
    if (m_environment.authorizer) {
        m_environment.authorizer->cancel();
        m_environment.authorizer->availabilityChanged = nullptr;
    }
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
    if (path != m_path) {
        m_toldReplacementRefused = false;
        forgetQuickUnlock();
    }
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
    forgetQuickUnlock();
    m_path = path;
    model::Database database = vault::createDatabase(std::move(name), m_environment.clock());
    const kdbx::KdfParameters parameters = m_environment.newKdfParameters();
    setState(State::Unlocking);
    m_jobKind = Job::Create;
    m_job = m_environment.pool->run(
        [path, database = std::move(database), credentials = std::move(credentials), parameters,
         access = keyAccess(true)]() mutable {
            work::CreateResult result = work::create(path, std::move(database), credentials, parameters, &access);
            credentials = Credentials();
            return result;
        },
        [this, before](work::CreateResult result) { createDone(std::move(result), before); });
    return true;
}

void Session::createDone(work::CreateResult result, State before)
{
    m_jobKind = Job::None;
    setWaitingForTouch(false);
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
        [path = m_path, credentials = std::move(credentials), access = keyAccess(true),
         backups = backupDirectory()]() mutable {
            // What an earlier save left behind when it never finished.
            vault::cleanStaleTemporaryFiles(path, backups);
            work::UnlockResult result = work::unlock(path, credentials, &access);
            credentials = Credentials();
            return result;
        },
        [this](work::UnlockResult result) { unlockDone(std::move(result)); });
}

void Session::unlockDone(work::UnlockResult result)
{
    m_jobKind = Job::None;
    setWaitingForTouch(false);
    if (!result.opened) {
        const UnlockError error = result.error.value_or(UnlockError::UnreadableFile);
        const bool outdated = std::exchange(m_quickUnlocking, false) && error == UnlockError::WrongKey;
        if (outdated)
            forgetQuickUnlock();
        setState(State::Locked);
        if (outdated)
            keptKeyOutdated.emit();
        else
            unlockFailed.emit(error);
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
    m_prepared.reset();
    m_keyFresh = false;
    m_identity = opened.identity;
    m_editGeneration = 0;
    m_savedGeneration = 0;
    m_keyGeneration = 0;
    m_saveWanted = false;
    m_reloadWanted = false;
    if (m_unwritten.empty())
        setSaveState(SaveState::Idle);
    setKeyWait(KeyWait::None);
    watchFile();
    restartIdleTimer();
    quickUnlockUnlocked();
    setState(State::Unlocked);
    runPending();
}

void Session::dropDatabase()
{
    m_copiesJob.cancel();
    m_copyJob.cancel();
    if (m_database) {
        wipe(*m_database);
        m_database.reset();
    }
    m_key.reset();
    m_previousKey.reset();
    m_prepared.reset();
}

void Session::lock()
{
    m_deferredUnlock.reset();
    m_quickUnlocking = false;
    // Whatever waits on the hardware key stops; a save keeps its edits for
    // the last save below.
    if (m_cancel)
        m_cancel->store(true);
    setWaitingForTouch(false);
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
    m_folderWatch.reset();
    m_saveWanted = false;
    m_reloadWanted = false;
    const bool credentialsDropped = m_jobKind == Job::Credentials || m_deferredCredentials;
    m_deferredCredentials.reset();
    if (m_jobKind == Job::Reload || m_jobKind == Job::Credentials || m_jobKind == Job::Prepare) {
        m_job.cancel();
        m_jobKind = Job::None;
    }
    // A new password not saved yet does not outlive the lock: the last save
    // writes what opened the database.
    const bool keyChangeDropped = m_keyChangeDone != nullptr;
    if (keyChangeUnsaved() && m_previousKey)
        revertKeyChange();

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
    keepForQuickUnlock();
    dropDatabase();
    setKeyWait(KeyWait::None);
    setState(State::Locked);
    if (credentialsDropped)
        credentialsChanged.emit(false);
    if (keyChangeDropped) {
        KeyChangeResult outcome;
        outcome.locked = true;
        finishKeyChange(outcome);
    }
}

void Session::lockForKeyChange()
{
    forgetQuickUnlock();
    if (keyChangeUnsaved() && m_previousKey)
        revertKeyChange();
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
    forgetQuickUnlock();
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
    m_idleDeadline.reset();
    if (!m_database) {
        m_idleTimer->stop();
        return;
    }
    if (m_autoLockMinutes > 0) {
        m_idleTimer->start(std::chrono::minutes(m_autoLockMinutes));
        // The timer stands still while the machine sleeps; the deadline,
        // on the clock that counts sleep, is checked on resume.
        m_idleDeadline = m_environment.elapsed() + std::chrono::minutes(m_autoLockMinutes);
    } else {
        m_idleTimer->stop();
    }
}

void Session::resumed()
{
    if (m_idleDeadline && m_database) {
        const std::chrono::milliseconds now = m_environment.elapsed();
        if (now >= *m_idleDeadline) {
            lock();
        } else {
            const std::optional<std::chrono::milliseconds> deadline = m_idleDeadline;
            m_idleTimer->start(*deadline - now);
            m_idleDeadline = deadline;
        }
    }
    quickUnlockResumed();
}

void Session::watchFile()
{
    m_watch.reset();
    if (m_environment.watches)
        m_watch = m_environment.watches(resolved(m_path), [this] { fileChanged(); });
    m_folderWatch.reset();
    if (m_environment.folderWatches) {
        const std::string folder = std::filesystem::path(resolved(m_path)).parent_path().string();
        m_folderWatch = m_environment.folderWatches({folder.empty() ? std::string(".") : folder}, [this] {
            if (isUnlocked())
                folderChanged.emit();
        });
    }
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

// Saving ------------------------------------------------------------------

void Session::scheduleSave()
{
    if (isUnlocked())
        m_saveTimer->start(m_environment.saveDelay);
}

bool Session::needsNewSeed() const
{
    return m_key && m_key->hardware && !m_keyFresh && !m_prepared;
}

work::SaveRequest Session::saveRequest(bool final)
{
    work::SaveRequest request;
    request.path = m_path;
    request.snapshot = *m_database;
    request.keys = m_prepared ? *m_prepared : *m_key;
    if (m_prepared)
        request.currentKeys = *m_key;
    request.rotate = needsNewSeed();
    if (m_key->hardware || (m_previousKey && m_previousKey->hardware))
        request.access = keyAccess(!final);
    request.previousKeys = m_previousKey;
    request.base = m_identity;
    request.now = m_environment.clock();
    request.backupDirectory = backupDirectory();
    request.backupsToKeep = m_fileOptions.backupsToKeep;
    request.writeInPlace = m_fileOptions.writeInPlace;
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
    // The key's answer comes first, in a job of its own, so that edits made
    // while the key waits for a touch go into the same save.
    if (needsNewSeed()) {
        m_saveWanted = true;
        startPrepare();
        return;
    }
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

// A file another program is still writing is read again after 1, 2, 4, 8
// and 16 seconds before it counts as unreadable.
static constexpr int kNotReadyAttempts = 5;
static constexpr std::chrono::milliseconds kFirstNotReadyDelay{1000};

bool Session::retryNotReady(Timer& timer)
{
    if (m_notReadyAttempts >= kNotReadyAttempts) {
        m_notReadyAttempts = 0;
        return false;
    }
    timer.start(kFirstNotReadyDelay * (1 << m_notReadyAttempts));
    ++m_notReadyAttempts;
    return true;
}

void Session::saveDone(work::SaveOutcome outcome)
{
    m_jobKind = Job::None;
    setWaitingForTouch(false);
    const bool final = m_runningFinal;
    if (!isUnlocked()) {
        finalSaveDone(outcome, final);
        return;
    }

    switch (outcome.kind) {
    case work::SaveOutcome::Kind::Saved:
        m_notReadyAttempts = 0;
        if (outcome.fellBackToInPlace && !std::exchange(m_toldReplacementRefused, true))
            replacementRefused.emit();
        m_identity = outcome.identity;
        m_savedGeneration = std::max(m_savedGeneration, m_runningGeneration);
        if (m_runningKeyGeneration == m_keyGeneration) {
            if (outcome.written) {
                m_key = std::move(outcome.written);
                m_prepared.reset();
            }
            m_keyFresh = false;
            m_previousKey.reset();
        } else if (outcome.written) {
            // New credentials came while it wrote: the file holds the old
            // ones with the new seed until their save.
            m_previousKey = std::move(outcome.written);
        }
        setKeyWait(KeyWait::None);
        setSaveState(SaveState::Idle);
        if (outcome.merged && vault::merge(*m_database, outcome.database).changed)
            databaseChanged.emit(DatabaseChange{DatabaseChange::Source::Merge, {}});
        if (keyChangeUnsaved() && m_runningKeyGeneration >= m_keyChangeGeneration) {
            KeyChangeResult changed;
            changed.saved = true;
            finishKeyChange(changed);
        }
        break;
    case work::SaveOutcome::Kind::KeyChanged:
        lockForKeyChange();
        return;
    case work::SaveOutcome::Kind::Failed:
        // Not a failure yet: the edits wait while the other program writes.
        if (outcome.notReady && retryNotReady(*m_saveTimer))
            break;
        m_saveFailure = SaveFailure{outcome.error, outcome.detail, outcome.keyFailure};
        // The file still takes what opened the database: that stays.
        const bool keyChangeFailed = keyChangeUnsaved();
        if (keyChangeFailed && m_previousKey)
            revertKeyChange();
        if (m_saveState == SaveState::Failed && outcome.keyFailure)
            saveStateChanged.emit(SaveState::Failed);
        setSaveState(SaveState::Failed);
        if (outcome.keyFailure)
            setKeyWait(KeyWait::Save);
        if (keyChangeFailed) {
            KeyChangeResult failed;
            failed.saveFailure = m_saveFailure;
            finishKeyChange(failed);
        }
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
            m_saveFailure = SaveFailure{outcome.error, outcome.detail, outcome.keyFailure};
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
            CredentialChange change = std::move(*m_deferredCredentials);
            m_deferredCredentials.reset();
            startCredentials(std::move(change));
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
    std::optional<work::KeyAccess> access;
    if (m_key->hardware)
        access = keyAccess(true);
    m_job = m_environment.pool->run(
        [path = m_path, known = m_identity, keys = *m_key, access = std::move(access)]() {
            return work::reload(path, known, keys, access ? &*access : nullptr);
        },
        [this](work::ReloadOutcome outcome) { reloadDone(std::move(outcome)); });
}

void Session::reloadDone(work::ReloadOutcome outcome)
{
    m_jobKind = Job::None;
    setWaitingForTouch(false);
    if (outcome.kind != work::ReloadOutcome::Kind::KeyNeeded && m_keyWait == KeyWait::Changes)
        setKeyWait(KeyWait::None);
    if (outcome.kind != work::ReloadOutcome::Kind::NotReady)
        m_notReadyAttempts = 0;
    switch (outcome.kind) {
    case work::ReloadOutcome::Kind::NotReady:
        retryNotReady(*m_reloadTimer);
        break;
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
    case work::ReloadOutcome::Kind::KeyNeeded:
        setKeyWait(KeyWait::Changes);
        break;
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

} // namespace passwords::app
