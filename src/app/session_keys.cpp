// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/session.h"

#include "app/wipe.h"
#include "vault/merge.h"

#include "base/event_loop.h"

#include <utility>

namespace passwords::app {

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
    std::optional<work::KeyAccess> access;
    if (m_key->hardware || (m_previousKey && m_previousKey->hardware))
        access = keyAccess(true);
    auto result = std::make_shared<std::function<void(std::vector<std::string>, std::vector<std::string>)>>(
        std::move(done));
    m_copiesJob = m_environment.pool->run(
        [paths = std::move(paths), keys = std::move(keys), access = std::move(access), limit = m_copyLimit]() {
            CopiesRead read;
            for (const std::string& path : paths) {
                work::CopyRead copy = work::readCopy(path, keys, access ? &*access : nullptr, limit);
                if (copy.database) {
                    read.merged.push_back(path);
                    read.databases.push_back(std::move(*copy.database));
                } else {
                    read.unreadable.push_back(path);
                }
            }
            return read;
        },
        [this, result](CopiesRead read) {
            setWaitingForTouch(false);
            if (!isUnlocked())
                return;
            bool changed = false;
            std::vector<std::string> merged;
            for (size_t i = 0; i < read.databases.size(); ++i) {
                const vault::MergeReport report = vault::merge(*m_database, read.databases[i]);
                // A copy whose tree cannot be merged stays where it is, as
                // one that does not open does.
                if (report.refused != vault::MergeRefusal::None) {
                    read.unreadable.push_back(std::move(read.merged[i]));
                    continue;
                }
                merged.push_back(std::move(read.merged[i]));
                changed = report.changed || changed;
            }
            if (changed) {
                databaseChanged.emit(DatabaseChange{DatabaseChange::Source::Merge, {}});
                ++m_editGeneration;
                scheduleSave();
            }
            (*result)(std::move(merged), std::move(read.unreadable));
        });
    return true;
}

// Credentials -------------------------------------------------------------

bool Session::changeCredentials(Credentials credentials)
{
    if (!isUnlocked() || m_keyChangeDone)
        return false;
    CredentialChange change;
    change.credentials = std::move(credentials);
    if (isBusy()) {
        m_deferredCredentials = std::move(change);
        return true;
    }
    startCredentials(std::move(change));
    return true;
}

bool Session::changeHardwareKey(std::optional<hardware::KeySlot> key, std::string_view currentPassword)
{
    if (!isUnlocked() || m_keyChangeDone)
        return false;
    if (hasPassword() && !checkPassword(currentPassword))
        return false;
    CredentialChange change;
    change.hardwareKey = key;
    if (isBusy()) {
        m_deferredCredentials = std::move(change);
        return true;
    }
    startCredentials(std::move(change));
    return true;
}

bool Session::changeKey(KeyChange change, std::function<void(const KeyChangeResult&)> done)
{
    if (!isUnlocked() || m_keyChangeDone || m_jobKind == Job::Credentials || m_deferredCredentials
        || hasUnsavedCredentials())
        return false;
    const bool password = change.replacesPassword ? change.password.has_value() : hasPassword();
    const bool keyFile = change.replacesKeyFile ? !change.keyFilePath.empty() : hasKeyFile();
    if (!password && !keyFile && !m_key->hardware)
        return false;
    if (hasPassword() && (!change.currentPassword || !checkPassword(*change.currentPassword))) {
        KeyChangeResult refused;
        refused.wrongPassword = true;
        refused.previousKeyHolds = true;
        done(refused);
        return true;
    }
    m_keyChangeDone = std::move(done);
    m_keyChangeGeneration = 0;
    CredentialChange pending;
    pending.keyChange = std::move(change);
    if (isBusy()) {
        m_deferredCredentials = std::move(pending);
        return true;
    }
    startCredentials(std::move(pending));
    return true;
}

kdbx::KdfStrength Session::kdfStrength() const
{
    return isUnlocked() ? kdbx::kdfStrength(m_key->transformed.kdf) : kdbx::KdfStrength::Fine;
}

bool Session::hasPassword() const
{
    return isUnlocked() && m_key->composite && m_key->composite->hasPassword();
}

bool Session::hasKeyFile() const
{
    return isUnlocked() && m_key->composite && m_key->composite->hasKeyFile();
}

bool Session::checkPassword(std::string_view password) const
{
    return isUnlocked() && m_key->composite && m_key->composite->matchesPassword(password);
}

void Session::revertKeyChange()
{
    m_key = std::move(m_previousKey);
    m_previousKey.reset();
    m_prepared.reset();
    m_keyFresh = false;
    // A save still writing the new keys no longer counts as theirs.
    ++m_keyGeneration;
    m_keyChangeGeneration = 0;
    if (m_database)
        m_database->meta.masterKeyChanged = m_masterKeyChangedBefore;
}

void Session::finishKeyChange(KeyChangeResult result)
{
    m_keyChangeGeneration = 0;
    if (std::function<void(const KeyChangeResult&)> done = std::exchange(m_keyChangeDone, nullptr))
        done(result);
}

void Session::startCredentials(CredentialChange change)
{
    // Calibrating new parameters takes a while: it is a step of the job.
    std::function<kdbx::KdfParameters()> parameters;
    if (change.keyChange && change.keyChange->replacesKdf)
        parameters = m_environment.newKdfParameters;
    else
        parameters = [current = m_key->transformed.kdf] { return current.withNewSeed(); };
    m_jobKind = Job::Credentials;
    m_jobDevicesGeneration = m_devicesGeneration;
    m_credentialFailure.reset();
    work::KeyAccess access = keyAccess(true);
    if (change.keyChange) {
        m_job = m_environment.pool->run(
            [current = *m_key, keyChange = std::move(*change.keyChange), parameters, access]() mutable {
                work::KeyResult result = work::changeKey(current, keyChange, parameters(), &access);
                keyChange = KeyChange();
                return result;
            },
            [this](work::KeyResult result) { credentialsDone(std::move(result)); });
        return;
    }
    if (change.credentials) {
        m_job = m_environment.pool->run(
            [credentials = std::move(*change.credentials), parameters, access]() mutable {
                work::KeyResult result = work::deriveKey(credentials, parameters(), &access);
                credentials = Credentials();
                return result;
            },
            [this](work::KeyResult result) { credentialsDone(std::move(result)); });
        return;
    }
    m_job = m_environment.pool->run(
        [current = *m_key, key = change.hardwareKey, parameters, access]() {
            return work::rekey(current, key, parameters(), &access);
        },
        [this](work::KeyResult result) { credentialsDone(std::move(result)); });
}

void Session::credentialsDone(work::KeyResult result)
{
    m_jobKind = Job::None;
    setWaitingForTouch(false);
    const bool keyChange = m_keyChangeDone && m_keyChangeGeneration == 0;
    if (!result.keys) {
        m_credentialFailure = result.error.value_or(UnlockError::UnreadableKeyFile);
        credentialsChanged.emit(false);
        if (keyChange) {
            KeyChangeResult outcome;
            outcome.keyError = m_credentialFailure;
            outcome.previousKeyHolds = true;
            finishKeyChange(outcome);
        }
        runPending();
        return;
    }
    // The file stays encrypted with the oldest key until a save gets through.
    if (!m_previousKey)
        m_previousKey = m_key;
    m_key = *result.keys;
    distrustAfterDeviceChange(*m_key);
    m_prepared.reset();
    m_keyFresh = true;
    ++m_keyGeneration;
    if (keyChange) {
        m_keyChangeGeneration = m_keyGeneration;
        m_masterKeyChangedBefore = m_database->meta.masterKeyChanged;
    }
    m_database->meta.masterKeyChanged = m_environment.clock();
    ++m_editGeneration;
    forgetQuickUnlock();
    credentialsChanged.emit(true);
    m_saveWanted = true;
    runPending();
}

// Hardware keys -----------------------------------------------------------

std::optional<kdbx::KdfParameters> Session::kdfParameters() const
{
    if (!isUnlocked())
        return std::nullopt;
    return m_key->transformed.kdf;
}

std::optional<hardware::KeySlot> Session::hardwareKey() const
{
    return isUnlocked() ? m_key->hardware : std::nullopt;
}

bool Session::hardwareKeysSupported() const
{
    return m_environment.hardwareKeys && m_environment.hardwareKeys->isSupported();
}

bool Session::listHardwareKeys(std::function<void(std::vector<hardware::KeyInfo>)> done)
{
    if (m_listJob.isPending())
        return false;
    std::shared_ptr<hardware::HardwareKeys> keys = m_environment.hardwareKeys;
    m_listJob = m_environment.pool->run(
        [keys]() { return keys ? keys->list() : std::vector<hardware::KeyInfo>(); },
        [done = std::move(done)](std::vector<hardware::KeyInfo> listed) { done(std::move(listed)); });
    return true;
}

work::KeyAccess Session::keyAccess(bool mayBlock)
{
    work::KeyAccess access;
    access.keys = m_environment.hardwareKeys;
    m_cancel = hardware::makeCancelFlag();
    access.interaction.cancelled = m_cancel;
    access.interaction.mayBlock = mayBlock;
    const uint64_t generation = ++m_accessGeneration;
    if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current()) {
        std::weak_ptr<char> alive = m_alive;
        access.interaction.touchNeeded = [this, alive, generation, handle = loop->handle()] {
            handle.post([this, alive, generation] {
                if (alive.lock() && generation == m_accessGeneration && (isBusy() || m_copiesJob.isPending() || m_copyJob.isPending()))
                    setWaitingForTouch(true);
            });
        };
    }
    return access;
}

void Session::cancelHardwareKey()
{
    if (m_cancel)
        m_cancel->store(true);
}

void Session::setWaitingForTouch(bool waiting)
{
    if (m_waitingForTouch == waiting)
        return;
    m_waitingForTouch = waiting;
    touchChanged.emit(waiting);
}

void Session::setKeyWait(KeyWait wait)
{
    if (m_keyWait == wait)
        return;
    m_keyWait = wait;
    keyWaitChanged.emit(wait);
}

void Session::startPrepare()
{
    m_jobKind = Job::Prepare;
    m_jobDevicesGeneration = m_devicesGeneration;
    m_job = m_environment.pool->run(
        [current = *m_key, access = keyAccess(true)]() { return work::prepareKeys(current, access); },
        [this](work::PreparedKeys prepared) { prepareDone(std::move(prepared)); });
}

void Session::prepareDone(work::PreparedKeys prepared)
{
    m_jobKind = Job::None;
    setWaitingForTouch(false);
    if (!prepared.keys) {
        m_saveWanted = false;
        setSaveFailure(SaveFailure{vault::StorageError::None, prepared.detail, prepared.failure, {}});
        if (m_saveState == SaveState::Failed)
            saveStateChanged.emit(SaveState::Failed);
        setSaveState(SaveState::Failed);
        setKeyWait(KeyWait::Save);
        runPending();
        return;
    }
    m_prepared = std::move(prepared.keys);
    distrustAfterDeviceChange(*m_prepared);
    runPending();
}

void Session::distrustAfterDeviceChange(work::Keys& keys) const
{
    if (m_devicesGeneration != m_jobDevicesGeneration)
        keys.verified = false;
}

void Session::distrustHardwareKeys()
{
    // Another key may now answer to the serial number the keys remember.
    ++m_devicesGeneration;
    for (std::optional<work::Keys>* keys : {&m_key, &m_previousKey, &m_prepared}) {
        if (*keys)
            (*keys)->verified = false;
    }
}

void Session::devicesChanged()
{
    hardwareKeysChanged.emit();
    if (!isUnlocked())
        return;
    if (m_keyWait == KeyWait::Save && m_saveState == SaveState::Failed)
        retrySave();
    else if (m_keyWait == KeyWait::Changes)
        startReload();
}

} // namespace passwords::app
