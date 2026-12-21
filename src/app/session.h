// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/authorization.h"
#include "app/environment.h"
#include "app/kept_key.h"
#include "app/session_work.h"
#include "hardware/keys.h"
#include "kdbx/kdbx.h"
#include "model/model.h"
#include "vault/editing.h"
#include "vault/search.h"
#include "vault/storage.h"

#include "base/signal.h"
#include "base/thread_pool.h"

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace passwords::app {

class SystemEvents;

// What a session is built with. Only the pool is required.
struct SessionEnvironment
{
    // Where unlocking, key derivation, saving and reloading run.
    cutefish::base::ThreadPool* pool = nullptr;
    Clock clock = systemClock();
    TimerFactory timers = loopTimers();
    WatchFactory watches = inotifyWatches();
    // Null: the session does not lock with the screen or before sleep.
    SystemEvents* systemEvents = nullptr;
    // For a new database and a strengthened key derivation, called on the
    // pool, as calibrating takes a while; a test passes cheap ones.
    std::function<kdbx::KdfParameters()> newKdfParameters = &kdbx::KdfParameters::createCalibrated;
    // How long edits are gathered before a save starts.
    std::chrono::milliseconds saveDelay{500};
    // How long file notifications are gathered before the file is read.
    std::chrono::milliseconds reloadDelay{300};
    // Where each save keeps the previous version of the file (see
    // vault::SaveOptions::backupDirectory); empty: beside it. Conflict
    // copies always go beside the file, where the user finds them.
    std::string backupDirectory;
    // The hardware keys a database may need; null: none can be used.
    std::shared_ptr<hardware::HardwareKeys> hardwareKeys;
    // Follows the keys' device directories, to try again when a key is
    // plugged in instead of asking the devices again and again.
    DirectoryWatchFactory deviceWatches = inotifyDirectoryWatches();
    // The database's folder while unlocked, for copies that sync clients
    // leave beside it.
    DirectoryWatchFactory folderWatches = inotifyDirectoryWatches();
    // How long after a device appears it is asked: the system gives the
    // user access to its node a moment after the node is made.
    std::chrono::milliseconds deviceSettleDelay{1000};
    // How long a key kept for quickUnlock() has lasted.
    ElapsedClock elapsed = bootClock();
    // Where a lock keeps the key for quickUnlock(); null: it never does.
    std::shared_ptr<KeptKeyStore> keptKeys;
    // Asks the system to let the user unlock; null: no quickUnlock().
    std::shared_ptr<SystemAuthorizer> authorizer;
    // Writes over the file in place (vault::SaveOptions::writeOver); null:
    // the real write. A test makes it fail.
    std::function<bool(const std::string& target, std::string_view bytes)> writeOver;
};

// How long after the last unlock with the password a lock keeps the key for
// quickUnlock(); nullopt: until the application quits.
using QuickUnlockLifetime = std::optional<std::chrono::minutes>;

// How a quickUnlock() went.
enum class QuickUnlockResult {
    // Authorized: the kept key unlocks as unlock() does, the hardware key
    // asked if the database has one.
    Unlocking,
    // The user did not authenticate. The kept key is forgotten.
    Denied,
    // The user dismissed the system's dialog. The key stays kept.
    Cancelled,
    // The system could not ask. The key stays kept, unless it expired or
    // could not be read meanwhile.
    Unavailable,
};

enum class State {
    // No path, or none that exists yet.
    NoDatabase,
    // A file to unlock. Also the state a lock() leaves at once, while the
    // last edits may still be written in the background (see isBusy()).
    Locked,
    // Reading, deriving the key and decrypting; also creating a database.
    Unlocking,
    Unlocked,
};

enum class SaveState {
    Idle,
    Saving,
    // saveFailure() says why. The edits are kept; the next edit or
    // retrySave() tries again.
    Failed,
};

// How saves treat the file, from the preferences.
struct FileOptions
{
    bool operator==(const FileOptions&) const = default;

    // Write over the file instead of replacing it (vault::SaveOptions).
    bool writeInPlace = false;
    // Previous versions kept; 0 for none.
    int backupsToKeep = 3;
    // Where they go; empty: SessionEnvironment::backupDirectory.
    std::string backupDirectory;
};

struct SaveFailure
{
    vault::StorageError error = vault::StorageError::None;
    // For a log, in English.
    std::string detail;
    // Set when the hardware key, not the file, kept the save from being
    // made: nothing was written, and plugging the key in tries again.
    std::optional<UnlockError> keyFailure;
    // vault::StorageError::NotRestored: the file may be damaged, and this is
    // a whole copy of what it held before; empty when none could be kept.
    std::string keptCopy;
    // The file was rewritten elsewhere with a key derivation far heavier
    // than the open database's (UnlockError::HeavierCopy): locking and
    // unlocking reads it.
    bool heavierCopy = false;
};

// What waits for the hardware key to be plugged in, or to answer.
enum class KeyWait {
    None,
    // Edits: each save takes a new seed, which only the key can answer.
    Save,
    // Another program saved the file with a new seed: its changes are
    // merged once the key answers it.
    Changes,
};

struct CreateFailure
{
    // The key file could not be read; otherwise writing failed.
    bool keyFileUnreadable = false;
    vault::StorageError error = vault::StorageError::None;
    std::string detail;
};

// How changeKey() ended.
struct KeyChangeResult
{
    // The file is saved with the new password and key file.
    bool saved = false;
    // Not saved: the key file could not be read, or the hardware key did
    // not answer.
    std::optional<UnlockError> keyError;
    // Not saved: the save failed. The database stays open with what opened
    // it before, which the file still takes.
    std::optional<SaveFailure> saveFailure;
    // Not saved: the database locked first. A lock that came while the
    // new key's save was writing is told only once the lock's last save,
    // under the key from before, has got through or failed.
    bool locked = false;
    // Not saved, and the file on disk is known to open with what opened
    // the database before: nothing was written with the new key, or a save
    // under the key from before got through after it (every save reads back
    // and decrypts what it wrote). False when that is not known: a key file
    // made for the change may be what the file needs now.
    bool previousKeyHolds = false;
    // Not made: the database has a password, and the change did not carry
    // it (KeyChange::currentPassword). Nothing changed.
    bool wrongPassword = false;
};

struct DatabaseChange
{
    enum class Source {
        // One of the editing methods.
        Edit,
        // Another program's version of the file, read after it changed.
        Reload,
        // Another program's version, met by a save and merged.
        Merge,
    };

    Source source = Source::Edit;
    // For an edit, the entries and groups it created, changed, moved or
    // removed. Empty for a reload or merge, where anything may have
    // changed: the user interface refreshes everything and keeps its
    // selection by UUID where it still exists.
    std::vector<model::Uuid> affected;
};

// How mergeCopy() ended.
struct CopyMerge
{
    // Why the copy was not merged: it could not be read, or it does not
    // open with the database's keys, or its hardware key did not answer, or
    // its tree cannot be merged (Corrupted: vault::MergeRefusal); nullopt
    // once it is merged.
    std::optional<UnlockError> error;
    // It opens, but it is another database: its root group is not the
    // database's. Nothing was merged.
    bool otherDatabase = false;
    // The database took in something of the copy; a save follows.
    bool changed = false;
    // The copy lacks something the database holds after the merge, or
    // holds it in another state: writing the database over the copy would
    // bring it something.
    bool copyLacks = false;
};

struct OneTimeCode
{
    std::string code;
    // From 1 to the period: how long the code stays valid.
    int secondsRemaining = 0;
    int period = 30;
};

// The one object the user interface talks to: one database file, its lock
// state, its edits and its saves.
//
// It lives on the thread of the event loop it is created on, and every
// method and signal belongs to that thread. Slow work (reading, key
// derivation, encryption, writing) runs on the pool from copies it owns,
// and its result comes back to the loop. Signals may be emitted from
// within the methods.
class Session
{
public:
    explicit Session(SessionEnvironment environment);
    // Results still on their way are dropped, and wiped; a save already
    // writing finishes on its thread. Unsaved edits are handed to the pool
    // as a last save, which a pool shutting down may drop: call shutdown()
    // first and wait for it.
    ~Session();

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    State state() const { return m_state; }
    // As given to setDatabasePath() or createDatabase().
    const std::string& databasePath() const { return m_path; }
    // The file's name, shown before unlocking.
    std::string fileName() const;

    // Locks first when unlocked. Locked when the file exists, NoDatabase
    // otherwise (an empty path included). Returns whether it exists.
    bool setDatabasePath(const std::string& path);

    // Writes a new database named `name` at `path` and unlocks it: Unlocking
    // while the key is derived and the file written, then Unlocked, or
    // createFailed and back to the state before. False, with nothing done,
    // when a file is at `path`, the path is empty, the session is unlocking
    // or unlocked, or a save of the database locked last is still writing.
    bool createDatabase(const std::string& path, std::string name, Credentials credentials);

    // From Locked: Unlocking, then Unlocked or Locked with unlockFailed.
    // False, with nothing done, from any other state.
    bool unlock(Credentials credentials);

    // Drops the database and the keys (the transformed key, and the
    // composite key: hashes of the password and key file kept while
    // unlocked), wiped, and stops every timer: Locked
    // at once, the UI's cue to hide everything. Edits not saved yet are
    // still written: a copy of the database goes to a last save on the pool
    // (merging with the file if needed, or to a conflict copy if the file
    // will not take it), and only that copy outlives the lock until it is
    // written. A lock during Unlocking cancels it; its result is wiped.
    void lock();

    // Locks, then calls `done` on the loop once nothing is left to write
    // (at once when nothing is). For quitting.
    void shutdown(std::function<void()> done);

    // Work is running on the pool: a save, also after a lock.
    bool isBusy() const;

    // Auto-lock after this many minutes without noteActivity(); 0 never.
    void setAutoLockMinutes(int minutes);
    // Lock on the system events' screenLocked and aboutToSleep. Whatever
    // this says, a key kept for quickUnlock() is forgotten before a sleep
    // that may write memory to disk (SystemEvents::mayHibernate), and on
    // resume the auto-lock and the kept key's end are checked against the
    // time that passed asleep.
    void setLockOnSystemEvents(bool enabled);
    // The user did something; restarts the auto-lock period.
    void noteActivity();

    // Read access, only while Unlocked. Pointers and references into the
    // database stay valid until the next databaseChanged or stateChanged.
    const model::Database& database() const;
    std::vector<const model::Entry*> search(std::string_view query, const vault::SearchOptions& options = {}) const;
    // Null when missing, or when not unlocked.
    const model::Entry* findEntry(const model::Uuid& uuid) const;
    const model::Group* findGroup(const model::Uuid& uuid) const;
    bool isInRecycleBin(const model::Uuid& uuid) const;
    std::vector<std::string> tags() const;
    // The entry's code for the clock's now; nullopt without one.
    std::optional<OneTimeCode> oneTimeCode(const model::Uuid& entry) const;

    // Editing, only while Unlocked; each is the vault/editing.h function of
    // the same name at the clock's now, and when it changes something it
    // emits databaseChanged, notes activity and schedules a save.
    std::optional<model::Uuid> addEntry(const model::Uuid& group, model::Entry draft);
    bool updateEntry(const model::Uuid& uuid, const model::Entry& edited);
    // As addEntry and updateEntry, for items imported from another
    // program: a new entry keeps the creation and modification times the
    // source recorded (vault::addEntryWithTimes), and a change is dated
    // `modified` when that is after the entry's last change and not after
    // now, else now. History is kept as for any change.
    std::optional<model::Uuid> addImportedEntry(const model::Uuid& group, model::Entry draft, model::Time created,
                                                model::Time modified);
    bool updateImportedEntry(const model::Uuid& uuid, const model::Entry& edited, model::Time modified);
    // A use of the entry (a copied password): its access time and count.
    bool touchEntry(const model::Uuid& uuid);
    vault::Removal recycleEntry(const model::Uuid& uuid);
    bool restoreEntry(const model::Uuid& uuid);
    bool moveEntry(const model::Uuid& uuid, const model::Uuid& group);
    bool deleteEntryPermanently(const model::Uuid& uuid);
    size_t emptyRecycleBin();
    std::optional<model::Uuid> addGroup(const model::Uuid& parent, model::Group draft);
    bool updateGroup(const model::Uuid& uuid, const model::Group& edited);
    bool renameGroup(const model::Uuid& uuid, std::string name);
    bool moveGroup(const model::Uuid& uuid, const model::Uuid& target);
    vault::Removal recycleGroup(const model::Uuid& uuid);
    bool restoreGroup(const model::Uuid& uuid);
    bool deleteGroupPermanently(const model::Uuid& uuid);
    // The database's own custom data (Meta), and an entry's: sets the item,
    // or removes it for nullopt, with the item's time at now. An entry's
    // change makes no history item (vault::setEntryCustomData). False when
    // nothing changed.
    bool setCustomData(const std::string& key, std::optional<std::string> value);
    bool setEntryCustomData(const model::Uuid& uuid, const std::string& key, std::optional<std::string> value);
    // The name saved in the database (vault::renameDatabase).
    bool renameDatabase(std::string name);

    // New credentials with a new KDF seed, derived on the pool, then saved;
    // credentialsChanged tells the outcome. False when not unlocked.
    bool changeCredentials(Credentials credentials);
    // The same password and key file with another hardware key, or none:
    // a key on the database now must answer first, and the new one must be
    // plugged in. Then as changeCredentials(). While the database has a
    // password, false with nothing done unless `currentPassword` is it.
    bool changeHardwareKey(std::optional<hardware::KeySlot> key, std::string_view currentPassword);
    // A new password or key file, or neither, keeping the hardware key,
    // which must answer first: derived on the pool, then saved through the
    // usual save. Until that save gets through, the file opens only with
    // what opened it before, and should it fail, or the session lock first,
    // that stays in force. `done` gets the outcome, and is not called when
    // the session goes first. A lock while the change's save writes puts
    // the key from before back and writes the database under it; `done` is
    // told once that last save is over (KeyChangeResult::locked).
    // KeyChange::replacesKdf alone changes only the key derivation's
    // parameters, with what opens the database now. While the database has
    // a password, every change must carry it (KeyChange::currentPassword):
    // without it, or with another, `done` is told at once
    // (KeyChangeResult::wrongPassword) and nothing changes. A database
    // without one asks for nothing: a key file or hardware key is not
    // something to check again. False, with nothing done, when not unlocked,
    // while another change of credentials is under way or not saved, or
    // when nothing would be left to open the database with.
    bool changeKey(KeyChange change, std::function<void(const KeyChangeResult&)> done);
    bool isChangingKey() const { return m_keyChangeDone != nullptr; }
    // While unlocked: what the database opens with besides a hardware key.
    bool hasPassword() const;
    bool hasKeyFile() const;
    // Whether `password` is the database's, compared by its hash in
    // constant time; false without one, or when not unlocked.
    bool checkPassword(std::string_view password) const;
    // New credentials are in use but the file on disk is still encrypted
    // with the ones before: their save has not got through yet.
    bool hasUnsavedCredentials() const { return m_previousKey.has_value(); }
    // Why the last change of credentials failed; nullopt when it did not.
    std::optional<UnlockError> credentialFailure() const { return m_credentialFailure; }

    // What the open database's key was derived with; nullopt when not
    // unlocked.
    std::optional<kdbx::KdfParameters> kdfParameters() const;
    // How the open database's key derivation compares with the recommended
    // figures; Fine when not unlocked. Weak takes changeKey() with
    // KeyChange::replacesKdf to strengthen.
    kdbx::KdfStrength kdfStrength() const;

    // Importing and saving a copy -------------------------------------------

    // Reads and decrypts another database with its own credentials on the
    // pool, for an import; its hardware key, if any, is asked as for an
    // unlock. `done` gets the error or the database, and is not called when
    // the session goes first. False while another is being read.
    bool readDatabase(const std::string& path, Credentials credentials,
                      std::function<void(std::optional<UnlockError>, std::optional<model::Database>)> done);
    bool isReadingDatabase() const { return m_readJob.isPending(); }
    // Applies an import as one edit, so that one save writes it all; as
    // the other edits, only while Unlocked. False when nothing changed.
    bool importEntries(const std::function<bool(model::Database&, model::Time)>& apply);
    // Writes the database as it is now to a new file at `path`, encrypted
    // as the database is so that the same credentials open it, on the pool.
    // A file there already is not replaced. `done` gets the outcome, and is
    // not called when the session goes first. False when not unlocked or a
    // copy is being written.
    bool saveCopy(const std::string& path, std::function<void(vault::StorageError)> done);

    // The hardware key the database is open with; nullopt without one.
    std::optional<hardware::KeySlot> hardwareKey() const;
    bool hardwareKeysSupported() const;
    // The keys plugged in, listed on the pool; `done` is not called when
    // the session goes first. False when a listing is under way.
    bool listHardwareKeys(std::function<void(std::vector<hardware::KeyInfo>)> done);
    // Work waits for a touch of the hardware key.
    bool isWaitingForTouch() const { return m_waitingForTouch; }
    // Stops the wait for a touch: the unlock fails as HardwareKeyCancelled,
    // a save keeps its edits for later.
    void cancelHardwareKey();
    KeyWait keyWait() const { return m_keyWait; }

    // Reads the files with the keys in use (or those of the file before new
    // credentials were saved) off the loop, and merges each that opens into
    // the database, which a save follows when that changed it. `done` gets
    // the paths merged and those that would not open, and is not called
    // when the session locks first. False when not unlocked or already
    // reading copies.
    bool mergeCopies(std::vector<std::string> paths,
                     std::function<void(std::vector<std::string> merged, std::vector<std::string> unreadable)> done);
    // Reads one other copy of the database as mergeCopies() does, merges
    // it in, and tells `done` how that went, also whether the copy lacks
    // anything of the merged database. Not called when the session locks
    // first. False when not unlocked or already reading such a copy.
    bool mergeCopy(const std::string& path, std::function<void(const CopyMerge&)> done);
    bool isMergingCopy() const { return m_copyJob.isPending(); }
    // Edits, or merged content, not written to the file yet.
    bool hasUnsavedEdits() const { return m_editGeneration > m_savedGeneration; }
    // Where saves keep the file's previous versions; empty: beside it.
    const std::string& backupDirectory() const
    {
        return m_fileOptions.backupDirectory.empty() ? m_environment.backupDirectory : m_fileOptions.backupDirectory;
    }
    void setFileOptions(FileOptions options) { m_fileOptions = std::move(options); }
    const FileOptions& fileOptions() const { return m_fileOptions; }

    SaveState saveState() const { return m_saveState; }
    // Its keptCopy names the copy until a save succeeds or the user
    // dismisses it, also when a later failure has another cause.
    const SaveFailure& saveFailure() const { return m_saveFailure; }
    // The whole copy a write in place that could not be undone kept
    // (SaveFailure::keptCopy), until a save succeeds, another database is
    // opened or created, or dismissKeptCopy(); empty otherwise.
    const std::string& keptCopy() const { return m_keptCopy; }
    void dismissKeptCopy();
    // After a failure: tries the save again now. When a last save at lock
    // could not write anywhere, tries its conflict copy again.
    void retrySave();

    // Unlocking with the system's authentication -----------------------------

    // What quickUnlock() needs: a store for the key, and the system's
    // authorization.
    bool keptKeysAvailable() const;
    bool systemAuthorizationAvailable() const;
    // On, each lock keeps the password's and key file's part of the composite
    // key (never the password, never a hardware key's answer) in the store,
    // until `lifetime` after the last unlock with the password. Off, or a
    // shorter lifetime that has passed, forgets it.
    void setQuickUnlock(bool enabled, QuickUnlockLifetime lifetime);
    // Locked, with a key kept that has not expired.
    bool canQuickUnlock() const;
    // Asks the system to authorize the unlock; quickUnlockFinished tells the
    // answer. False, with nothing asked, when canQuickUnlock() is not true,
    // while asking already, or when the system cannot be asked. Whether
    // the system's rules would ask anyone is checked first, without a
    // dialog; when they would not, the kept key is forgotten and the answer
    // is Unavailable.
    bool quickUnlock();
    bool isAuthorizing() const;
    // Withdraws the question; nothing is told and the key stays kept.
    void cancelQuickUnlock();
    // The system's rules authorize the unlock without asking anyone, as
    // last checked: when turned on, and before each question. Nothing is
    // kept then, and what was kept is forgotten, since anyone at the
    // session and any program of the user could open the database.
    bool quickUnlockAsksNobody() const;

    cutefish::base::Signal<State> stateChanged;
    cutefish::base::Signal<UnlockError> unlockFailed;
    cutefish::base::Signal<const CreateFailure&> createFailed;
    cutefish::base::Signal<const DatabaseChange&> databaseChanged;
    cutefish::base::Signal<SaveState> saveStateChanged;
    // True once the new credentials are in use (their save follows);
    // false when the key file could not be read or the session locked.
    cutefish::base::Signal<bool> credentialsChanged;
    // The file on disk no longer opens with the key in use: its password
    // or key file was changed elsewhere. The session has locked; unlocking
    // takes the new credentials.
    cutefish::base::Signal<> keyChangedElsewhere;
    // Edits the file could not take were written to this new file beside
    // it (encrypted with the credentials they were made under), for the
    // user to open and merge.
    cutefish::base::Signal<const std::string&> conflictCopySaved;
    // While unlocked: a file came or went in the database's folder.
    cutefish::base::Signal<> folderChanged;
    // A save wrote over the file because its folder refused a new file in
    // its place; once per database opened.
    cutefish::base::Signal<> replacementRefused;
    // The file changed on disk with a key derivation far heavier than the
    // open database's, and was not read (UnlockError::HeavierCopy); once
    // per change. Locking and unlocking by hand reads it.
    cutefish::base::Signal<> heavierCopyRefused;
    // True when work starts waiting for a touch of the hardware key, false
    // when it no longer does.
    cutefish::base::Signal<bool> touchChanged;
    cutefish::base::Signal<KeyWait> keyWaitChanged;
    // A device was plugged in or pulled out, settled.
    cutefish::base::Signal<> hardwareKeysChanged;
    // The kept key was forgotten, or whether it can be kept changed.
    cutefish::base::Signal<> quickUnlockChanged;
    cutefish::base::Signal<QuickUnlockResult> quickUnlockFinished;
    // The kept key unlocked nothing: the file has another password or key
    // file now. It is forgotten; told in place of unlockFailed.
    cutefish::base::Signal<> keptKeyOutdated;

private:
    enum class Job {
        None,
        Unlock,
        Create,
        Save,
        Reload,
        Credentials,
        Unwritten,
        // A new seed and the hardware key's answer, before a save.
        Prepare,
    };

    // A change of credentials asked for while work runs.
    struct CredentialChange
    {
        std::optional<Credentials> credentials;
        std::optional<hardware::KeySlot> hardwareKey;
        std::optional<KeyChange> keyChange;
    };

    void setState(State state);
    void setSaveState(SaveState state);
    // Sets saveFailure() for a failure, carrying the kept copy along.
    void setSaveFailure(SaveFailure failure);
    void becomeUnlocked(work::Opened& opened);
    void dropDatabase();
    void lockForKeyChange();
    void runPending();
    bool isUnlocked() const { return m_state == State::Unlocked && m_database; }

    void startUnlock(Credentials credentials);
    void unlockDone(work::UnlockResult result);
    void createDone(work::CreateResult result, State before);

    // Applies an edit made by `edit` (true when it changed something).
    template<typename Edit>
    bool edit(std::vector<model::Uuid> affected, Edit edit);
    void edited(std::vector<model::Uuid> affected);
    void scheduleSave();
    work::SaveRequest saveRequest(bool final);
    void startSave();
    void runSave(work::SaveRequest request, bool final);
    void saveDone(work::SaveOutcome outcome);
    void finalSaveDone(work::SaveOutcome& outcome, bool final);
    void startUnwritten();

    void fileChanged();
    void startReload();
    // Starts the timer for another read of a file still being written;
    // false once it has been tried often enough.
    bool retryNotReady(Timer& timer);
    void reloadDone(work::ReloadOutcome outcome);

    void startCredentials(CredentialChange change);
    void credentialsDone(work::KeyResult result);
    // A changeKey() whose keys are in use and whose save has not got
    // through yet.
    bool keyChangeUnsaved() const { return m_keyChangeDone && m_keyChangeGeneration != 0; }
    // Puts the keys from before such a change back in use.
    void revertKeyChange();
    void finishKeyChange(KeyChangeResult result);

    // How a job reaches the hardware key; a new cancel flag for each.
    work::KeyAccess keyAccess(bool mayBlock);
    bool needsNewSeed() const;
    void startPrepare();
    // Keys from the job that just ended: unverified if a hardware key came
    // or went while it ran.
    void distrustAfterDeviceChange(work::Keys& keys) const;
    void prepareDone(work::PreparedKeys prepared);
    void setWaitingForTouch(bool waiting);
    void setKeyWait(KeyWait wait);
    // At once when a key comes or goes, before the settling delay.
    void distrustHardwareKeys();
    void devicesChanged();
    void restartIdleTimer();
    // After the machine slept: what came due meanwhile happens now.
    void resumed();
    void watchFile();

    // At a lock, while the database's key is still there.
    void keepForQuickUnlock();
    // After an unlock: with the password, from now on a lock may keep it.
    void quickUnlockUnlocked();
    // The store's secret and the right to keep one, until the next unlock
    // with the password.
    void forgetQuickUnlock();
    // The store's secret only.
    void forgetKeptKey();
    bool quickUnlockExpired() const;
    // Asks the system's rules whether anyone would be asked, and keeps
    // the answer; `then` follows on the loop.
    void checkAuthorizationPolicy(std::function<void()> then = {});
    void restartQuickUnlockTimer();
    void quickUnlockResumed();
    void authorized(Authorization answer);

    SessionEnvironment m_environment;
    State m_state = State::NoDatabase;
    std::string m_path;

    std::unique_ptr<model::Database> m_database;
    std::optional<work::Keys> m_key;
    // The keys of the file on disk while new credentials are not saved yet.
    std::optional<work::Keys> m_previousKey;
    // With a hardware key: the same credentials with a seed never written,
    // for the next save.
    std::optional<work::Keys> m_prepared;
    // m_key's seed has not been written yet (new credentials).
    bool m_keyFresh = false;
    // Hardware keys that came or went, and their count when the running
    // job started: keys it returns are not verified if any did meanwhile.
    uint64_t m_devicesGeneration = 0;
    uint64_t m_jobDevicesGeneration = 0;
    // The file as last read or written, merged into m_database; nullopt
    // when it is missing and the next save creates it.
    std::optional<vault::FileIdentity> m_identity;

    // Edits made, and the last of them on disk.
    uint64_t m_editGeneration = 0;
    uint64_t m_savedGeneration = 0;
    // Credential changes made, and the last of them on disk.
    uint64_t m_keyGeneration = 0;

    cutefish::base::Job m_job;
    Job m_jobKind = Job::None;
    // Reading unmerged copies, beside the other jobs: it changes nothing
    // until it is back on the loop.
    cutefish::base::Job m_copiesJob;
    // Reading the copy mergeCopy() was given.
    cutefish::base::Job m_copyJob;
    // Reading another database for an import, and writing a copy.
    cutefish::base::Job m_readJob;
    cutefish::base::Job m_saveCopyJob;
    // Of the save running.
    uint64_t m_runningGeneration = 0;
    uint64_t m_runningKeyGeneration = 0;
    bool m_runningFinal = false;
    bool m_runningCopyOnly = false;

    bool m_saveWanted = false;
    bool m_reloadWanted = false;
    // Reads in a row that met a file still being written; each waits twice
    // as long as the one before.
    int m_notReadyAttempts = 0;
    std::optional<Credentials> m_deferredUnlock;
    std::optional<CredentialChange> m_deferredCredentials;
    std::optional<UnlockError> m_credentialFailure;
    // Of changeKey(): where its outcome goes, the key generation it made
    // (0 until its keys are derived), and the time it replaced.
    std::function<void(const KeyChangeResult&)> m_keyChangeDone;
    uint64_t m_keyChangeGeneration = 0;
    // A lock came while the change's save was writing: the outcome waits
    // for the lock's last save, under the key from before.
    bool m_keyChangeAwaitsFinalSave = false;
    model::Time m_masterKeyChangedBefore = 0;
    // Locked while a save ran: the edits that save did not hold, written
    // when it is done.
    std::unique_ptr<work::SaveRequest> m_finalSave;
    uint64_t m_finalSaveGeneration = 0;
    uint64_t m_finalSaveKeyGeneration = 0;
    // Encrypted bytes of a last save that could not be written anywhere.
    std::string m_unwritten;
    std::string m_unwrittenPath;
    std::function<void()> m_shutdownDone;

    SaveState m_saveState = SaveState::Idle;
    SaveFailure m_saveFailure;
    std::string m_keptCopy;

    int m_autoLockMinutes = 5;
    bool m_lockOnSystemEvents = true;

    std::unique_ptr<Timer> m_saveTimer;
    std::unique_ptr<Timer> m_reloadTimer;
    std::unique_ptr<Timer> m_idleTimer;
    // When the idle timer locks, on the elapsed clock; nullopt while it
    // does not run.
    std::optional<std::chrono::milliseconds> m_idleDeadline;
    std::unique_ptr<Timer> m_deviceTimer;
    std::unique_ptr<Watch> m_watch;
    std::unique_ptr<Watch> m_folderWatch;
    FileOptions m_fileOptions;
    bool m_toldReplacementRefused = false;
    // A copy was refused for its key derivation since the last unlock by
    // hand; the next one lifts the copies' relative limit until the lock.
    bool m_heavierCopyRefused = false;
    work::CopyLimit m_copyLimit = work::CopyLimit::Relative;
    std::unique_ptr<Watch> m_deviceWatch;
    cutefish::base::Job m_listJob;
    // Of the job that may talk to the hardware key.
    hardware::CancelFlag m_cancel;
    uint64_t m_accessGeneration = 0;
    bool m_waitingForTouch = false;
    KeyWait m_keyWait = KeyWait::None;
    bool m_quickUnlockEnabled = false;
    QuickUnlockLifetime m_quickUnlockLifetime = std::chrono::hours(24);
    // On the elapsed clock; nullopt: no lock may keep the key.
    std::optional<std::chrono::milliseconds> m_passwordUnlockedAt;
    // The hardware key of the database whose key is kept.
    std::optional<hardware::KeySlot> m_keptHardwareKey;
    // The unlock running uses the kept key.
    bool m_quickUnlocking = false;
    // See quickUnlockAsksNobody().
    bool m_asksNobody = false;
    // quickUnlock() checks the rules before it asks; each attempt counted,
    // so that a withdrawn one's check is ignored.
    bool m_checkingBeforeAsking = false;
    uint64_t m_quickUnlockAttempt = 0;
    std::unique_ptr<Timer> m_quickUnlockTimer;
    std::shared_ptr<char> m_alive = std::make_shared<char>();
    cutefish::base::Subscription m_screenLocked;
    cutefish::base::Subscription m_aboutToSleep;
    cutefish::base::Subscription m_resumed;
};

} // namespace passwords::app
