// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"
#include "app/session_work.h"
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
    // For a new database and for new credentials; a test passes cheap ones.
    std::function<kdbx::KdfParameters()> newKdfParameters = &kdbx::KdfParameters::createDefault;
    // How long edits are gathered before a save starts.
    std::chrono::milliseconds saveDelay{500};
    // How long file notifications are gathered before the file is read.
    std::chrono::milliseconds reloadDelay{300};
    // Where each save keeps the previous version of the file (see
    // vault::SaveOptions::backupDirectory); empty: beside it. Conflict
    // copies always go beside the file, where the user finds them.
    std::string backupDirectory;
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

struct SaveFailure
{
    vault::StorageError error = vault::StorageError::None;
    // For a log, in English.
    std::string detail;
};

struct CreateFailure
{
    // The key file could not be read; otherwise writing failed.
    bool keyFileUnreadable = false;
    vault::StorageError error = vault::StorageError::None;
    std::string detail;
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
    // Lock on the system events' screenLocked and aboutToSleep.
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

    // New credentials with a new KDF seed, derived on the pool, then saved;
    // credentialsChanged tells the outcome. False when not unlocked.
    bool changeCredentials(Credentials credentials);

    // Reads the files with the keys in use (or those of the file before new
    // credentials were saved) off the loop, and merges each that opens into
    // the database, which a save follows when that changed it. `done` gets
    // the paths merged and those that would not open, and is not called
    // when the session locks first. False when not unlocked or already
    // reading copies.
    bool mergeCopies(std::vector<std::string> paths,
                     std::function<void(std::vector<std::string> merged, std::vector<std::string> unreadable)> done);
    // Edits, or merged content, not written to the file yet.
    bool hasUnsavedEdits() const { return m_editGeneration > m_savedGeneration; }
    // Where saves keep the file's previous versions; empty: beside it.
    const std::string& backupDirectory() const { return m_environment.backupDirectory; }

    SaveState saveState() const { return m_saveState; }
    const SaveFailure& saveFailure() const { return m_saveFailure; }
    // After a failure: tries the save again now. When a last save at lock
    // could not write anywhere, tries its conflict copy again.
    void retrySave();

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

private:
    enum class Job {
        None,
        Unlock,
        Create,
        Save,
        Reload,
        Credentials,
        Unwritten,
    };

    void setState(State state);
    void setSaveState(SaveState state);
    void becomeUnlocked(work::Opened& opened);
    void dropDatabase();
    void lockForKeyChange();
    void finishJob();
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
    work::SaveRequest saveRequest(bool final) const;
    void startSave();
    void runSave(work::SaveRequest request, bool final);
    void saveDone(work::SaveOutcome outcome);
    void finalSaveDone(work::SaveOutcome& outcome, bool final);
    void startUnwritten();

    void fileChanged();
    void startReload();
    void reloadDone(work::ReloadOutcome outcome);

    void startCredentials(Credentials credentials);
    void credentialsDone(work::KeyResult result);

    void restartIdleTimer();
    void watchFile();

    SessionEnvironment m_environment;
    State m_state = State::NoDatabase;
    std::string m_path;

    std::unique_ptr<model::Database> m_database;
    std::optional<work::Keys> m_key;
    // The keys of the file on disk while new credentials are not saved yet.
    std::optional<work::Keys> m_previousKey;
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
    // Of the save running.
    uint64_t m_runningGeneration = 0;
    uint64_t m_runningKeyGeneration = 0;
    bool m_runningFinal = false;
    bool m_runningCopyOnly = false;

    bool m_saveWanted = false;
    bool m_reloadWanted = false;
    std::optional<Credentials> m_deferredUnlock;
    std::optional<Credentials> m_deferredCredentials;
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

    int m_autoLockMinutes = 5;
    bool m_lockOnSystemEvents = true;

    std::unique_ptr<Timer> m_saveTimer;
    std::unique_ptr<Timer> m_reloadTimer;
    std::unique_ptr<Timer> m_idleTimer;
    std::unique_ptr<Watch> m_watch;
    cutefish::base::Subscription m_screenLocked;
    cutefish::base::Subscription m_aboutToSleep;
};

} // namespace passwords::app
