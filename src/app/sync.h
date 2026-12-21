// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/commands.h"
#include "app/environment.h"
#include "app/preferences.h"
#include "app/session.h"

#include "base/signal.h"
#include "base/thread_pool.h"

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace passwords::app {

class DownloadFolder;

struct SyncEnvironment
{
    // Where the commands run and files are hashed.
    cutefish::base::ThreadPool* pool = nullptr;
    std::shared_ptr<CommandRunner> runner;
    Clock clock = systemClock();
    TimerFactory timers = loopTimers();
    // Private to the user, made if need be: each download, and each copy of
    // the database an upload sends, goes into a new folder of its own in
    // it, removed with what is in it afterwards. A sync refuses a directory
    // of another user's, or one it cannot make private (NoFolder).
    std::string directory;
    // With automatic sync on: how long after an unlock a sync starts, and
    // how long after the last of a run of saves.
    std::chrono::milliseconds afterUnlock{2000};
    std::chrono::milliseconds afterSave{5000};
};

enum class SyncPhase {
    Idle,
    Downloading,
    Merging,
    // Waiting for the merged database, or edits, to be saved.
    Saving,
    Uploading,
};

struct SyncError
{
    enum class Kind {
        // The commands it needs are not set, or not valid.
        NotSetUp,
        // A command failed; `command` says how.
        Command,
        // The download command succeeded but left no file, or an empty one.
        NoFile,
        // The downloaded copy did not open with the database's keys, or its
        // hardware key did not answer; `unlockError` says which.
        Unreadable,
        // The database could not be saved; `saveFailure` says why.
        NotSaved,
        // No folder could be made for the download.
        NoFolder,
        // The downloaded copy opens but is another database: its root group
        // is not this one's. Nothing was merged or uploaded.
        OtherDatabase,
    };

    Kind kind = Kind::NotSetUp;
    // Command: the download's or the upload's.
    bool upload = false;
    CommandOutcome command;
    std::optional<UnlockError> unlockError;
    SaveFailure saveFailure;
};

struct SyncResult
{
    bool manual = false;
    bool uploadOnly = false;
    std::optional<SyncError> error;
    // The other copy brought something the database lacked.
    bool merged = false;
    bool uploaded = false;
    // A failure after a run that got through: the first of a streak.
    bool firstFailure = false;
};

// Keeps the open database and its other copy in step through the two
// commands the user set for it, with no shell, while it is unlocked.
//
// A sync downloads the other copy into a private folder, merges it into
// the database (Session::mergeCopy) and waits for the save that follows.
// A copy that is another database (another root group) is refused. It
// uploads a private copy of the database file, taken once the save is
// done, and only when this side has something the
// other copy lacks: the file changed since the last sync that got through
// (by its SHA-256, kept in the preferences; always on the first sync), the
// merge found the copy lacking something, or an edit came after the merge.
// Nothing is uploaded when the download, the merge or the save fails.
//
// With automatic sync on, a sync starts `afterUnlock` after an unlock, and
// `afterSave` after the last of a run of saves that no sync made; a sync
// asked for while one runs makes one more follow it. Locking stops a sync
// at once: a download is terminated and removed; an upload, which sends
// its own copy, runs to its end unless stop() is called.
class Syncer
{
public:
    Syncer(Session& session, Preferences& preferences, SyncEnvironment environment);
    ~Syncer();

    Syncer(const Syncer&) = delete;
    Syncer& operator=(const Syncer&) = delete;

    // Of the session's database.
    SyncSettings settings() const;
    std::optional<SyncRecord> lastSync() const;
    // Both commands are set and valid.
    bool isSetUp() const;
    // The upload command is set and valid.
    bool canUpload() const;

    // Starts a sync now, or after the one running. False when the database
    // is locked or the commands are not set up.
    bool syncNow();
    // Runs only the upload command, for a first sync when there is no other
    // copy yet. False when locked, the upload command is not set up, or a
    // sync is running.
    bool uploadNow();
    // Stops a sync running, as locking does, and for good: for quitting.
    void stop();

    bool isRunning() const { return m_run != nullptr; }
    SyncPhase phase() const { return m_phase; }
    bool isUploadOnly() const;
    // Of the last sync of the session's database, cleared by one that got
    // through.
    std::optional<SyncError> lastError() const;

    // The phase, the last error or the last sync changed.
    cutefish::base::Signal<> changed;
    cutefish::base::Signal<const SyncResult&> finished;

private:
    struct Run;

    bool unlocked() const;
    void start(bool manual, bool uploadOnly);
    void automaticTrigger();
    void requestFollowUp(bool manual);
    void setPhase(SyncPhase phase);
    void download();
    void merge();
    void waitForSave();
    void checkSaved();
    void decide();
    void upload();
    void record(const std::string& digest);
    void finish(std::optional<SyncError> error);
    // A sync running stops, with nothing told but the change of phase.
    void abandon();
    void stateChanged(State state);
    void saveStateChanged(SaveState state);

    Session& m_session;
    Preferences& m_preferences;
    SyncEnvironment m_environment;
    std::unique_ptr<Run> m_run;
    // Of an upload a lock left running.
    CommandCancel m_uploadCancel;
    SyncPhase m_phase = SyncPhase::Idle;
    cutefish::base::Job m_job;
    bool m_followUp = false;
    bool m_followUpManual = false;
    std::optional<SyncError> m_lastError;
    std::string m_errorPath;
    int m_failures = 0;
    SaveState m_saveState = SaveState::Idle;
    bool m_automatic = false;
    bool m_stopped = false;
    std::unique_ptr<Timer> m_unlockTimer;
    std::unique_ptr<Timer> m_saveTimer;
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

// The SHA-256 of the file, in lowercase hexadecimal; empty when it cannot
// be read.
std::string fileDigest(const std::string& path);

} // namespace passwords::app
