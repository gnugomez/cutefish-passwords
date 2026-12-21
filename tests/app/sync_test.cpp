// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/sync.h"

#include "support.h"

#include "app/preferences.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <mutex>
#include <thread>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;

namespace fs = std::filesystem;

namespace {

constexpr const char* kDownload = "transfer-tool get remote:Passwords.kdbx {file}";
constexpr const char* kUpload = "transfer-tool put {file} remote:Passwords.kdbx";

// The transfer tool, over a file in the scratch directory that stands for
// the other copy: "get" copies it to the file given, "put" copies the file
// given over it. A test can make it fail, write nothing, or wait until it
// is stopped.
class FakeTransfer final : public CommandRunner
{
public:
    explicit FakeTransfer(std::string remote) : m_remote(std::move(remote)) {}

    enum class Mode {
        Copy,
        Fail,
        TimeOut,
        WriteNothing,
        WriteEmpty,
        // Waits for the cancel flag, as a command that hangs.
        Hang,
    };

    CommandOutcome run(const std::vector<std::string>& arguments, std::chrono::milliseconds timeout,
                       const CommandCancel& cancel) override
    {
        std::unique_lock lock(m_mutex);
        calls.push_back(arguments);
        timeouts.push_back(timeout);
        const bool get = arguments.size() > 1 && arguments[1] == "get";
        const Mode mode = get ? download : upload;
        const std::string file = get ? arguments.at(3) : arguments.at(2);
        if (get)
            lastDownload = file;
        CommandOutcome outcome;
        outcome.kind = CommandOutcome::Kind::Exited;
        switch (mode) {
        case Mode::Copy: {
            std::error_code error;
            if (get)
                fs::copy_file(m_remote, file, fs::copy_options::overwrite_existing, error);
            else
                fs::copy_file(file, m_remote, fs::copy_options::overwrite_existing, error);
            outcome.exitCode = error ? 1 : 0;
            break;
        }
        case Mode::Fail:
            outcome.exitCode = 2;
            outcome.output = "transfer-tool: remote:Passwords.kdbx: not found";
            break;
        case Mode::TimeOut:
            outcome.kind = CommandOutcome::Kind::TimedOut;
            outcome.output = "connecting…";
            break;
        case Mode::WriteNothing:
            break;
        case Mode::WriteEmpty:
            writeRaw(file, "");
            break;
        case Mode::Hang:
            hanging = true;
            lock.unlock();
            while (!cancel->load())
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            lock.lock();
            sawCancel = true;
            outcome.kind = CommandOutcome::Kind::Cancelled;
            break;
        }
        return outcome;
    }

    size_t count(const std::string& verb)
    {
        std::lock_guard lock(m_mutex);
        size_t n = 0;
        for (const std::vector<std::string>& call : calls)
            n += call.size() > 1 && call[1] == verb;
        return n;
    }

    // Set before a run; read once it is over.
    Mode download = Mode::Copy;
    Mode upload = Mode::Copy;
    std::vector<std::vector<std::string>> calls;
    std::vector<std::chrono::milliseconds> timeouts;
    std::string lastDownload;
    std::atomic<bool> hanging = false;
    bool sawCancel = false;

private:
    std::mutex m_mutex;
    std::string m_remote;
};

class SyncTest : public SessionTest
{
protected:
    SyncTest()
    {
        remote = scratch.file("remote.kdbx");
        transfer = std::make_shared<FakeTransfer>(remote);
        preferences = std::make_unique<Preferences>(scratch.file("passwords.conf"));
    }

    ~SyncTest() override
    {
        syncer.reset();
        drainPool();
    }

    // The database unlocked, the other copy the same file, and the
    // commands set; automatic sync as asked.
    void setUp(bool automatic = false)
    {
        createUnlocked();
        fs::copy_file(path, remote);
        SyncSettings settings;
        settings.downloadCommand = kDownload;
        settings.uploadCommand = kUpload;
        settings.automatic = automatic;
        preferences->setSyncSettings(path, settings);
        makeSyncer();
    }

    void makeSyncer()
    {
        SyncEnvironment environment;
        environment.pool = &pool;
        environment.runner = runner ? runner : transfer;
        environment.clock = [this] { return now; };
        environment.timers = timers.factory();
        environment.directory = scratch.file("sync");
        syncer = std::make_unique<Syncer>(*session, *preferences, std::move(environment));
        m_finished = syncer->finished.connect([this](const SyncResult& result) { results.push_back(result); });
    }

    FakeTimer& unlockTimer() { return timers.at(4); }
    FakeTimer& afterSaveTimer() { return timers.at(5); }

    // Runs the loop until the sync is over, letting the session's saves
    // happen as their timer would.
    bool finishSync()
    {
        for (int i = 0; i < 20; ++i) {
            const bool waiting = runUntil(loop, [this] {
                return !syncer->isRunning() || (syncer->phase() == SyncPhase::Saving && saveTimer().isActive());
            });
            if (!waiting)
                return false;
            if (!syncer->isRunning())
                return true;
            saveTimer().fire();
        }
        return false;
    }

    // A sync that got through, so that the next one knows what this side
    // had then.
    void syncOnce()
    {
        ASSERT_TRUE(syncer->syncNow());
        ASSERT_TRUE(finishSync());
        ASSERT_FALSE(results.empty());
        ASSERT_FALSE(results.back().error);
    }

    bool addToRemote(const std::string& title)
    {
        OtherProgram other(remote, "password");
        return other.change([&](model::Database& database) {
            vault::addEntry(database, database.root.uuid, entryTitled(title), now);
        });
    }

    std::vector<std::string> remoteTitles()
    {
        const std::optional<model::Database> database = OtherProgram(remote, "password").open();
        return database ? titles(*database) : std::vector<std::string>();
    }

    std::vector<std::string> localFileTitles()
    {
        const std::optional<model::Database> database = OtherProgram(path, "password").open();
        return database ? titles(*database) : std::vector<std::string>();
    }

    bool downloadsLeft() const
    {
        std::error_code error;
        return fs::exists(scratch.file("sync"), error) && !fs::is_empty(scratch.file("sync"), error);
    }

    std::string remote;
    std::shared_ptr<FakeTransfer> transfer;
    // In place of the fake when set before makeSyncer().
    std::shared_ptr<CommandRunner> runner;
    std::unique_ptr<Preferences> preferences;
    std::unique_ptr<Syncer> syncer;
    std::vector<SyncResult> results;

private:
    cutefish::base::Subscription m_finished;
};

} // namespace

TEST_F(SyncTest, TheFirstSyncUploadsAndRecordsIt)
{
    setUp();
    EXPECT_TRUE(syncer->isSetUp());
    EXPECT_FALSE(syncer->lastSync());
    syncOnce();
    EXPECT_EQ(transfer->count("get"), 1u);
    EXPECT_EQ(transfer->count("put"), 1u);
    EXPECT_TRUE(results.back().uploaded);
    EXPECT_TRUE(results.back().manual);
    ASSERT_TRUE(syncer->lastSync());
    EXPECT_EQ(syncer->lastSync()->time, now);
    EXPECT_EQ(syncer->lastSync()->digest, fileDigest(path));
    // The command was given the download's file and the database's path.
    EXPECT_EQ(transfer->calls.at(0).at(3), transfer->lastDownload);
    EXPECT_EQ(fs::path(transfer->lastDownload).filename(), "db.kdbx");
    EXPECT_EQ(fs::path(transfer->lastDownload).parent_path().parent_path(), scratch.file("sync"));
    // The upload sends a private copy of the file, gone afterwards.
    const std::vector<std::string>& put = transfer->calls.at(1);
    ASSERT_EQ(put.size(), 4u);
    EXPECT_EQ(put.at(3), "remote:Passwords.kdbx");
    EXPECT_EQ(fs::path(put.at(2)).filename(), "db.kdbx");
    EXPECT_EQ(fs::path(put.at(2)).parent_path().parent_path(), scratch.file("sync"));
    EXPECT_FALSE(fs::exists(put.at(2)));
    EXPECT_EQ(contents(remote), contents(path));
    EXPECT_EQ(transfer->timeouts.at(0), std::chrono::seconds(30));
    EXPECT_FALSE(downloadsLeft());
    EXPECT_EQ(fs::status(scratch.file("sync")).permissions() & fs::perms::all, fs::perms::owner_all);
}

TEST_F(SyncTest, AFailedDownloadUploadsNothing)
{
    setUp();
    syncOnce();
    session->addEntry(session->database().root.uuid, entryTitled("local"));
    saveNow();
    const size_t puts = transfer->count("put");
    const std::optional<SyncRecord> before = syncer->lastSync();

    for (const FakeTransfer::Mode mode : {FakeTransfer::Mode::Fail, FakeTransfer::Mode::TimeOut,
                                          FakeTransfer::Mode::WriteNothing, FakeTransfer::Mode::WriteEmpty}) {
        transfer->download = mode;
        results.clear();
        ASSERT_TRUE(syncer->syncNow());
        ASSERT_TRUE(finishSync());
        ASSERT_EQ(results.size(), 1u);
        ASSERT_TRUE(results.back().error);
        const SyncError& error = *results.back().error;
        const bool wroteNothing = mode == FakeTransfer::Mode::WriteNothing || mode == FakeTransfer::Mode::WriteEmpty;
        EXPECT_EQ(error.kind, wroteNothing ? SyncError::Kind::NoFile : SyncError::Kind::Command);
        EXPECT_FALSE(error.upload);
        EXPECT_EQ(transfer->count("put"), puts);
        EXPECT_EQ(syncer->lastSync(), before);
        EXPECT_FALSE(downloadsLeft());
        ASSERT_TRUE(syncer->lastError());
    }
    EXPECT_EQ(syncer->lastError()->kind, SyncError::Kind::NoFile);
    transfer->download = FakeTransfer::Mode::Fail;
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    EXPECT_EQ(results.back().error->command.output, "transfer-tool: remote:Passwords.kdbx: not found");
    EXPECT_EQ(results.back().error->command.exitCode, 2);
    EXPECT_EQ(remoteTitles(), (std::vector<std::string>{"first"}));
}

TEST_F(SyncTest, WhatTheOtherCopyAddsIsMergedAndSavedButNotUploaded)
{
    setUp();
    syncOnce();
    ASSERT_TRUE(addToRemote("from elsewhere"));
    const size_t puts = transfer->count("put");
    syncOnce();
    EXPECT_TRUE(results.back().merged);
    EXPECT_FALSE(results.back().uploaded);
    EXPECT_EQ(transfer->count("put"), puts);
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "from elsewhere"}));
    EXPECT_EQ(localFileTitles(), (std::vector<std::string>{"first", "from elsewhere"}));
    EXPECT_FALSE(session->hasUnsavedEdits());
    EXPECT_EQ(syncer->lastSync()->digest, fileDigest(path));

    // Nothing new on either side: nothing moves.
    syncOnce();
    EXPECT_FALSE(results.back().merged);
    EXPECT_EQ(transfer->count("put"), puts);
}

TEST_F(SyncTest, WhatThisSideAddsIsUploaded)
{
    setUp();
    syncOnce();
    session->addEntry(session->database().root.uuid, entryTitled("from here"));
    saveNow();
    const size_t puts = transfer->count("put");
    syncOnce();
    EXPECT_FALSE(results.back().merged);
    EXPECT_TRUE(results.back().uploaded);
    EXPECT_EQ(transfer->count("put"), puts + 1);
    EXPECT_EQ(remoteTitles(), (std::vector<std::string>{"first", "from here"}));
}

TEST_F(SyncTest, WhenBothChangedBothEndWithBoth)
{
    setUp();
    syncOnce();
    ASSERT_TRUE(addToRemote("from elsewhere"));
    session->addEntry(session->database().root.uuid, entryTitled("from here"));
    saveNow();
    syncOnce();
    EXPECT_TRUE(results.back().merged);
    EXPECT_TRUE(results.back().uploaded);
    const std::vector<std::string> both{"first", "from elsewhere", "from here"};
    EXPECT_EQ(titles(session->database()), both);
    EXPECT_EQ(localFileTitles(), both);
    EXPECT_EQ(remoteTitles(), both);
}

TEST_F(SyncTest, AnEditNotSavedYetIsUploadedOnceSaved)
{
    setUp();
    syncOnce();
    // Edited, its save still to come when the sync starts.
    session->addEntry(session->database().root.uuid, entryTitled("unsaved"));
    syncOnce();
    EXPECT_TRUE(results.back().uploaded);
    EXPECT_EQ(remoteTitles(), (std::vector<std::string>{"first", "unsaved"}));
}

TEST_F(SyncTest, AnOtherCopyThatLostSomethingGetsItBack)
{
    setUp();
    session->addEntry(session->database().root.uuid, entryTitled("second"));
    saveNow();
    syncOnce();
    // Another device put an older copy back.
    OtherProgram(remote, "password").change([](model::Database& database) {
        database.root.entries.erase(database.root.entries.begin() + 1);
    });
    ASSERT_EQ(remoteTitles(), (std::vector<std::string>{"first"}));
    const size_t puts = transfer->count("put");
    syncOnce();
    EXPECT_EQ(transfer->count("put"), puts + 1);
    EXPECT_EQ(remoteTitles(), (std::vector<std::string>{"first", "second"}));
}

TEST_F(SyncTest, ACopyThatDoesNotOpenStopsTheSync)
{
    setUp();
    syncOnce();
    session->addEntry(session->database().root.uuid, entryTitled("local"));
    saveNow();
    const size_t puts = transfer->count("put");
    ASSERT_TRUE(OtherProgram(remote, "password").rekey("another password"));
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_EQ(results.back().error->kind, SyncError::Kind::Unreadable);
    EXPECT_EQ(results.back().error->unlockError, UnlockError::WrongKey);
    EXPECT_EQ(transfer->count("put"), puts);
    EXPECT_FALSE(downloadsLeft());

    writeRaw(remote, "not a database at all");
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    EXPECT_EQ(results.back().error->unlockError, UnlockError::UnsupportedFormat);
    EXPECT_EQ(transfer->count("put"), puts);
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "local"}));
}

namespace {

// Another device's copy, with an entry added and a key derivation of five
// times the memory: far heavier than the open database's.
bool rewriteHeavier(const std::string& file, const std::string& title, model::Time when)
{
    std::optional<model::Database> database = OtherProgram(file, "password").open();
    if (!database)
        return false;
    vault::addEntry(*database, database->root.uuid, entryTitled(title), when);
    kdbx::KdfParameters heavy = fastKdf();
    heavy.memoryBytes *= 5;
    const kdbx::Result<kdbx::TransformedKey> key = kdbx::deriveKey(passwordKey("password"), heavy);
    return key && bool(vault::saveDatabase(file, *database, *key.value));
}

bool contains(const std::vector<std::string>& titles, const std::string& title)
{
    return std::find(titles.begin(), titles.end(), title) != titles.end();
}

} // namespace

TEST_F(SessionTest, AFileFarHeavierIsReadAfterLockingAndUnlocking)
{
    createUnlocked();
    int refused = 0;
    const cutefish::base::Subscription told = session->heavierCopyRefused.connect([&refused] { ++refused; });
    ASSERT_TRUE(rewriteHeavier(path, "elsewhere", now));
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(refused, 1);
    EXPECT_FALSE(contains(titles(session->database()), "elsewhere"));

    // A save meets it too, and says so.
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("here")));
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_TRUE(session->saveFailure().heavierCopy);

    // Locked (the edit goes to a copy beside the file) and unlocked by
    // hand: it opens with the reader's limits.
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(conflictCopies.size(), 1u);
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_TRUE(contains(titles(session->database()), "elsewhere"));
    EXPECT_EQ(session->kdfParameters()->memoryBytes, fastKdf().memoryBytes * 5);

    // Its next change reads as any other.
    ASSERT_TRUE(rewriteHeavier(path, "again", now));
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_TRUE(contains(titles(session->database()), "again"));
    EXPECT_EQ(refused, 1);
}

TEST_F(SyncTest, ACopyFarHeavierSyncsAgainAfterLockingAndUnlocking)
{
    setUp();
    syncOnce();
    const size_t puts = transfer->count("put");
    ASSERT_TRUE(rewriteHeavier(remote, "remote", now));
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_EQ(results.back().error->kind, SyncError::Kind::Unreadable);
    EXPECT_EQ(results.back().error->unlockError, UnlockError::HeavierCopy);
    EXPECT_EQ(transfer->count("put"), puts);
    EXPECT_FALSE(contains(titles(session->database()), "remote"));

    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    EXPECT_FALSE(results.back().error);
    EXPECT_TRUE(contains(titles(session->database()), "remote"));
    EXPECT_TRUE(contains(localFileTitles(), "remote"));

    // Until the next lock only: then the open database's limits again.
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    ASSERT_TRUE(rewriteHeavier(remote, "later", now));
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_EQ(results.back().error->unlockError, UnlockError::HeavierCopy);
}

TEST_F(SyncTest, AFailedUploadRecordsNothing)
{
    setUp();
    transfer->upload = FakeTransfer::Mode::Fail;
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_TRUE(results.back().error->upload);
    EXPECT_FALSE(syncer->lastSync());
    EXPECT_TRUE(results.back().firstFailure);

    // Failing again is not the first failure; getting through ends the streak.
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    EXPECT_FALSE(results.back().firstFailure);
    transfer->upload = FakeTransfer::Mode::Copy;
    syncOnce();
    EXPECT_FALSE(syncer->lastError());
    transfer->upload = FakeTransfer::Mode::Fail;
    session->addEntry(session->database().root.uuid, entryTitled("local"));
    saveNow();
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    EXPECT_TRUE(results.back().firstFailure);
}

TEST_F(SyncTest, LockingStopsASyncAndItsCommand)
{
    setUp();
    transfer->download = FakeTransfer::Mode::Hang;
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(runUntil(loop, [this] { return transfer->hanging.load(); }));
    EXPECT_EQ(syncer->phase(), SyncPhase::Downloading);
    session->lock();
    EXPECT_FALSE(syncer->isRunning());
    EXPECT_EQ(syncer->phase(), SyncPhase::Idle);
    drainPool();
    EXPECT_TRUE(transfer->sawCancel);
    EXPECT_EQ(transfer->count("put"), 0u);
    EXPECT_TRUE(results.empty());
    EXPECT_FALSE(downloadsLeft());
    EXPECT_FALSE(syncer->syncNow());
    EXPECT_FALSE(syncer->uploadNow());
}

TEST_F(SyncTest, LockingWhileTheCopyIsMergedRemovesIt)
{
    setUp();
    // Locked once the copy is being read and merged.
    cutefish::base::Subscription locking = syncer->changed.connect([this] {
        if (syncer->phase() == SyncPhase::Merging)
            loop.post([this] { session->lock(); });
    });
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(runUntil(loop, [this] { return session->state() == State::Locked; }));
    EXPECT_FALSE(syncer->isRunning());
    drainPool();
    EXPECT_FALSE(downloadsLeft());
    EXPECT_EQ(transfer->count("put"), 0u);
}

TEST_F(SyncTest, TheFirstUploadRunsOnlyTheUploadCommand)
{
    setUp();
    fs::remove(remote);
    ASSERT_TRUE(syncer->uploadNow());
    EXPECT_TRUE(syncer->isUploadOnly());
    EXPECT_FALSE(syncer->uploadNow());
    ASSERT_TRUE(finishSync());
    EXPECT_EQ(transfer->count("get"), 0u);
    EXPECT_EQ(transfer->count("put"), 1u);
    EXPECT_TRUE(results.back().uploadOnly);
    EXPECT_TRUE(results.back().uploaded);
    EXPECT_EQ(syncer->lastSync()->digest, fileDigest(path));
    EXPECT_EQ(remoteTitles(), (std::vector<std::string>{"first"}));
}

TEST_F(SyncTest, NothingRunsWithoutBothCommands)
{
    createUnlocked();
    makeSyncer();
    EXPECT_FALSE(syncer->isSetUp());
    EXPECT_FALSE(syncer->syncNow());
    EXPECT_FALSE(syncer->uploadNow());
    SyncSettings settings;
    settings.uploadCommand = kUpload;
    // A command without the file is never run.
    settings.downloadCommand = "transfer-tool get remote:Passwords.kdbx";
    preferences->setSyncSettings(path, settings);
    EXPECT_FALSE(syncer->isSetUp());
    EXPECT_TRUE(syncer->canUpload());
    EXPECT_FALSE(syncer->syncNow());
    EXPECT_TRUE(transfer->calls.empty());
}

TEST_F(SyncTest, AutomaticSyncFollowsUnlockAndSavesButNotItsOwnSave)
{
    setUp(true);
    // Made while unlocked: as after an unlock.
    EXPECT_TRUE(unlockTimer().isActive());
    EXPECT_EQ(unlockTimer().interval(), std::chrono::seconds(2));
    ASSERT_TRUE(addToRemote("from elsewhere"));
    ASSERT_TRUE(unlockTimer().fire());
    EXPECT_TRUE(syncer->isRunning());
    ASSERT_TRUE(finishSync());
    ASSERT_EQ(results.size(), 1u);
    EXPECT_FALSE(results.back().manual);
    EXPECT_TRUE(results.back().merged);
    // The sync's own save starts nothing.
    EXPECT_FALSE(afterSaveTimer().isActive());
    EXPECT_FALSE(unlockTimer().isActive());

    // A run of edits: one sync, a few seconds after the last save.
    session->addEntry(session->database().root.uuid, entryTitled("one"));
    saveNow();
    EXPECT_TRUE(afterSaveTimer().isActive());
    EXPECT_EQ(afterSaveTimer().interval(), std::chrono::seconds(5));
    const int starts = afterSaveTimer().starts;
    session->addEntry(session->database().root.uuid, entryTitled("two"));
    saveNow();
    EXPECT_EQ(afterSaveTimer().starts, starts + 1);
    EXPECT_TRUE(results.size() == 1u && !syncer->isRunning());
    ASSERT_TRUE(afterSaveTimer().fire());
    ASSERT_TRUE(finishSync());
    ASSERT_EQ(results.size(), 2u);
    EXPECT_TRUE(results.back().uploaded);
    EXPECT_FALSE(afterSaveTimer().isActive());
    EXPECT_EQ(remoteTitles(), (std::vector<std::string>{"first", "from elsewhere", "one", "two"}));

    // Unlocking again starts one.
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_TRUE(unlockTimer().isActive());
}

TEST_F(SyncTest, NothingAutomaticWhenItIsOff)
{
    setUp(false);
    EXPECT_FALSE(unlockTimer().isActive());
    session->addEntry(session->database().root.uuid, entryTitled("one"));
    saveNow();
    EXPECT_FALSE(afterSaveTimer().isActive());
    // Turning it on syncs soon.
    SyncSettings settings = preferences->syncSettings(path);
    settings.automatic = true;
    preferences->setSyncSettings(path, settings);
    EXPECT_TRUE(unlockTimer().isActive());
}

TEST_F(SyncTest, ASyncAskedForDuringOneFollowsItOnce)
{
    setUp();
    transfer->download = FakeTransfer::Mode::Hang;
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(runUntil(loop, [this] { return transfer->hanging.load(); }));
    EXPECT_TRUE(syncer->syncNow());
    EXPECT_TRUE(syncer->syncNow());
    session->lock();
    drainPool();
    ASSERT_TRUE(waitUntilIdle());
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    // Locking dropped the follow-up with the sync.
    EXPECT_FALSE(syncer->isRunning());

    transfer->download = FakeTransfer::Mode::Copy;
    const size_t gets = transfer->count("get");
    ASSERT_TRUE(syncer->syncNow());
    EXPECT_TRUE(syncer->syncNow());
    EXPECT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    EXPECT_EQ(results.size(), 2u);
    EXPECT_EQ(transfer->count("get"), gets + 2);
}

TEST_F(SyncTest, RunsRealProgramsAsCommands)
{
    runner = systemCommandRunner();
    createUnlocked();
    fs::copy_file(path, remote);
    SyncSettings settings;
    settings.downloadCommand = "cp '" + remote + "' {file}";
    settings.uploadCommand = "cp {file} '" + remote + "'";
    preferences->setSyncSettings(path, settings);
    makeSyncer();
    syncOnce();
    ASSERT_TRUE(addToRemote("from elsewhere"));
    session->addEntry(session->database().root.uuid, entryTitled("from here"));
    saveNow();
    syncOnce();
    EXPECT_EQ(remoteTitles(), (std::vector<std::string>{"first", "from elsewhere", "from here"}));
    EXPECT_FALSE(downloadsLeft());

    // A program that fails, and one that runs past its time.
    settings.downloadCommand = "false {file}";
    preferences->setSyncSettings(path, settings);
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_EQ(results.back().error->command.kind, CommandOutcome::Kind::Exited);
    EXPECT_EQ(results.back().error->command.exitCode, 1);
    settings.downloadCommand = "sh -c 'sleep 30' {file}";
    settings.timeoutSeconds = 1;
    preferences->setSyncSettings(path, settings);
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    EXPECT_EQ(results.back().error->command.kind, CommandOutcome::Kind::TimedOut);
    EXPECT_FALSE(downloadsLeft());
}

namespace {

constexpr uint32_t kSerial = 1111;
const std::string kSecret = "0123456789abcdefghij";

hardware::SoftwareKeys::Key softwareKey(uint32_t serial)
{
    return {serial, 2, kSecret, true, false};
}

// Writes the file as another program with the hardware key does on every
// save: a new seed, and the key's answer to it.
bool changeWithKey(const std::string& path, const std::function<void(model::Database&)>& edit)
{
    const std::string file = contents(path);
    const kdbx::Result<kdbx::KdfParameters> parameters = kdbx::readKdfParameters(file);
    if (!parameters)
        return false;
    kdbx::CompositeKey key = passwordKey("password");
    key.setChallengeResponse(hardware::SoftwareKeys::respond(softwareKey(0), parameters.value->seed));
    kdbx::Result<kdbx::Opened> opened = kdbx::read(file, key);
    if (!opened)
        return false;
    edit(opened.value->database);
    const kdbx::KdfParameters fresh = fastKdf();
    kdbx::CompositeKey next = passwordKey("password");
    next.setChallengeResponse(hardware::SoftwareKeys::respond(softwareKey(0), fresh.seed));
    const kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(next, fresh);
    return derived && vault::saveDatabase(path, opened.value->database, *derived.value);
}

class HardwareSyncTest : public SyncTest
{
protected:
    HardwareSyncTest()
    {
        hardwareKeys = keys;
        session.reset();
        timers.clear();
        session = makeSession();
        keys->plug(softwareKey(kSerial));
    }

    void setUpWithKey(bool automatic = false)
    {
        path = scratch.file("db.kdbx");
        Credentials credentials(std::string("password"), {});
        credentials.hardwareKey = hardware::KeySlot{kSerial, 2};
        ASSERT_TRUE(session->createDatabase(path, "Test", std::move(credentials)));
        ASSERT_TRUE(waitForState(State::Unlocked));
        ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("first")));
        saveNow();
        fs::copy_file(path, remote);
        SyncSettings settings;
        settings.downloadCommand = kDownload;
        settings.uploadCommand = kUpload;
        settings.automatic = automatic;
        preferences->setSyncSettings(path, settings);
        makeSyncer();
    }

    std::shared_ptr<hardware::SoftwareKeys> keys = std::make_shared<hardware::SoftwareKeys>();
};

} // namespace

TEST_F(HardwareSyncTest, ACopyWaitingForTheKeyIsNotMergedNorUploaded)
{
    setUpWithKey(true);
    unlockTimer().stop();
    syncOnce();
    ASSERT_TRUE(changeWithKey(remote, [this](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled("from elsewhere"), now);
    }));
    session->addEntry(session->database().root.uuid, entryTitled("from here"));
    saveNow();
    const size_t puts = transfer->count("put");
    const std::string remoteBefore = contents(remote);

    keys->unplug(kSerial);
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_EQ(results.back().error->kind, SyncError::Kind::Unreadable);
    EXPECT_EQ(results.back().error->unlockError, UnlockError::HardwareKeyMissing);
    EXPECT_EQ(transfer->count("put"), puts);
    EXPECT_EQ(contents(remote), remoteBefore);

    // The key comes back: an automatic sync is on its way.
    keys->plug(softwareKey(kSerial));
    ASSERT_TRUE(deviceWatches.notify());
    ASSERT_TRUE(deviceTimer().fire());
    EXPECT_TRUE(unlockTimer().isActive());
    ASSERT_TRUE(unlockTimer().fire());
    ASSERT_TRUE(finishSync());
    EXPECT_FALSE(results.back().error);
    EXPECT_TRUE(results.back().uploaded);
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "from elsewhere", "from here"}));
}

TEST_F(HardwareSyncTest, ASaveWaitingForTheKeyIsNotUploadedAsSynced)
{
    setUpWithKey();
    syncOnce();
    ASSERT_TRUE(changeWithKey(remote, [this](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled("from elsewhere"), now);
    }));
    const size_t puts = transfer->count("put");
    const std::optional<SyncRecord> before = syncer->lastSync();
    const std::string localBefore = contents(path);
    ASSERT_TRUE(syncer->syncNow());
    // Merged with the key's answer; the key goes before the save.
    ASSERT_TRUE(runUntil(loop, [this] { return syncer->phase() == SyncPhase::Saving && saveTimer().isActive(); }));
    keys->unplug(kSerial);
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_EQ(results.back().error->kind, SyncError::Kind::NotSaved);
    EXPECT_EQ(results.back().error->saveFailure.keyFailure, UnlockError::HardwareKeyMissing);
    EXPECT_EQ(transfer->count("put"), puts);
    EXPECT_EQ(syncer->lastSync(), before);
    EXPECT_EQ(contents(path), localBefore);
    EXPECT_TRUE(session->hasUnsavedEdits());
}

TEST_F(SyncTest, AnotherDatabaseIsNeitherMergedNorUploaded)
{
    setUp();
    syncOnce();
    // Another database, opened with the same password.
    fs::remove(remote);
    {
        model::Database other = vault::createDatabase("Other", now);
        vault::addEntry(other, other.root.uuid, entryTitled("elsewhere"), now);
        kdbx::CompositeKey key = passwordKey("password");
        const kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(key, fastKdf());
        ASSERT_TRUE(derived);
        ASSERT_TRUE(vault::saveDatabase(remote, other, *derived.value, vault::SaveCondition::absent()));
    }
    const std::string before = contents(remote);
    session->addEntry(session->database().root.uuid, entryTitled("local"));
    saveNow();
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_EQ(results.back().error->kind, SyncError::Kind::OtherDatabase);
    EXPECT_EQ(transfer->count("put"), 1u);
    EXPECT_EQ(contents(remote), before);
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "local"}));
}

TEST_F(SyncTest, ACopyWhoseTreeCannotBeMergedIsRefused)
{
    setUp();
    syncOnce();
    ASSERT_TRUE(OtherProgram(remote, "password").change([](model::Database& database) {
        model::Entry twin = database.root.entries.at(0);
        twin.setValue(model::fields::Title, "twin");
        database.root.entries.push_back(twin);
    }));
    session->addEntry(session->database().root.uuid, entryTitled("local"));
    saveNow();
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_EQ(results.back().error->kind, SyncError::Kind::Unreadable);
    EXPECT_EQ(results.back().error->unlockError, UnlockError::Corrupted);
    EXPECT_EQ(transfer->count("put"), 1u);
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "local"}));
}

TEST_F(SyncTest, ASyncDirectoryOfAnotherKindIsRefused)
{
    createUnlocked();
    fs::copy_file(path, remote);
    SyncSettings settings;
    settings.downloadCommand = kDownload;
    settings.uploadCommand = kUpload;
    preferences->setSyncSettings(path, settings);
    // A link where the private directory goes: nothing is put through it.
    fs::create_directory(scratch.file("elsewhere"));
    fs::create_directory_symlink(scratch.file("elsewhere"), scratch.file("sync"));
    makeSyncer();
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(finishSync());
    ASSERT_TRUE(results.back().error);
    EXPECT_EQ(results.back().error->kind, SyncError::Kind::NoFolder);
    EXPECT_TRUE(fs::is_empty(scratch.file("elsewhere")));
}

TEST_F(SyncTest, AnOpenSyncDirectoryIsMadePrivate)
{
    fs::create_directory(scratch.file("sync"));
    fs::permissions(scratch.file("sync"), fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec
                                              | fs::perms::others_read | fs::perms::others_exec);
    setUp();
    syncOnce();
    EXPECT_EQ(fs::status(scratch.file("sync")).permissions() & fs::perms::all, fs::perms::owner_all);
}

TEST_F(SyncTest, ALockLetsTheUploadOfItsCopyFinish)
{
    setUp();
    syncOnce();
    session->addEntry(session->database().root.uuid, entryTitled("local"));
    saveNow();
    transfer->upload = FakeTransfer::Mode::Hang;
    ASSERT_TRUE(syncer->syncNow());
    ASSERT_TRUE(runUntil(loop, [&] { return transfer->hanging.load(); }));
    session->lock();
    EXPECT_FALSE(syncer->isRunning());
    // Not cancelled by the lock; stopping for good (quitting) does.
    EXPECT_FALSE(transfer->sawCancel);
    syncer->stop();
    drainPool();
    EXPECT_TRUE(transfer->sawCancel);
}
