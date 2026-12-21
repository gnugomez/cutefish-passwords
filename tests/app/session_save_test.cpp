// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "vault/search.h"

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;

namespace {

int savesStarted(const std::vector<SaveState>& states)
{
    return int(std::count(states.begin(), states.end(), SaveState::Saving));
}

std::vector<std::string> titlesOnDisk(const std::string& path, const std::string& password = "password")
{
    const std::optional<model::Database> database = OtherProgram(path, password).open();
    return database ? titles(*database) : std::vector<std::string>{"<unreadable>"};
}

} // namespace

TEST_F(SessionTest, AnEditIsSavedAfterTheDelay)
{
    createUnlocked();
    const std::string before = contents(path);
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    EXPECT_TRUE(saveTimer().isActive());
    EXPECT_EQ(saveTimer().interval(), std::chrono::milliseconds(500));
    EXPECT_EQ(contents(path), before);

    saveStates.clear();
    ASSERT_TRUE(saveTimer().fire());
    EXPECT_EQ(session->saveState(), SaveState::Saving);
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_EQ(saveStates, (std::vector<SaveState>{SaveState::Saving, SaveState::Idle}));
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "second"}));
    EXPECT_TRUE(std::filesystem::exists(path + ".bak"));
}

TEST_F(SessionTest, ABurstOfEditsIsOneSave)
{
    createUnlocked();
    saveStates.clear();
    const model::Uuid root = session->database().root.uuid;
    for (const char* title : {"a", "b", "c"}) {
        ASSERT_TRUE(session->addEntry(root, entryTitled(title)));
        EXPECT_TRUE(saveTimer().isActive());
    }
    saveNow();
    EXPECT_EQ(savesStarted(saveStates), 1);
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"a", "b", "c", "first"}));
}

TEST_F(SessionTest, AnEditDuringASaveIsSavedNext)
{
    createUnlocked();
    const model::Uuid root = session->database().root.uuid;
    ASSERT_TRUE(session->addEntry(root, entryTitled("a")));
    ASSERT_TRUE(saveTimer().fire());
    ASSERT_TRUE(session->isBusy());
    ASSERT_TRUE(session->addEntry(root, entryTitled("b")));
    // The timer runs out while the first save is writing: never two at once.
    ASSERT_TRUE(saveTimer().fire());
    ASSERT_TRUE(runUntil(loop, [this] { return !session->isBusy() && savesStarted(saveStates) >= 3; }));
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"a", "b", "first"}));
}

TEST_F(SessionTest, AFailedSaveKeepsTheEditsAndRetries)
{
    if (::geteuid() == 0)
        GTEST_SKIP() << "Permissions do not bind the superuser";
    createUnlocked();
    // Neither a new file nor a write over this one is allowed.
    ASSERT_EQ(::chmod(path.c_str(), 0400), 0);
    ASSERT_EQ(::chmod(scratch.path().c_str(), 0500), 0);
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_EQ(session->saveFailure().error, vault::StorageError::PermissionDenied);
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(titlesOnDisk(path), std::vector<std::string>{"first"});

    // The next edit tries again, and fails again.
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("third")));
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Failed);

    ASSERT_EQ(::chmod(scratch.path().c_str(), 0700), 0);
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    session->retrySave();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "second", "third"}));
}

TEST_F(SessionTest, ACopyKeptByAFailedWriteInPlaceStaysNamedUntilASaveSucceeds)
{
    // Writes in place that stop halfway, the restore's too, while set.
    auto failing = std::make_shared<std::atomic<bool>>(false);
    writeOver = [failing](const std::string& target, std::string_view bytes) {
        std::ofstream stream(target, std::ios::binary | std::ios::trunc);
        stream << (*failing ? bytes.substr(0, bytes.size() / 2) : bytes);
        stream.flush();
        return !*failing && bool(stream);
    };
    session.reset();
    timers.clear();
    session = makeSession();
    session->setFileOptions(FileOptions{true, 1, {}});
    createUnlocked();
    const std::string before = contents(path);
    *failing = true;
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    ASSERT_EQ(session->saveFailure().error, vault::StorageError::NotRestored);
    const std::string kept = session->saveFailure().keptCopy;
    ASSERT_FALSE(kept.empty());
    EXPECT_EQ(contents(kept), before);
    EXPECT_EQ(session->keptCopy(), kept);

    // The next failure has another cause (the damaged file does not read,
    // tried again a few times as one another program is still writing),
    // and still names the copy.
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("third")));
    saveNow();
    while (session->saveState() == SaveState::Saving && saveTimer().isActive()) {
        EXPECT_EQ(session->keptCopy(), kept);
        saveNow();
    }
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_NE(session->saveFailure().error, vault::StorageError::NotRestored);
    EXPECT_EQ(session->saveFailure().keptCopy, kept);
    EXPECT_EQ(session->keptCopy(), kept);

    // Dismissed, it is no longer named; a new one is.
    session->dismissKeptCopy();
    EXPECT_TRUE(session->keptCopy().empty());
    EXPECT_TRUE(session->saveFailure().keptCopy.empty());
    session->retrySave();
    ASSERT_TRUE(waitUntilIdle());
    while (session->saveState() == SaveState::Saving && saveTimer().isActive())
        saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_TRUE(session->saveFailure().keptCopy.empty());

    // The user puts the copy back: the save goes through, and forgets it.
    std::filesystem::copy_file(kept, path, std::filesystem::copy_options::overwrite_existing);
    *failing = false;
    session->retrySave();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_TRUE(session->keptCopy().empty());
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "second", "third"}));
}

TEST_F(SessionTest, AnExternalChangeIsMergedIn)
{
    createUnlocked();
    OtherProgram other(path, "password");
    ASSERT_TRUE(other.change([this](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled("from elsewhere"), now + 5);
    }));
    changes.clear();
    ASSERT_TRUE(watches.notify());
    EXPECT_TRUE(reloadTimer().isActive());
    EXPECT_EQ(reloadTimer().interval(), std::chrono::milliseconds(300));
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());

    ASSERT_EQ(changes.size(), 1u);
    EXPECT_EQ(changes[0].source, DatabaseChange::Source::Reload);
    EXPECT_TRUE(changes[0].affected.empty());
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "from elsewhere"}));
    // The file has everything already.
    EXPECT_FALSE(saveTimer().isActive());
}

TEST_F(SessionTest, AnExternalChangeWithANewKdfSeedIsMergedIn)
{
    createUnlocked();
    ASSERT_TRUE(OtherProgram(path, "password").change(
        [this](model::Database& database) {
            vault::addEntry(database, database.root.uuid, entryTitled("reseeded"), now + 5);
        },
        true));
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(keyChanges, 0);
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "reseeded"}));

    // A save that meets another reseeded change merges it the same way.
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("local")));
    ASSERT_TRUE(OtherProgram(path, "password").change(
        [this](model::Database& database) {
            vault::addEntry(database, database.root.uuid, entryTitled("reseeded again"), now + 6);
        },
        true));
    saveNow();
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "local", "reseeded", "reseeded again"}));
}

TEST_F(SessionTest, ALocalEditAndAnExternalChangeBothSurvive)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("local")));
    OtherProgram other(path, "password");
    ASSERT_TRUE(other.change([this](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled("remote"), now + 5);
    }));
    changes.clear();
    // The save meets the change before the watcher's notification does.
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "local", "remote"}));
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "local", "remote"}));
    ASSERT_EQ(changes.size(), 1u);
    EXPECT_EQ(changes[0].source, DatabaseChange::Source::Merge);
}

TEST_F(SessionTest, AConflictingEditOfOneEntryKeepsTheLoserInHistory)
{
    createUnlocked();
    const model::Uuid uuid = session->search("first").front()->uuid;
    OtherProgram other(path, "password");
    ASSERT_TRUE(other.change([this, uuid](model::Database& database) {
        model::Entry edited = *vault::findEntry(database, uuid).item;
        edited.setValue(model::fields::UserName, "remote");
        vault::updateEntry(database, uuid, edited, now + 10);
    }));
    model::Entry edited = *session->findEntry(uuid);
    edited.setValue(model::fields::UserName, "local");
    now += 5;
    ASSERT_TRUE(session->updateEntry(uuid, edited));
    saveNow();

    const model::Entry* merged = session->findEntry(uuid);
    ASSERT_TRUE(merged);
    EXPECT_EQ(merged->value(model::fields::UserName), "remote");
    EXPECT_TRUE(std::any_of(merged->history.begin(), merged->history.end(), [](const model::Entry& item) {
        return item.value(model::fields::UserName) == "local";
    }));
    const std::optional<model::Database> disk = other.open();
    ASSERT_TRUE(disk);
    EXPECT_EQ(vault::findEntry(*disk, uuid).item->value(model::fields::UserName), "remote");
}

TEST_F(SessionTest, NotificationsOfOwnSavesAreIgnored)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    changes.clear();
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_TRUE(changes.empty());
    EXPECT_FALSE(saveTimer().isActive());

    // Rewritten with the same bytes, as a sync tool may do: still nothing.
    const std::string bytes = contents(path);
    std::filesystem::remove(path);
    writeRaw(path, bytes);
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_TRUE(changes.empty());

    // And the next save still finds the file it expects.
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("third")));
    saveNow();
    EXPECT_TRUE(changes.size() == 1 && changes[0].source == DatabaseChange::Source::Edit);
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "second", "third"}));
}

TEST_F(SessionTest, AKeyChangedElsewhereLocks)
{
    createUnlocked();
    ASSERT_TRUE(OtherProgram(path, "password").rekey("changed"));
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_EQ(keyChanges, 1);
    EXPECT_TRUE(conflictCopies.empty());

    ASSERT_TRUE(session->unlock(Credentials(std::string("changed"), {})));
    EXPECT_TRUE(waitForState(State::Unlocked));
}

TEST_F(SessionTest, AKeyChangedElsewhereKeepsUnsavedEditsInACopy)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("unsaved")));
    ASSERT_TRUE(OtherProgram(path, "password").rekey("changed"));
    saveNow();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_EQ(keyChanges, 1);
    ASSERT_EQ(conflictCopies.size(), 1u);
    EXPECT_EQ(titlesOnDisk(conflictCopies[0]), (std::vector<std::string>{"first", "unsaved"}));
    EXPECT_EQ(titlesOnDisk(path, "changed"), std::vector<std::string>{"first"});
}

TEST_F(SessionTest, AFileDeletedWhileUnlockedIsWrittenAgain)
{
    createUnlocked();
    std::filesystem::remove(path);
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(titles(session->database()), std::vector<std::string>{"first"});

    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "second"}));
}

TEST_F(SessionTest, ALockWithAPendingSaveWritesIt)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("pending")));
    EXPECT_TRUE(saveTimer().isActive());
    session->lock();
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_FALSE(saveTimer().isActive());
    EXPECT_TRUE(session->database().root.entries.empty());
    EXPECT_TRUE(session->isBusy());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "pending"}));
}

TEST_F(SessionTest, ALockDuringASaveWritesTheEditsAfterIt)
{
    createUnlocked();
    const model::Uuid root = session->database().root.uuid;
    ASSERT_TRUE(session->addEntry(root, entryTitled("in flight")));
    ASSERT_TRUE(saveTimer().fire());
    ASSERT_TRUE(session->addEntry(root, entryTitled("after")));
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"after", "first", "in flight"}));
}

TEST_F(SessionTest, ALockDuringASaveWithNothingNewWritesOnce)
{
    createUnlocked();
    const std::string first = contents(path);
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("in flight")));
    ASSERT_TRUE(saveTimer().fire());
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "in flight"}));
    // The backup is still the version before, not a second copy of this one.
    EXPECT_EQ(contents(path + ".bak"), first);
}

TEST_F(SessionTest, ALockWithAnExternalChangeMergesInTheLastSave)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("local")));
    ASSERT_TRUE(OtherProgram(path, "password").change([this](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled("remote"), now + 5);
    }));
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "local", "remote"}));
}

TEST_F(SessionTest, ALastSaveTheFileRefusesGoesToACopy)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("pending")));
    // The file is replaced by something that cannot be read as a database,
    // so the last save can neither merge with it nor overwrite it.
    writeRaw(path, "not a database any more");
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    ASSERT_EQ(conflictCopies.size(), 1u);
    EXPECT_EQ(titlesOnDisk(conflictCopies[0]), (std::vector<std::string>{"first", "pending"}));
    EXPECT_EQ(contents(path), "not a database any more");
}

TEST_F(SessionTest, ALastSaveThatCannotWriteAnywhereIsRetried)
{
    if (::geteuid() == 0)
        GTEST_SKIP() << "Permissions do not bind the superuser";
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("pending")));
    ASSERT_EQ(::chmod(scratch.path().c_str(), 0500), 0);
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_TRUE(conflictCopies.empty());

    ASSERT_EQ(::chmod(scratch.path().c_str(), 0700), 0);
    session->retrySave();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    ASSERT_EQ(conflictCopies.size(), 1u);
    EXPECT_EQ(titlesOnDisk(conflictCopies[0]), (std::vector<std::string>{"first", "pending"}));
}

TEST_F(SessionTest, UnlockingRightAfterALockReadsTheLastSave)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("pending")));
    session->lock();
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"first", "pending"}));
}

TEST_F(SessionTest, ShutdownWaitsForTheLastSave)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("pending")));
    bool done = false;
    session->shutdown([&done] { done = true; });
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_FALSE(done);
    ASSERT_TRUE(runUntil(loop, [&done] { return done; }));
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "pending"}));

    bool again = false;
    session->shutdown([&again] { again = true; });
    EXPECT_TRUE(again);
}

TEST_F(SessionTest, ASymbolicLinkIsWrittenThrough)
{
    std::filesystem::create_directory(scratch.file("real"));
    createUnlocked("real/db.kdbx");
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    const std::string link = scratch.file("link.kdbx");
    std::filesystem::create_symlink("real/db.kdbx", link);

    session->setDatabasePath(link);
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_EQ(watches.paths.back(), std::filesystem::canonical(scratch.file("real/db.kdbx")).string());
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("through")));
    saveNow();
    EXPECT_TRUE(std::filesystem::is_symlink(std::filesystem::symlink_status(link)));
    EXPECT_EQ(titlesOnDisk(scratch.file("real/db.kdbx")), (std::vector<std::string>{"first", "through"}));
}

TEST_F(SessionTest, DestroyingTheSessionStillHandsOverTheEdits)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("pending")));
    session.reset();
    drainPool();
    EXPECT_EQ(titlesOnDisk(path), (std::vector<std::string>{"first", "pending"}));
}
