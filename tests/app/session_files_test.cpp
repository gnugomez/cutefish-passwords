// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "vault/editing.h"
#include "vault/storage.h"

#include "base/event_loop.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <fcntl.h>
#include <sys/stat.h>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;
namespace fs = std::filesystem;

namespace {

std::vector<std::string> titlesIn(const std::string& file)
{
    const std::optional<model::Database> database = OtherProgram(file, "password").open();
    return database ? titles(*database) : std::vector<std::string>{"<unreadable>"};
}

// Another program's version of the file with an entry added, as bytes.
std::string changedElsewhere(const std::string& path, const std::string& title)
{
    const std::string copy = path + ".elsewhere";
    fs::copy_file(path, copy, fs::copy_options::overwrite_existing);
    OtherProgram(copy, "password").change([&title](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled(title), 1'800'000'100);
    });
    const std::string bytes = contents(copy);
    fs::remove(copy);
    return bytes;
}

ino_t inodeOf(const std::string& path)
{
    struct stat status{};
    ::stat(path.c_str(), &status);
    return status.st_ino;
}

} // namespace

TEST_F(SessionTest, AFileCutShortIsReadAgainLaterNotTakenForDamage)
{
    createUnlocked();
    const std::string whole = changedElsewhere(path, "elsewhere");
    // A sync client has written half of it so far.
    writeRaw(path, whole.substr(0, whole.size() / 2));
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(keyChanges, 0);
    ASSERT_TRUE(reloadTimer().isActive());
    EXPECT_EQ(reloadTimer().interval(), std::chrono::milliseconds(1000));

    // Still half: twice as long.
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(reloadTimer().interval(), std::chrono::milliseconds(2000));

    writeRaw(path, whole);
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_FALSE(reloadTimer().isActive());
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"elsewhere", "first"}));
}

TEST_F(SessionTest, AFileThatStaysCutShortIsLeftAfterAFewTries)
{
    createUnlocked();
    writeRaw(path, "KDBX? not yet");
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    int tries = 1;
    while (reloadTimer().fire()) {
        ASSERT_TRUE(waitUntilIdle());
        ++tries;
    }
    EXPECT_EQ(tries, 6);
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(titles(session->database()), std::vector<std::string>{"first"});
}

TEST_F(SessionTest, OurSaveMeetingAHalfWrittenDownloadWaitsForIt)
{
    createUnlocked();
    const std::string whole = changedElsewhere(path, "elsewhere");
    writeRaw(path, whole.substr(0, whole.size() - 100));
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("here")));
    saveNow();
    // Not a failure: the edits wait for the other program to finish.
    EXPECT_NE(session->saveState(), SaveState::Failed);
    EXPECT_TRUE(session->hasUnsavedEdits());
    ASSERT_TRUE(saveTimer().isActive());
    EXPECT_EQ(saveTimer().interval(), std::chrono::milliseconds(1000));
    EXPECT_EQ(contents(path), whole.substr(0, whole.size() - 100));

    writeRaw(path, whole);
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_FALSE(session->hasUnsavedEdits());
    EXPECT_EQ(titlesIn(path), (std::vector<std::string>{"elsewhere", "first", "here"}));
}

TEST_F(SessionTest, AChangeBetweenOurReadAndOurWriteIsMerged)
{
    createUnlocked();
    // Another program writes after the session last read the file and
    // before its save replaces it: the conditional save sees it and merges.
    OtherProgram(path, "password").change([](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled("elsewhere"), 1'800'000'100);
    });
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("here")));
    saveNow();
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_EQ(titlesIn(path), (std::vector<std::string>{"elsewhere", "first", "here"}));
    EXPECT_EQ(titles(session->database()), (std::vector<std::string>{"elsewhere", "first", "here"}));
}

TEST_F(SessionTest, NothingChangedMeansNothingWritten)
{
    createUnlocked();
    const std::string before = contents(path);
    struct stat first{};
    ::stat(path.c_str(), &first);
    // Notifications, a reload of the same bytes and a lock write nothing.
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_FALSE(saveTimer().isActive());
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    struct stat after{};
    ::stat(path.c_str(), &after);
    EXPECT_EQ(contents(path), before);
    EXPECT_EQ(after.st_ino, first.st_ino);
    EXPECT_EQ(after.st_mtim.tv_nsec, first.st_mtim.tv_nsec);
}

TEST_F(SessionTest, WriteDirectlyKeepsTheFileItself)
{
    createUnlocked();
    ASSERT_EQ(::chmod(path.c_str(), 0640), 0);
    const ino_t inode = inodeOf(path);
    FileOptions options;
    options.writeInPlace = true;
    options.backupsToKeep = 2;
    options.backupDirectory = scratch.file("kept");
    session->setFileOptions(options);
    int refused = 0;
    auto subscription = session->replacementRefused.connect([&refused] { ++refused; });
    for (const char* title : {"second", "third", "fourth"}) {
        ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled(title)));
        saveNow();
    }
    EXPECT_EQ(inodeOf(path), inode);
    struct stat status{};
    ::stat(path.c_str(), &status);
    EXPECT_EQ(status.st_mode & 0777, 0640u);
    const std::string backup = vault::backupPath(path, options.backupDirectory);
    EXPECT_EQ(titlesIn(backup), (std::vector<std::string>{"first", "second", "third"}));
    EXPECT_EQ(titlesIn(backup + ".1"), (std::vector<std::string>{"first", "second"}));
    EXPECT_FALSE(fs::exists(backup + ".2"));
    // Asked for: nothing to tell.
    EXPECT_EQ(refused, 0);
}

TEST_F(SessionTest, AFolderThatRefusesReplacementIsWrittenInPlaceAndToldOnce)
{
    if (::geteuid() == 0)
        GTEST_SKIP() << "Permissions do not bind the superuser";
    backupDirectory = scratch.file("backups");
    session.reset();
    timers.clear();
    session = makeSession();
    fs::create_directory(scratch.file("synced"));
    path = scratch.file("synced/db.kdbx");
    ASSERT_TRUE(session->createDatabase(path, "Test", Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    int refused = 0;
    auto subscription = session->replacementRefused.connect([&refused] { ++refused; });
    ASSERT_EQ(::chmod(scratch.file("synced").c_str(), 0500), 0);
    for (const char* title : {"first", "second"}) {
        ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled(title)));
        saveNow();
        EXPECT_EQ(session->saveState(), SaveState::Idle);
    }
    ASSERT_EQ(::chmod(scratch.file("synced").c_str(), 0700), 0);
    EXPECT_EQ(refused, 1);
    EXPECT_EQ(titlesIn(path), (std::vector<std::string>{"first", "second"}));
}

TEST_F(SessionTest, NoBackupsWhenTurnedOff)
{
    backupDirectory = scratch.file("backups");
    session.reset();
    timers.clear();
    session = makeSession();
    FileOptions options;
    options.backupsToKeep = 0;
    session->setFileOptions(options);
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    EXPECT_FALSE(fs::exists(backupDirectory) && !fs::is_empty(backupDirectory));
    EXPECT_EQ(titlesIn(path), (std::vector<std::string>{"first", "second"}));
}

TEST_F(SessionTest, UnlockTidiesWhatACrashedSaveLeft)
{
    backupDirectory = scratch.file("backups");
    session.reset();
    timers.clear();
    session = makeSession();
    createUnlocked();
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    const std::string stale = scratch.file(".~db.kdbx.00000000000000aa.tmp");
    writeRaw(stale, contents(path));
    const struct timespec times[2] = {{1000, 0}, {1000, 0}};
    ::utimensat(AT_FDCWD, stale.c_str(), times, 0);
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_FALSE(fs::exists(stale));
}

// The system's notifications, not a fake: a file replaced by a rename or
// written over in pieces is still followed.
TEST(FileWatchTest, FollowsReplacementsAndWritesInPlace)
{
    cutefish::base::EventLoop loop;
    ScratchDir scratch;
    const std::string path = scratch.file("db.kdbx");
    writeRaw(path, "one");
    int changes = 0;
    std::unique_ptr<Watch> watch = inotifyWatches()(path, [&changes] { ++changes; });
    ASSERT_NE(watch, nullptr);

    writeRaw(scratch.file(".~db.kdbx.tmp"), "two");
    fs::rename(scratch.file(".~db.kdbx.tmp"), path);
    ASSERT_TRUE(runUntil(loop, [&changes] { return changes >= 1; }));

    const int before = changes;
    {
        std::ofstream stream(path, std::ios::binary | std::ios::in | std::ios::out);
        for (int chunk = 0; chunk < 4; ++chunk) {
            stream << std::string(1024, char('a' + chunk));
            stream.flush();
        }
    }
    ASSERT_TRUE(runUntil(loop, [&] { return changes > before; }));

    // And again after the replaced file was itself replaced.
    const int later = changes;
    writeRaw(scratch.file(".~db.kdbx.tmp"), "three");
    fs::rename(scratch.file(".~db.kdbx.tmp"), path);
    ASSERT_TRUE(runUntil(loop, [&] { return changes > later; }));
}
