// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "vault/totp.h"

#include <filesystem>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;

namespace {

Credentials password(const std::string& text)
{
    return Credentials(text, {});
}

} // namespace

TEST_F(SessionTest, APathGivesLockedOnlyWhenTheFileExists)
{
    EXPECT_EQ(session->state(), State::NoDatabase);
    EXPECT_FALSE(session->setDatabasePath(""));
    EXPECT_EQ(session->state(), State::NoDatabase);
    EXPECT_FALSE(session->setDatabasePath(path));
    EXPECT_EQ(session->state(), State::NoDatabase);

    writeRaw(path, "anything");
    EXPECT_TRUE(session->setDatabasePath(path));
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_EQ(session->fileName(), "db.kdbx");
    EXPECT_EQ(session->databasePath(), path);
    EXPECT_EQ(states, std::vector<State>{State::Locked});
}

TEST_F(SessionTest, CreatingWritesTheFileAndUnlocks)
{
    ASSERT_TRUE(session->createDatabase(path, "Mine", password("password")));
    EXPECT_EQ(session->state(), State::Unlocking);
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_EQ(session->database().meta.databaseName, "Mine");
    EXPECT_EQ(watches.paths.back(), std::filesystem::weakly_canonical(path).string());

    const std::optional<model::Database> onDisk = OtherProgram(path, "password").open();
    ASSERT_TRUE(onDisk);
    EXPECT_EQ(onDisk->meta.databaseName, "Mine");
    EXPECT_EQ(states, (std::vector<State>{State::Unlocking, State::Unlocked}));
}

TEST_F(SessionTest, CreatingRefusesAnExistingFile)
{
    writeRaw(path, "precious");
    EXPECT_FALSE(session->createDatabase(path, "Mine", password("password")));
    EXPECT_EQ(contents(path), "precious");
    EXPECT_TRUE(states.empty());
}

TEST_F(SessionTest, CreatingWithAMissingKeyFileFails)
{
    ASSERT_TRUE(session->createDatabase(path, "Mine", Credentials(std::string("pw"), scratch.file("none.key"))));
    ASSERT_TRUE(waitForState(State::NoDatabase));
    ASSERT_EQ(createFailures.size(), 1u);
    EXPECT_TRUE(createFailures[0].keyFileUnreadable);
    EXPECT_FALSE(std::filesystem::exists(path));
}

TEST_F(SessionTest, CreatingInAMissingDirectoryFails)
{
    ASSERT_TRUE(session->createDatabase(scratch.file("none/db.kdbx"), "Mine", password("pw")));
    ASSERT_TRUE(waitForState(State::NoDatabase));
    ASSERT_EQ(createFailures.size(), 1u);
    EXPECT_FALSE(createFailures[0].keyFileUnreadable);
    EXPECT_EQ(createFailures[0].error, vault::StorageError::NotFound);
}

TEST_F(SessionTest, UnlockingOpensTheDatabase)
{
    createUnlocked();
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_TRUE(session->database().root.entries.empty());
    EXPECT_FALSE(watches.isWatching());

    ASSERT_TRUE(session->unlock(password("password")));
    EXPECT_EQ(session->state(), State::Unlocking);
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_EQ(titles(session->database()), std::vector<std::string>{"first"});
    EXPECT_TRUE(watches.isWatching());
}

TEST_F(SessionTest, AWrongPasswordGoesBackToLocked)
{
    createUnlocked();
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    ASSERT_TRUE(session->unlock(password("wrong")));
    ASSERT_TRUE(waitForState(State::Locked));
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::WrongKey});
}

TEST_F(SessionTest, AFileGoneBeforeUnlockingIsUnreadable)
{
    writeRaw(path, "x");
    session->setDatabasePath(path);
    std::filesystem::remove(path);
    ASSERT_TRUE(session->unlock(password("password")));
    drainPool();
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::UnreadableFile});
}

TEST_F(SessionTest, AMissingKeyFileIsUnreadable)
{
    createUnlocked();
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), scratch.file("none.key"))));
    drainPool();
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::UnreadableKeyFile});
}

TEST_F(SessionTest, AnotherFormatIsUnsupported)
{
    writeRaw(path, std::string(200, 'x'));
    session->setDatabasePath(path);
    ASSERT_TRUE(session->unlock(password("password")));
    drainPool();
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::UnsupportedFormat});
}

TEST_F(SessionTest, AnOlderFormatVersionIsToldApart)
{
    // The signatures of the format, then version 3.1.
    std::string bytes = {char(0x03), char(0xD9), char(0xA2), char(0x9A), char(0x67), char(0xFB), char(0x4B), char(0xB5),
                         char(0x01), char(0x00), char(0x03), char(0x00)};
    bytes += std::string(200, '\0');
    writeRaw(path, bytes);
    session->setDatabasePath(path);
    ASSERT_TRUE(session->unlock(password("password")));
    drainPool();
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::OlderVersion});
}

TEST_F(SessionTest, ADamagedPayloadIsCorrupted)
{
    createUnlocked();
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    std::string bytes = contents(path);
    bytes[bytes.size() - 40] ^= 0x55;
    writeRaw(path, bytes);
    ASSERT_TRUE(session->unlock(password("password")));
    drainPool();
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::Corrupted});
}

TEST_F(SessionTest, AKeyFileAndPasswordUnlockTogether)
{
    const std::string keyFile = scratch.file("my.key");
    writeRaw(keyFile, "any bytes at all make a key file");
    ASSERT_TRUE(session->createDatabase(path, "Mine", Credentials(std::string("pw"), keyFile)));
    ASSERT_TRUE(waitForState(State::Unlocked));
    session->lock();

    ASSERT_TRUE(session->unlock(password("pw")));
    ASSERT_TRUE(waitForState(State::Locked));
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::WrongKey});
    ASSERT_TRUE(session->unlock(Credentials(std::string("pw"), keyFile)));
    EXPECT_TRUE(waitForState(State::Unlocked));
}

TEST_F(SessionTest, ASecondUnlockIsRefused)
{
    createUnlocked();
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_TRUE(session->unlock(password("password")));
    EXPECT_FALSE(session->unlock(password("password")));
    EXPECT_TRUE(waitForState(State::Unlocked));
    EXPECT_FALSE(session->unlock(password("password")));
}

TEST_F(SessionTest, LockingDuringUnlockDiscardsTheResult)
{
    createUnlocked();
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    states.clear();
    ASSERT_TRUE(session->unlock(password("password")));
    session->lock();
    EXPECT_EQ(session->state(), State::Locked);
    drainPool();
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_EQ(states, (std::vector<State>{State::Unlocking, State::Locked}));
    EXPECT_TRUE(session->database().root.entries.empty());
    EXPECT_TRUE(unlockErrors.empty());
}

TEST_F(SessionTest, EditsAreRefusedWhileLocked)
{
    createUnlocked();
    const model::Uuid root = session->database().root.uuid;
    session->lock();
    EXPECT_FALSE(session->addEntry(root, entryTitled("late")));
    EXPECT_FALSE(session->renameGroup(root, "x"));
    EXPECT_TRUE(session->search("").empty());
    EXPECT_EQ(session->findGroup(root), nullptr);
}

TEST_F(SessionTest, InactivityLocks)
{
    createUnlocked();
    session->setAutoLockMinutes(3);
    EXPECT_TRUE(idleTimer().isActive());
    EXPECT_EQ(idleTimer().interval(), std::chrono::minutes(3));
    const int starts = idleTimer().starts;
    session->noteActivity();
    EXPECT_EQ(idleTimer().starts, starts + 1);
    ASSERT_TRUE(idleTimer().fire());
    EXPECT_EQ(session->state(), State::Locked);
    EXPECT_FALSE(idleTimer().isActive());
}

TEST_F(SessionTest, ZeroMinutesNeverLocks)
{
    createUnlocked();
    session->setAutoLockMinutes(0);
    EXPECT_FALSE(idleTimer().isActive());
    session->noteActivity();
    EXPECT_FALSE(idleTimer().isActive());
}

TEST_F(SessionTest, TheScreenLockAndSleepLock)
{
    createUnlocked();
    systemEvents.screenLocked.emit();
    EXPECT_EQ(session->state(), State::Locked);

    ASSERT_TRUE(waitUntilIdle());
    ASSERT_TRUE(session->unlock(password("password")));
    ASSERT_TRUE(waitForState(State::Unlocked));
    systemEvents.aboutToSleep.emit();
    EXPECT_EQ(session->state(), State::Locked);
}

TEST_F(SessionTest, SystemEventsCanBeIgnored)
{
    createUnlocked();
    session->setLockOnSystemEvents(false);
    systemEvents.screenLocked.emit();
    systemEvents.aboutToSleep.emit();
    EXPECT_EQ(session->state(), State::Unlocked);
}

TEST_F(SessionTest, NewCredentialsAreSaved)
{
    createUnlocked();
    ASSERT_TRUE(session->changeCredentials(password("new password")));
    ASSERT_TRUE(runUntil(loop, [this] { return !credentialResults.empty() && !session->isBusy(); }));
    EXPECT_EQ(credentialResults, std::vector<bool>{true});
    EXPECT_EQ(session->saveState(), SaveState::Idle);

    EXPECT_FALSE(OtherProgram(path, "password").open());
    const std::optional<model::Database> reopened = OtherProgram(path, "new password").open();
    ASSERT_TRUE(reopened);
    EXPECT_EQ(titles(*reopened), std::vector<std::string>{"first"});
    EXPECT_EQ(reopened->meta.masterKeyChanged, now);

    // Saves after it go on with the new key.
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    saveNow();
    EXPECT_EQ(titles(*OtherProgram(path, "new password").open()), (std::vector<std::string>{"first", "second"}));
}

TEST_F(SessionTest, NewCredentialsWithAMissingKeyFileFail)
{
    createUnlocked();
    ASSERT_TRUE(session->changeCredentials(Credentials(std::string("x"), scratch.file("none.key"))));
    ASSERT_TRUE(runUntil(loop, [this] { return !credentialResults.empty(); }));
    EXPECT_EQ(credentialResults, std::vector<bool>{false});
    EXPECT_TRUE(OtherProgram(path, "password").open());
}

TEST_F(SessionTest, NewCredentialsSurviveALockBeforeTheirSave)
{
    createUnlocked();
    ASSERT_TRUE(session->changeCredentials(password("new password")));
    ASSERT_TRUE(runUntil(loop, [this] { return !credentialResults.empty(); }));
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_TRUE(OtherProgram(path, "new password").open());
}

TEST_F(SessionTest, ImportedEntriesKeepTheSourcesTimes)
{
    createUnlocked();
    const model::Uuid root = session->database().root.uuid;
    const std::optional<model::Uuid> uuid = session->addImportedEntry(root, entryTitled("imported"), now - 500, now - 200);
    ASSERT_TRUE(uuid);
    EXPECT_EQ(session->findEntry(*uuid)->times.creation, now - 500);
    EXPECT_EQ(session->findEntry(*uuid)->times.lastModification, now - 200);

    // A newer version from the source is dated as the source dates it,
    // with the old one in the history.
    model::Entry edited = *session->findEntry(*uuid);
    edited.setValue(model::fields::Password, "changed there", true);
    ASSERT_TRUE(session->updateImportedEntry(*uuid, edited, now - 100));
    EXPECT_EQ(session->findEntry(*uuid)->times.lastModification, now - 100);
    EXPECT_EQ(session->findEntry(*uuid)->history.size(), 1u);

    // One older than the entry's last change, or in the future, is dated now.
    edited.setValue(model::fields::Password, "again", true);
    ASSERT_TRUE(session->updateImportedEntry(*uuid, edited, now - 300));
    EXPECT_EQ(session->findEntry(*uuid)->times.lastModification, now);

    // Ordinary edits are dated now, or a second after the last change
    // when that was in the same second.
    edited = *session->findEntry(*uuid);
    edited.setValue(model::fields::Notes, "mine");
    ASSERT_TRUE(session->updateEntry(*uuid, edited));
    EXPECT_EQ(session->findEntry(*uuid)->times.lastModification, now + 1);
    EXPECT_EQ(session->findEntry(*uuid)->history.size(), 3u);
}

TEST_F(SessionTest, QueriesAnswerFromTheDatabase)
{
    createUnlocked();
    model::Entry withCode = entryTitled("bank");
    withCode.setValue(model::fields::Otp, "otpauth://totp/Bank:me?secret=JBSWY3DPEHPK3PXP&period=30");
    withCode.tags = {"money"};
    const std::optional<model::Uuid> uuid = session->addEntry(session->database().root.uuid, withCode);
    ASSERT_TRUE(uuid);

    const std::optional<OneTimeCode> code = session->oneTimeCode(*uuid);
    ASSERT_TRUE(code);
    const vault::TotpConfig config = *vault::totpConfig(*session->findEntry(*uuid));
    EXPECT_EQ(code->code, vault::totpCode(config, now));
    EXPECT_EQ(code->secondsRemaining, vault::totpSecondsRemaining(config, now));
    EXPECT_EQ(code->period, 30);

    EXPECT_EQ(session->tags(), std::vector<std::string>{"money"});
    ASSERT_EQ(session->search("bank").size(), 1u);
    EXPECT_FALSE(session->oneTimeCode(session->search("first").front()->uuid));
}

TEST_F(SessionTest, EveryEditTellsWhatItTouched)
{
    createUnlocked();
    changes.clear();
    const model::Uuid root = session->database().root.uuid;
    model::Group draft;
    draft.name = "Work";
    const std::optional<model::Uuid> group = session->addGroup(root, draft);
    ASSERT_TRUE(group);
    const std::optional<model::Uuid> entry = session->addEntry(*group, entryTitled("mail"));
    ASSERT_TRUE(entry);
    EXPECT_TRUE(session->renameGroup(*group, "Office"));
    EXPECT_TRUE(session->moveEntry(*entry, root));
    model::Entry edited = *session->findEntry(*entry);
    edited.setValue(model::fields::UserName, "me");
    EXPECT_TRUE(session->updateEntry(*entry, edited));
    EXPECT_TRUE(session->touchEntry(*entry));
    EXPECT_EQ(session->recycleEntry(*entry), vault::Removal::Recycled);
    EXPECT_TRUE(session->isInRecycleBin(*entry));
    EXPECT_TRUE(session->restoreEntry(*entry));
    EXPECT_EQ(session->recycleEntry(*entry), vault::Removal::Recycled);
    EXPECT_EQ(session->emptyRecycleBin(), 1u);
    EXPECT_EQ(session->recycleGroup(*group), vault::Removal::Recycled);
    EXPECT_TRUE(session->restoreGroup(*group));
    EXPECT_TRUE(session->deleteGroupPermanently(*group));
    EXPECT_FALSE(session->moveEntry(*entry, root));

    ASSERT_EQ(changes.size(), 13u);
    for (const DatabaseChange& change : changes)
        EXPECT_EQ(change.source, DatabaseChange::Source::Edit);
    EXPECT_EQ(changes[0].affected, (std::vector<model::Uuid>{*group, root}));
    EXPECT_EQ(changes[2].affected, std::vector<model::Uuid>{*group});
    EXPECT_TRUE(saveTimer().isActive());
}
