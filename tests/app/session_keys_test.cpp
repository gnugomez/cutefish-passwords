// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include <gtest/gtest.h>

#include <sys/stat.h>

#include <optional>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;

namespace {

Credentials password(const std::string& text)
{
    return Credentials(text, {});
}

KeyChange newPassword(std::optional<std::string> password)
{
    KeyChange change;
    change.replacesPassword = true;
    change.password = std::move(password);
    return change;
}

KeyChange newKeyFile(std::string path)
{
    KeyChange change;
    change.replacesKeyFile = true;
    change.keyFilePath = std::move(path);
    return change;
}

class KeyChangeTest : public SessionTest
{
protected:
    // Starts the change and waits for its outcome.
    std::optional<KeyChangeResult> change(KeyChange keyChange)
    {
        std::optional<KeyChangeResult> outcome;
        if (!session->changeKey(std::move(keyChange), [&outcome](const KeyChangeResult& result) { outcome = result; }))
            return std::nullopt;
        EXPECT_TRUE(runUntil(loop, [&outcome] { return outcome.has_value(); }));
        EXPECT_TRUE(waitUntilIdle());
        return outcome;
    }

    // Locks, then tries to unlock with the credentials.
    bool unlocksWith(Credentials credentials)
    {
        session->lock();
        EXPECT_TRUE(waitUntilIdle());
        unlockErrors.clear();
        EXPECT_TRUE(session->unlock(std::move(credentials)));
        EXPECT_TRUE(runUntil(loop, [this] { return session->state() != State::Unlocking; }));
        return session->state() == State::Unlocked;
    }

    std::string writeKeyFile(const std::string& name)
    {
        const std::string file = scratch.file(name);
        writeRaw(file, kdbx::createKeyFile());
        return file;
    }
};

} // namespace

TEST_F(KeyChangeTest, TheCurrentPasswordIsCheckedByItsHash)
{
    createUnlocked();
    EXPECT_TRUE(session->hasPassword());
    EXPECT_FALSE(session->hasKeyFile());
    EXPECT_TRUE(session->checkPassword("password"));
    EXPECT_FALSE(session->checkPassword("Password"));
    EXPECT_FALSE(session->checkPassword(""));
    session->lock();
    EXPECT_FALSE(session->checkPassword("password"));
    EXPECT_FALSE(session->hasPassword());
}

TEST_F(KeyChangeTest, ANewPasswordOpensTheDatabaseAndTheOldOneNoLonger)
{
    createUnlocked();
    const std::optional<KeyChangeResult> outcome = change(newPassword("new password"));
    ASSERT_TRUE(outcome);
    EXPECT_TRUE(outcome->saved);
    EXPECT_FALSE(outcome->keyError);
    EXPECT_FALSE(outcome->saveFailure);
    EXPECT_FALSE(session->hasUnsavedCredentials());
    EXPECT_FALSE(session->isChangingKey());
    EXPECT_TRUE(session->checkPassword("new password"));
    EXPECT_EQ(OtherProgram(path, "new password").open()->meta.masterKeyChanged, now);
    EXPECT_FALSE(OtherProgram(path, "password").open());

    EXPECT_FALSE(unlocksWith(password("password")));
    EXPECT_EQ(unlockErrors, std::vector<UnlockError>{UnlockError::WrongKey});
    EXPECT_TRUE(unlocksWith(password("new password")));
    EXPECT_EQ(titles(session->database()), std::vector<std::string>{"first"});
}

TEST_F(KeyChangeTest, AKeyFileIsAddedAndTakenOff)
{
    createUnlocked();
    const std::string keyFile = writeKeyFile("db.keyx");
    std::optional<KeyChangeResult> outcome = change(newKeyFile(keyFile));
    ASSERT_TRUE(outcome);
    EXPECT_TRUE(outcome->saved);
    EXPECT_TRUE(session->hasKeyFile());
    // The password stays as it was.
    EXPECT_TRUE(session->checkPassword("password"));

    EXPECT_FALSE(unlocksWith(password("password")));
    EXPECT_TRUE(unlocksWith(Credentials(std::string("password"), keyFile)));

    // With a key file, the password may go.
    outcome = change(newPassword(std::nullopt));
    ASSERT_TRUE(outcome);
    EXPECT_TRUE(outcome->saved);
    EXPECT_FALSE(session->hasPassword());
    EXPECT_TRUE(unlocksWith(Credentials(std::nullopt, keyFile)));

    // Now the key file is all there is: taking it off is refused.
    EXPECT_FALSE(change(newKeyFile({})));
    KeyChange both = newKeyFile({});
    both.replacesPassword = true;
    both.password = "back to a password";
    outcome = change(std::move(both));
    ASSERT_TRUE(outcome);
    EXPECT_TRUE(outcome->saved);
    EXPECT_FALSE(session->hasKeyFile());
    EXPECT_TRUE(unlocksWith(password("back to a password")));
}

TEST_F(KeyChangeTest, NothingLeftToOpenTheDatabaseWithIsRefused)
{
    createUnlocked();
    EXPECT_FALSE(session->changeKey(newPassword(std::nullopt), [](const KeyChangeResult&) {}));
    EXPECT_FALSE(session->isChangingKey());
    // An empty password still counts as one.
    const std::optional<KeyChangeResult> outcome = change(newPassword(""));
    ASSERT_TRUE(outcome);
    EXPECT_TRUE(outcome->saved);
    EXPECT_TRUE(unlocksWith(password("")));
}

TEST_F(KeyChangeTest, AnUnreadableKeyFileChangesNothing)
{
    createUnlocked();
    const std::optional<KeyChangeResult> outcome = change(newKeyFile(scratch.file("none.keyx")));
    ASSERT_TRUE(outcome);
    EXPECT_FALSE(outcome->saved);
    EXPECT_EQ(outcome->keyError, UnlockError::UnreadableKeyFile);
    EXPECT_FALSE(session->hasUnsavedCredentials());
    EXPECT_FALSE(session->hasKeyFile());
    EXPECT_TRUE(unlocksWith(password("password")));
}

TEST_F(KeyChangeTest, OneChangeAtATime)
{
    createUnlocked();
    bool first = false;
    ASSERT_TRUE(session->changeKey(newPassword("one"), [&first](const KeyChangeResult&) { first = true; }));
    EXPECT_TRUE(session->isChangingKey());
    EXPECT_FALSE(session->changeKey(newPassword("two"), [](const KeyChangeResult&) {}));
    EXPECT_FALSE(session->changeHardwareKey(std::nullopt));
    ASSERT_TRUE(runUntil(loop, [&first] { return first; }));
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_TRUE(unlocksWith(password("one")));
}

// A save that fails leaves the database open with what opened it, which
// the file on disk still takes; the edits are kept for the next save.
TEST_F(KeyChangeTest, AFailedSaveKeepsThePasswordBefore)
{
    createUnlocked();
    ASSERT_TRUE(session->addEntry(session->database().root.uuid, entryTitled("second")));
    ASSERT_EQ(::chmod(path.c_str(), 0400), 0);
    ASSERT_EQ(::chmod(scratch.path().c_str(), 0500), 0);
    const std::optional<KeyChangeResult> outcome = change(newPassword("new password"));
    ASSERT_EQ(::chmod(scratch.path().c_str(), 0700), 0);
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    ASSERT_TRUE(outcome);
    EXPECT_FALSE(outcome->saved);
    ASSERT_TRUE(outcome->saveFailure);
    EXPECT_NE(outcome->saveFailure->error, vault::StorageError::None);
    EXPECT_EQ(session->saveState(), SaveState::Failed);
    EXPECT_FALSE(session->hasUnsavedCredentials());
    EXPECT_TRUE(session->checkPassword("password"));

    session->retrySave();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_EQ(session->saveState(), SaveState::Idle);
    EXPECT_EQ(titles(*OtherProgram(path, "password").open()), (std::vector<std::string>{"first", "second"}));
    EXPECT_FALSE(OtherProgram(path, "new password").open());
}

// Locked once the new keys are in use, before their save starts, and while
// it writes: either way the file ends with what opened the database.
TEST_F(KeyChangeTest, ALockBeforeTheSaveKeepsThePasswordBefore)
{
    for (const bool whileWriting : {false, true}) {
        SCOPED_TRACE(whileWriting ? "while writing" : "before writing");
        createUnlocked(whileWriting ? "writing.kdbx" : "db.kdbx");
        std::optional<KeyChangeResult> outcome;
        bool derived = false;
        cutefish::base::Subscription credentials = session->credentialsChanged.connect([&](bool changed) {
            derived = changed;
            if (changed && !whileWriting)
                session->lock();
        });
        cutefish::base::Subscription saving = session->saveStateChanged.connect([&](SaveState state) {
            if (derived && whileWriting && state == SaveState::Saving)
                session->lock();
        });
        ASSERT_TRUE(session->changeKey(newPassword("new password"),
                                       [&outcome](const KeyChangeResult& result) { outcome = result; }));
        ASSERT_TRUE(runUntil(loop, [&outcome] { return outcome.has_value(); }));
        EXPECT_TRUE(outcome->locked);
        EXPECT_FALSE(outcome->saved);
        EXPECT_EQ(session->state(), State::Locked);
        ASSERT_TRUE(waitUntilIdle());
        EXPECT_TRUE(OtherProgram(path, "password").open());
        EXPECT_FALSE(OtherProgram(path, "new password").open());
        ASSERT_TRUE(session->unlock(password("password")));
        EXPECT_TRUE(waitForState(State::Unlocked));
        session->lock();
        ASSERT_TRUE(waitUntilIdle());
    }
}

TEST_F(KeyChangeTest, TheNameIsSavedInTheFile)
{
    createUnlocked();
    EXPECT_FALSE(session->renameDatabase("Test"));
    ASSERT_TRUE(session->renameDatabase("Household"));
    saveNow();
    const std::optional<model::Database> reopened = OtherProgram(path, "password").open();
    ASSERT_TRUE(reopened);
    EXPECT_EQ(reopened->meta.databaseName, "Household");
    EXPECT_EQ(reopened->meta.databaseNameChanged, now);
}
