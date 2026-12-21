// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "vault/csv.h"
#include "vault/import.h"

#include <filesystem>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;

TEST_F(SessionTest, SavesACopyThatOpensWithTheSameCredentials)
{
    createUnlocked();
    const std::string copy = scratch.file("copy.kdbx");
    std::optional<vault::StorageError> result;
    ASSERT_TRUE(session->saveCopy(copy, [&](vault::StorageError error) { result = error; }));
    drainPool();
    ASSERT_EQ(result, vault::StorageError::None);
    const std::optional<model::Database> opened = OtherProgram(copy, "password").open();
    ASSERT_TRUE(opened);
    EXPECT_EQ(titles(*opened), std::vector<std::string>{"first"});
    // The database itself is as it was: nothing to save, still at its path.
    EXPECT_EQ(session->databasePath(), path);
    EXPECT_EQ(session->saveState(), SaveState::Idle);

    // A file there already is left alone.
    result.reset();
    ASSERT_TRUE(session->saveCopy(copy, [&](vault::StorageError error) { result = error; }));
    drainPool();
    EXPECT_EQ(result, vault::StorageError::Changed);
}

TEST_F(SessionTest, ReadsAnotherDatabaseWithItsOwnCredentials)
{
    createUnlocked();
    const std::string other = scratch.file("other.kdbx");
    ASSERT_TRUE(session->saveCopy(other, [](vault::StorageError) {}));
    drainPool();

    std::optional<UnlockError> error;
    std::optional<model::Database> read;
    ASSERT_TRUE(session->readDatabase(other, Credentials(std::string("wrong"), {}),
                                      [&](std::optional<UnlockError> failure, std::optional<model::Database> database) {
                                          error = failure;
                                          read = std::move(database);
                                      }));
    drainPool();
    EXPECT_EQ(error, UnlockError::WrongKey);
    EXPECT_FALSE(read);

    ASSERT_TRUE(session->readDatabase(other, Credentials(std::string("password"), {}),
                                      [&](std::optional<UnlockError> failure, std::optional<model::Database> database) {
                                          error = failure;
                                          read = std::move(database);
                                      }));
    EXPECT_TRUE(session->isReadingDatabase());
    drainPool();
    EXPECT_FALSE(error);
    ASSERT_TRUE(read);
    EXPECT_EQ(titles(*read), std::vector<std::string>{"first"});
    // The open database is untouched.
    EXPECT_EQ(session->state(), State::Unlocked);
    EXPECT_EQ(session->databasePath(), path);

    ASSERT_TRUE(session->readDatabase(scratch.file("missing.kdbx"), Credentials(std::string("password"), {}),
                                      [&](std::optional<UnlockError> failure, std::optional<model::Database>) {
                                          error = failure;
                                      }));
    drainPool();
    EXPECT_EQ(error, UnlockError::UnreadableFile);
}

TEST_F(SessionTest, AnImportIsOneEditAndOneSave)
{
    createUnlocked();
    const size_t before = changes.size();
    const vault::CsvResult csv = vault::parseCsv("Title,Password\nA,1\nB,2\nC,3\n");
    vault::ImportPlan plan = vault::planImport(
        vault::itemsFromCsv(csv.table, vault::detectImportColumns(csv.table.rows[0]), true), session->database());
    ASSERT_TRUE(session->importEntries([&](model::Database& database, model::Time now) {
        return vault::applyImport(database, plan, {std::nullopt, "Imported"}, vault::DuplicatePolicy::Skip, now, "otp2")
                   .added > 0;
    }));
    EXPECT_EQ(changes.size(), before + 1);
    saveNow();
    const std::optional<model::Database> saved = OtherProgram(path, "password").open();
    ASSERT_TRUE(saved);
    EXPECT_EQ(titles(*saved), (std::vector<std::string>{"A", "B", "C", "first"}));

    // An import that changes nothing is no edit.
    EXPECT_FALSE(session->importEntries([](model::Database&, model::Time) { return false; }));
    EXPECT_EQ(changes.size(), before + 1);
    session->lock();
    EXPECT_FALSE(session->importEntries([](model::Database&, model::Time) { return true; }));
    EXPECT_FALSE(session->saveCopy(scratch.file("locked.kdbx"), [](vault::StorageError) {}));
}
