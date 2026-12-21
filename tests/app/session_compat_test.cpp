// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "vault/search.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;

namespace {

const model::Entry& onlyEntry(const model::Database& database)
{
    return database.root.entries.front();
}

} // namespace

// Another program saves the file again, rewriting every entry in a form of
// its own without changing it: nothing changes here and nothing is saved.
TEST_F(SessionTest, ARewriteElsewhereIsNeitherAChangeNorSavedBack)
{
    createUnlocked();
    model::Entry edited = onlyEntry(session->database());
    edited.tags = {"work:team", "home"};
    edited.setValue(model::fields::Notes, "");
    for (model::StringField& field : edited.strings)
        field.isProtected = field.isProtected || field.key == model::fields::UserName;
    ASSERT_TRUE(session->updateEntry(edited.uuid, edited));
    saveNow();
    const model::Database before = session->database();
    const std::string onDisk = contents(path);

    ASSERT_TRUE(OtherProgram(path, "password").change([](model::Database& database) {
        model::Entry& entry = database.root.entries.front();
        entry.tags = {"team", "home", "work"};
        std::erase_if(entry.strings, [](const model::StringField& field) {
            return field.key == model::fields::Notes;
        });
        for (model::StringField& field : entry.strings)
            field.isProtected = field.key == model::fields::Password;
        std::reverse(entry.strings.begin(), entry.strings.end());
        database.meta.memoryProtection = {};
    }));
    const std::string rewritten = contents(path);
    ASSERT_NE(rewritten, onDisk);

    changes.clear();
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_TRUE(changes.empty());
    EXPECT_FALSE(saveTimer().isActive());
    EXPECT_EQ(session->database(), before);
    EXPECT_EQ(contents(path), rewritten);
    EXPECT_EQ(onlyEntry(session->database()).history.size(), before.root.entries.front().history.size());
}

TEST_F(SessionTest, CustomDataIsAnEditWithoutHistory)
{
    createUnlocked();
    const model::Uuid uuid = onlyEntry(session->database()).uuid;
    changes.clear();
    EXPECT_TRUE(session->setCustomData("Association_Laptop", std::string("key")));
    EXPECT_FALSE(session->setCustomData("Association_Laptop", std::string("key")));
    EXPECT_TRUE(session->setEntryCustomData(uuid, "remembered", std::string("example.com")));
    EXPECT_EQ(changes.size(), 2u);
    EXPECT_TRUE(saveTimer().isActive());
    saveNow();

    const std::optional<model::Database> disk = OtherProgram(path, "password").open();
    ASSERT_TRUE(disk);
    ASSERT_EQ(disk->meta.customData.size(), 1u);
    EXPECT_EQ(disk->meta.customData[0], (model::CustomDataItem{"Association_Laptop", "key", now}));
    const model::Entry& entry = onlyEntry(*disk);
    ASSERT_EQ(entry.customData.size(), 1u);
    EXPECT_EQ(entry.customData[0].value, "example.com");
    EXPECT_TRUE(entry.history.empty());

    EXPECT_TRUE(session->setCustomData("Association_Laptop", std::nullopt));
    ASSERT_EQ(session->database().meta.customData.size(), 1u);
    EXPECT_NE(session->database().meta.customData[0].key, "Association_Laptop");
}

TEST_F(SessionTest, TheBackupGoesToTheBackupDirectory)
{
    const std::string backups = scratch.file("state/backups");
    SessionEnvironment environment;
    environment.pool = &pool;
    environment.clock = [this] { return now; };
    environment.timers = timers.factory();
    environment.watches = watches.factory();
    environment.newKdfParameters = &fastKdf;
    environment.backupDirectory = backups;
    const size_t first = timers.size();
    Session own(std::move(environment));
    FakeTimer& ownSaveTimer = timers.at(first);

    path = scratch.file("synced/db.kdbx");
    std::filesystem::create_directories(scratch.file("synced"));
    ASSERT_TRUE(own.createDatabase(path, "Test", Credentials(std::string("password"), {})));
    ASSERT_TRUE(runUntil(loop, [&] { return own.state() == State::Unlocked && !own.isBusy(); }));
    const std::string created = contents(path);
    ASSERT_TRUE(own.addEntry(own.database().root.uuid, entryTitled("second")));
    ASSERT_TRUE(ownSaveTimer.fire());
    ASSERT_TRUE(runUntil(loop, [&] { return !own.isBusy(); }));

    EXPECT_EQ(contents(vault::backupPath(path, backups)), created);
    std::vector<std::string> names;
    for (const auto& item : std::filesystem::directory_iterator(scratch.file("synced")))
        names.push_back(item.path().filename().string());
    EXPECT_EQ(names, std::vector<std::string>{"db.kdbx"});
    bool done = false;
    own.shutdown([&] { done = true; });
    ASSERT_TRUE(runUntil(loop, [&] { return done; }));
}
