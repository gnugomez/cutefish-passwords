// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/copies.h"
#include "vault/editing.h"
#include "vault/search.h"

#include "support.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>

using namespace passwords;
using namespace passwords::app;
using namespace passwords::app::test;

namespace fs = std::filesystem;

namespace {

void touch(const std::string& path)
{
    writeRaw(path, "x");
}

const model::Entry* titled(const model::Database& database, const std::string& title)
{
    for (const model::Entry* entry : vault::search(database, {}, {})) {
        if (entry->value(model::fields::Title) == title)
            return entry;
    }
    return nullptr;
}

class CopiesTest : public SessionTest
{
protected:
    void SetUp() override
    {
        backupDirectory = scratch.file("backups");
        session.reset();
        timers.clear();
        session = makeSession();
        createUnlocked();
        merger = std::make_unique<CopyMerger>(*session);
        finishedSubscription =
            merger->finished.connect([this](const CopiesMerged& result) { results.push_back(result); });
    }

    // A copy of the file as it is now, under another name.
    std::string copyAs(const std::string& name)
    {
        const std::string copy = scratch.file(name);
        fs::copy_file(path, copy);
        return copy;
    }

    std::unique_ptr<CopyMerger> merger;
    std::vector<CopiesMerged> results;
    cutefish::base::Subscription finishedSubscription;
};

} // namespace

TEST(UnmergedCopies, FoundByTheNamesSyncServicesAndThisAppGive)
{
    ScratchDir scratch;
    const std::string database = scratch.file("Vault.kdbx");
    touch(database);
    const std::vector<std::string> copies = {
        scratch.file("Vault (conflicted copy 2026-12-01).kdbx"),
        scratch.file("Vault (conflicted copy 2026-12-01 101010).kdbx"),
        scratch.file("Vault (Sam's conflicted copy 2026-12-01).kdbx"),
        scratch.file("Vault (Case Conflict).kdbx"),
        scratch.file("Vault (SFConflict sam@example.org 2026-12-01-10-10-10).kdbx"),
        scratch.file("Vault-safeBackup-0001.kdbx"),
        scratch.file("Vault.sync-conflict-20261201-101010-ABCDEFG.kdbx"),
        scratch.file("Vault.unmerged-2026-12-01T10-10-10Z.kdbx"),
        scratch.file("Vault_conflict-20261201-101010.kdbx"),
    };
    for (const std::string& copy : copies)
        touch(copy);
    for (const char* other : {"Vault.kdbx.bak", "Other (conflicted copy 1).kdbx", "Vault (1).kdbx", "Vault (copy).kdbx",
                              "Vault.sync-conflict-1.txt", "Vault.unmerged-.kdbx", "vault.unmerged-1.kdbx"})
        touch(scratch.file(other));
    fs::create_directory(scratch.file("Vault.unmerged-folder.kdbx"));

    std::vector<std::string> expected = copies;
    std::ranges::sort(expected);
    EXPECT_EQ(findUnmergedCopies(database), expected);
    EXPECT_TRUE(findUnmergedCopies(scratch.file("Missing.kdbx")).empty());
    EXPECT_TRUE(findUnmergedCopies({}).empty());
    EXPECT_TRUE(findUnmergedCopies(scratch.file("nowhere/Vault.kdbx")).empty());
}

TEST(UnmergedCopies, MovedUnderANameNotTaken)
{
    ScratchDir scratch;
    const std::string first = scratch.file("a.kdbx");
    const std::string second = scratch.file("sub/a.kdbx");
    touch(first);
    fs::create_directory(scratch.file("sub"));
    touch(second);
    const std::string backups = scratch.file("backups/deeper");
    EXPECT_EQ(moveIntoDirectory(first, backups), backups + "/a.kdbx");
    EXPECT_EQ(moveIntoDirectory(second, backups), backups + "/a-2.kdbx");
    EXPECT_FALSE(fs::exists(first));
    EXPECT_FALSE(fs::exists(second));
    EXPECT_EQ(contents(backups + "/a-2.kdbx"), "x");
    EXPECT_FALSE(moveIntoDirectory(scratch.file("missing.kdbx"), backups));
}

TEST_F(CopiesTest, MergesOlderNewerAndDivergentCopiesAndKeepsThem)
{
    const model::Uuid first = titled(session->database(), "first")->uuid;
    // Older: taken before the local edit below, with nothing new.
    const std::string older = copyAs("db.sync-conflict-older.kdbx");
    // Newer: another device added an entry since.
    const std::string newer = copyAs("db (conflicted copy newer).kdbx");
    ASSERT_TRUE(OtherProgram(newer, "password").change([this](model::Database& database) {
        vault::addEntry(database, database.root.uuid, entryTitled("from copy"), now + 20);
    }));
    // Divergent: the same entry renamed there after it was renamed here.
    const std::string divergent = copyAs("db_conflict-divergent.kdbx");
    ASSERT_TRUE(OtherProgram(divergent, "password").change([this, first](model::Database& database) {
        model::Entry edited = *vault::findEntry(database, first).item;
        edited.setValue(model::fields::Title, "first there");
        vault::updateEntry(database, first, edited, now + 30);
    }));
    // Unreadable: another password.
    const std::string foreign = copyAs("db.unmerged-foreign.kdbx");
    ASSERT_TRUE(OtherProgram(foreign, "password").rekey("something else"));

    now += 10;
    model::Entry local = *session->findEntry(first);
    local.setValue(model::fields::Title, "first here");
    ASSERT_TRUE(session->updateEntry(first, local));
    saveNow();

    merger->rescan();
    ASSERT_EQ(merger->copies().size(), 4u);
    ASSERT_TRUE(merger->merge());
    EXPECT_FALSE(merger->merge());
    drainPool();
    // Moved only once what they held is saved.
    EXPECT_TRUE(results.empty());
    EXPECT_TRUE(fs::exists(newer));
    saveNow();
    ASSERT_EQ(results.size(), 1u);

    const CopiesMerged& result = results[0];
    std::vector<std::string> merged = {older, newer, divergent};
    std::ranges::sort(merged);
    EXPECT_EQ(result.merged, merged);
    EXPECT_EQ(result.unreadable, std::vector<std::string>{foreign});
    EXPECT_TRUE(result.notMoved.empty());
    ASSERT_EQ(result.movedTo.size(), 3u);
    for (size_t i = 0; i < merged.size(); ++i) {
        EXPECT_FALSE(fs::exists(merged[i]));
        EXPECT_TRUE(fs::exists(result.movedTo[i]));
        EXPECT_EQ(fs::path(result.movedTo[i]).parent_path(), fs::path(backupDirectory));
    }
    EXPECT_TRUE(fs::exists(foreign));

    // The newest version of each entry, with the others in its history.
    EXPECT_TRUE(titled(session->database(), "from copy"));
    const model::Entry* kept = session->findEntry(first);
    ASSERT_TRUE(kept);
    EXPECT_EQ(kept->value(model::fields::Title), "first there");
    bool hadHere = false;
    for (const model::Entry& version : kept->history)
        hadHere = hadHere || version.value(model::fields::Title) == "first here";
    EXPECT_TRUE(hadHere);
    const std::optional<model::Database> disk = OtherProgram(path, "password").open();
    ASSERT_TRUE(disk);
    EXPECT_EQ(titles(*disk), (std::vector<std::string>{"first there", "from copy"}));

    // What would not open is not offered again until the next unlock.
    EXPECT_TRUE(merger->copies().empty());
}

TEST_F(CopiesTest, ACopyWithNothingNewMovesWithoutASave)
{
    const std::string older = copyAs("db.sync-conflict-same.kdbx");
    merger->rescan();
    ASSERT_TRUE(merger->merge());
    drainPool();
    ASSERT_EQ(results.size(), 1u);
    EXPECT_EQ(results[0].merged, std::vector<std::string>{older});
    EXPECT_FALSE(fs::exists(older));
    EXPECT_FALSE(session->hasUnsavedEdits());
}

TEST_F(CopiesTest, OfferedOnUnlockAndAfterThisAppWritesOne)
{
    std::vector<int> changes;
    cutefish::base::Subscription changed = merger->copiesChanged.connect([&changes] { changes.push_back(1); });
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    copyAs("db.unmerged-2026.kdbx");
    EXPECT_TRUE(merger->copies().empty());
    ASSERT_TRUE(session->unlock(Credentials(std::string("password"), {})));
    ASSERT_TRUE(waitForState(State::Unlocked));
    EXPECT_EQ(merger->copies().size(), 1u);
    EXPECT_FALSE(changes.empty());
    session->lock();
    EXPECT_TRUE(merger->copies().empty());
}

TEST_F(CopiesTest, LockingWhileReadingDropsTheMerge)
{
    copyAs("db.unmerged-2026.kdbx");
    merger->rescan();
    ASSERT_TRUE(merger->merge());
    session->lock();
    drainPool();
    EXPECT_TRUE(results.empty());
    EXPECT_FALSE(merger->isMerging());
    EXPECT_TRUE(fs::exists(scratch.file("db.unmerged-2026.kdbx")));
}

TEST_F(CopiesTest, ACopyArrivingWhileUnlockedIsOffered)
{
    EXPECT_TRUE(merger->copies().empty());
    EXPECT_EQ(folderWatches.watched, std::vector<std::string>{scratch.path()});
    copyAs("db (Sam's conflicted copy 2026-12-01).kdbx");
    ASSERT_TRUE(folderWatches.notify());
    EXPECT_EQ(merger->copies(), std::vector<std::string>{scratch.file("db (Sam's conflicted copy 2026-12-01).kdbx")});

    // Locked, the folder is not watched.
    session->lock();
    ASSERT_TRUE(waitUntilIdle());
    EXPECT_FALSE(folderWatches.notify());
}

namespace {

kdbx::KdfParameters scaled(uint64_t memoryTimes, uint64_t passes)
{
    kdbx::KdfParameters parameters = fastKdf();
    parameters.memoryBytes *= memoryTimes;
    parameters.iterations = passes;
    return parameters;
}

// A copy of a database, written with these parameters.
void writeCopy(const std::string& path, const kdbx::KdfParameters& parameters)
{
    model::Database database;
    database.root.name = "Root";
    const kdbx::Result<kdbx::TransformedKey> key = kdbx::deriveKey(passwordKey("password"), parameters);
    ASSERT_TRUE(key);
    ASSERT_TRUE(vault::saveDatabase(path, database, *key.value));
}

work::Keys openKeys()
{
    work::Keys keys;
    keys.composite = std::make_shared<kdbx::CompositeKey>(passwordKey("password"));
    keys.transformed = *kdbx::deriveKey(*keys.composite, fastKdf()).value;
    return keys;
}

} // namespace

TEST(CopyKdf, FarHeavierThanTheOpenDatabaseIsRefused)
{
    const kdbx::KdfParameters open = scaled(16, 2);
    EXPECT_TRUE(work::copyKdfAllowed(open, open));
    EXPECT_TRUE(work::copyKdfAllowed(scaled(64, 4), open));
    // More than 4 times the memory.
    EXPECT_FALSE(work::copyKdfAllowed(scaled(65, 1), open));
    // More than 8 times the work.
    EXPECT_FALSE(work::copyKdfAllowed(scaled(16, 17), open));
    EXPECT_FALSE(work::copyKdfAllowed(scaled(64, 5), open));
    // Above the ceiling, whatever the open database's.
    kdbx::KdfParameters huge = scaled(1, 1);
    huge.memoryBytes = work::kMaxCopyArgon2Memory * 2;
    EXPECT_FALSE(work::copyKdfAllowed(huge, huge));
    huge.memoryBytes = work::kMaxCopyArgon2Memory;
    huge.iterations = 64;
    EXPECT_FALSE(work::copyKdfAllowed(huge, huge));
    // AES-KDF rounds, against themselves and against Argon2.
    kdbx::KdfParameters aes = kdbx::KdfParameters::createDefault();
    aes.type = kdbx::KdfType::AesKdf;
    aes.iterations = 1000;
    kdbx::KdfParameters moreRounds = aes;
    moreRounds.iterations = 8001;
    EXPECT_FALSE(work::copyKdfAllowed(moreRounds, aes));
    moreRounds.iterations = 8000;
    EXPECT_TRUE(work::copyKdfAllowed(moreRounds, aes));
    EXPECT_TRUE(work::copyKdfAllowed(moreRounds, open));
    moreRounds.iterations = work::kMaxCopyAesKdfRounds + 1;
    EXPECT_FALSE(work::copyKdfAllowed(moreRounds, open));
}

TEST(CopyKdf, ACopyFarHeavierIsNotDerivedFor)
{
    passwords::test::ScratchDir scratch;
    const std::string path = scratch.file("copy.kdbx");
    writeCopy(path, scaled(4, 2));
    const work::CopyRead allowed = work::readCopy(path, {openKeys()}, nullptr);
    EXPECT_TRUE(allowed.database) << int(allowed.error.value_or(UnlockError::WrongKey));
    writeCopy(path, scaled(5, 1));
    const work::CopyRead read = work::readCopy(path, {openKeys()}, nullptr);
    EXPECT_FALSE(read.database);
    EXPECT_EQ(read.error, UnlockError::HeavierCopy);
    // With only the reader's limits, as after an unlock by hand.
    const work::CopyRead lifted = work::readCopy(path, {openKeys()}, nullptr, work::CopyLimit::ReaderOnly);
    EXPECT_TRUE(lifted.database);
}
