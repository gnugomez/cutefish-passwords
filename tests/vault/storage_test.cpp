// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/editing.h"
#include "vault/storage.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

using namespace passwords;
using namespace passwords::vault;
namespace fs = std::filesystem;

namespace {

class StorageTest : public testing::Test
{
protected:
    void SetUp() override
    {
        std::string pattern = (fs::temp_directory_path() / "passwords-storage-XXXXXX").string();
        ASSERT_NE(mkdtemp(pattern.data()), nullptr);
        m_directory = pattern;

        kdbx::KdfParameters parameters = kdbx::KdfParameters::createDefault();
        parameters.iterations = 1;
        parameters.memoryBytes = 64 * 1024;
        parameters.parallelism = 1;
        kdbx::CompositeKey composite;
        composite.setPassword("password");
        const kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(composite, parameters);
        ASSERT_TRUE(derived) << derived.error.detail;
        m_key = *derived.value;
    }

    void TearDown() override
    {
        std::error_code error;
        fs::permissions(m_directory, fs::perms::owner_all, error);
        fs::remove_all(m_directory, error);
    }

    std::string file(const std::string& name) const { return m_directory + "/" + name; }

    model::Database database(const std::string& title) const
    {
        model::Database database = createDatabase("Test", 1000);
        model::Entry entry;
        entry.setValue(model::fields::Title, title);
        entry.setValue(model::fields::Password, "secret", true);
        addEntry(database, database.root.uuid, entry, 1000);
        return database;
    }

    static std::string contents(const std::string& path)
    {
        std::ifstream stream(path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
    }

    static void writeRaw(const std::string& path, const std::string& bytes)
    {
        std::ofstream stream(path, std::ios::binary | std::ios::trunc);
        stream << bytes;
    }

    static unsigned mode(const std::string& path)
    {
        struct stat status{};
        ::lstat(path.c_str(), &status);
        return status.st_mode & 07777;
    }

    std::string titleOn(const std::string& path) const
    {
        const FileRead read = readFile(path);
        if (!read)
            return "<unreadable>";
        const kdbx::Result<model::Database> opened = kdbx::read(read.bytes, m_key);
        if (!opened || opened.value->root.entries.empty())
            return "<undecryptable>";
        return std::string(opened.value->root.entries.front().value(model::fields::Title));
    }

    std::vector<std::string> names() const
    {
        std::vector<std::string> out;
        for (const auto& item : fs::directory_iterator(m_directory))
            out.push_back(item.path().filename().string());
        std::sort(out.begin(), out.end());
        return out;
    }

    // A file saved with `title`, and what it was read as.
    FileIdentity saved(const std::string& path, const std::string& title, const SaveOptions& options = {})
    {
        const SaveResult result = saveDatabase(path, database(title), m_key, SaveCondition::any(), options);
        EXPECT_TRUE(result) << result.detail;
        return result.identity;
    }

    std::string m_directory;
    kdbx::TransformedKey m_key;
};

} // namespace

TEST_F(StorageTest, CreatesAFileThatReadsBackWithItsIdentity)
{
    const std::string path = file("db.kdbx");
    const model::Database original = database("one");
    const SaveResult result = saveDatabase(path, original, m_key, SaveCondition::absent());
    ASSERT_TRUE(result) << result.detail;
    EXPECT_EQ(result.path, path);
    EXPECT_EQ(mode(path), 0600u);

    const FileRead read = readFile(path);
    ASSERT_TRUE(read) << read.detail;
    EXPECT_EQ(read.identity, result.identity);
    EXPECT_TRUE(statMatches(path, result.identity));
    const kdbx::Result<model::Database> opened = kdbx::read(read.bytes, m_key);
    ASSERT_TRUE(opened);
    EXPECT_TRUE(*opened.value == original);
    EXPECT_EQ(names(), std::vector<std::string>{"db.kdbx"});
}

TEST_F(StorageTest, AbsentRefusesAnExistingFile)
{
    const std::string path = file("db.kdbx");
    saved(path, "one");
    const std::string before = contents(path);
    const SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::absent());
    EXPECT_EQ(result.error, StorageError::Changed);
    EXPECT_EQ(contents(path), before);
    EXPECT_EQ(names(), std::vector<std::string>{"db.kdbx"});
}

TEST_F(StorageTest, MatchingReplacesAndRotatesOneBackup)
{
    const std::string path = file("db.kdbx");
    FileIdentity identity = saved(path, "one");
    const std::string first = contents(path);

    SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::matching(identity));
    ASSERT_TRUE(result) << result.detail;
    EXPECT_EQ(titleOn(path), "two");
    EXPECT_EQ(contents(path + ".bak"), first);
    EXPECT_EQ(mode(path + ".bak"), 0600u);
    const std::string second = contents(path);

    result = saveDatabase(path, database("three"), m_key, SaveCondition::matching(result.identity));
    ASSERT_TRUE(result) << result.detail;
    EXPECT_EQ(titleOn(path), "three");
    EXPECT_EQ(contents(path + ".bak"), second);
    EXPECT_EQ(names(), (std::vector<std::string>{"db.kdbx", "db.kdbx.bak"}));
}

TEST_F(StorageTest, MatchingRefusesAFileReplacedSinceItWasRead)
{
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    saved(path, "elsewhere");
    const std::string elsewhere = contents(path);

    const SaveResult result = saveDatabase(path, database("mine"), m_key, SaveCondition::matching(identity));
    EXPECT_EQ(result.error, StorageError::Changed);
    EXPECT_EQ(contents(path), elsewhere);
    EXPECT_EQ(names(), (std::vector<std::string>{"db.kdbx", "db.kdbx.bak"}));
}

TEST_F(StorageTest, MatchingAcceptsEqualBytesRewrittenElsewhere)
{
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    const std::string bytes = contents(path);
    ::unlink(path.c_str());
    writeRaw(path, bytes);
    EXPECT_FALSE(statMatches(path, identity));

    const SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::matching(identity));
    ASSERT_TRUE(result) << result.detail;
    EXPECT_EQ(titleOn(path), "two");
}

TEST_F(StorageTest, MatchingRefusesAMissingFile)
{
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    ::unlink(path.c_str());
    const SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::matching(identity));
    EXPECT_EQ(result.error, StorageError::Changed);
    EXPECT_FALSE(fs::exists(path));
}

TEST_F(StorageTest, AReplacementInTheLastWindowIsBouncedBack)
{
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    std::string elsewhere;
    SaveOptions options;
    options.beforeReplace = [&] {
        saved(path, "elsewhere");
        elsewhere = contents(path);
    };
    const SaveResult result = saveDatabase(path, database("mine"), m_key, SaveCondition::matching(identity), options);
    EXPECT_EQ(result.error, StorageError::Changed);
    EXPECT_EQ(contents(path), elsewhere);
    EXPECT_EQ(titleOn(path), "elsewhere");
    EXPECT_EQ(names(), (std::vector<std::string>{"db.kdbx", "db.kdbx.bak"}));
}

TEST_F(StorageTest, WithoutTheExchangeAChangeBeforeTheCheckIsStillRefused)
{
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    saved(path, "elsewhere");
    SaveOptions options;
    options.useAtomicExchange = false;
    const SaveResult result = saveDatabase(path, database("mine"), m_key, SaveCondition::matching(identity), options);
    EXPECT_EQ(result.error, StorageError::Changed);
    EXPECT_EQ(titleOn(path), "elsewhere");
}

TEST_F(StorageTest, WithoutTheExchangeTheBackupIsStillKept)
{
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    const std::string first = contents(path);
    SaveOptions options;
    options.useAtomicExchange = false;
    const SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::matching(identity), options);
    ASSERT_TRUE(result) << result.detail;
    EXPECT_EQ(titleOn(path), "two");
    EXPECT_EQ(contents(path + ".bak"), first);
    EXPECT_EQ(mode(path + ".bak"), 0600u);
    EXPECT_EQ(names(), (std::vector<std::string>{"db.kdbx", "db.kdbx.bak"}));
}

TEST_F(StorageTest, KeepsTheOriginalsPermissions)
{
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    ASSERT_EQ(::chmod(path.c_str(), 0640), 0);
    const SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::matching(identity));
    ASSERT_TRUE(result) << result.detail;
    EXPECT_EQ(mode(path), 0640u);
    EXPECT_EQ(mode(path + ".bak"), 0600u);
}

TEST_F(StorageTest, WritesThroughASymbolicLink)
{
    fs::create_directory(file("real"));
    const std::string target = file("real/db.kdbx");
    const FileIdentity identity = saved(target, "one");
    const std::string link = file("link.kdbx");
    fs::create_symlink("real/db.kdbx", link);

    const FileRead read = readFile(link);
    ASSERT_TRUE(read);
    EXPECT_TRUE(read.identity.sameContent(identity));
    const SaveResult result = saveDatabase(link, database("two"), m_key, SaveCondition::matching(read.identity));
    ASSERT_TRUE(result) << result.detail;
    EXPECT_EQ(result.path, target);
    EXPECT_TRUE(fs::is_symlink(fs::symlink_status(link)));
    EXPECT_EQ(titleOn(link), "two");
    EXPECT_TRUE(fs::exists(target + ".bak"));
    EXPECT_FALSE(fs::exists(link + ".bak"));
    EXPECT_EQ(backupPath(link), target + ".bak");
}

TEST_F(StorageTest, ABrokenLinkCreatesItsTarget)
{
    const std::string link = file("link.kdbx");
    fs::create_symlink("db.kdbx", link);
    const SaveResult result = saveDatabase(link, database("one"), m_key, SaveCondition::absent());
    ASSERT_TRUE(result) << result.detail;
    EXPECT_TRUE(fs::is_symlink(fs::symlink_status(link)));
    EXPECT_EQ(titleOn(file("db.kdbx")), "one");
}

TEST_F(StorageTest, AReadOnlyDirectoryFailsAndKeepsTheOriginal)
{
    if (::geteuid() == 0)
        GTEST_SKIP() << "Permissions do not bind the superuser";
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    const std::string before = contents(path);
    ASSERT_EQ(::chmod(m_directory.c_str(), 0500), 0);

    const SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::matching(identity));
    EXPECT_EQ(result.error, StorageError::PermissionDenied);
    ::chmod(m_directory.c_str(), 0700);
    EXPECT_EQ(contents(path), before);
    EXPECT_EQ(names(), std::vector<std::string>{"db.kdbx"});
}

TEST_F(StorageTest, AMissingParentIsNotFound)
{
    const SaveResult result = saveDatabase(file("missing/db.kdbx"), database("one"), m_key);
    EXPECT_EQ(result.error, StorageError::NotFound);
    EXPECT_TRUE(names().empty());
}

TEST_F(StorageTest, ADirectoryInTheWayIsRefused)
{
    fs::create_directory(file("db.kdbx"));
    const SaveResult result = saveDatabase(file("db.kdbx"), database("one"), m_key);
    EXPECT_EQ(result.error, StorageError::NotRegularFile);
    EXPECT_EQ(names(), std::vector<std::string>{"db.kdbx"});
}

TEST_F(StorageTest, LeftoversOfACrashedSaveAreLeftAlone)
{
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    const std::string leftover = file(".db.kdbx.0123456789abcdef.tmp");
    writeRaw(leftover, "half a file");

    const SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::matching(identity));
    ASSERT_TRUE(result) << result.detail;
    EXPECT_EQ(titleOn(path), "two");
    EXPECT_EQ(contents(leftover), "half a file");
    EXPECT_EQ(names(), (std::vector<std::string>{".db.kdbx.0123456789abcdef.tmp", "db.kdbx", "db.kdbx.bak"}));
}

TEST_F(StorageTest, ASaveThatDoesNotReadBackNeverReplaces)
{
    const std::string path = file("db.kdbx");
    const FileIdentity identity = saved(path, "one");
    const std::string before = contents(path);
    // A field value no XML document can hold does not read back as written.
    model::Database broken = database("two");
    broken.root.entries.front().setValue("Bad", std::string("a\x01" "b"));
    const SaveResult result = saveDatabase(path, broken, m_key, SaveCondition::matching(identity));
    EXPECT_TRUE(result.error == StorageError::Unverifiable)
        << int(result.error);
    EXPECT_EQ(contents(path), before);
    EXPECT_EQ(names(), std::vector<std::string>{"db.kdbx"});
}

TEST_F(StorageTest, ReadErrorsAreDistinct)
{
    EXPECT_EQ(readFile(file("none")).error, StorageError::NotFound);
    EXPECT_EQ(readFile(file("none/inner")).error, StorageError::NotFound);
    EXPECT_EQ(readFile(m_directory).error, StorageError::NotRegularFile);

    writeRaw(file("big"), std::string(100, 'x'));
    EXPECT_EQ(readFile(file("big"), 99).error, StorageError::TooLarge);
    EXPECT_TRUE(readFile(file("big"), 100));

    if (::geteuid() != 0) {
        ASSERT_EQ(::chmod(file("big").c_str(), 0), 0);
        EXPECT_EQ(readFile(file("big")).error, StorageError::PermissionDenied);
    }
}

TEST_F(StorageTest, StatMatchesOnlyTheFileRead)
{
    const std::string path = file("db.kdbx");
    saved(path, "one");
    const FileRead read = readFile(path);
    ASSERT_TRUE(read);
    EXPECT_TRUE(statMatches(path, read.identity));
    saved(path, "two");
    EXPECT_FALSE(statMatches(path, read.identity));
    ::unlink(path.c_str());
    EXPECT_FALSE(statMatches(path, read.identity));
}

TEST_F(StorageTest, ConflictCopiesNeverOverwrite)
{
    const std::string path = file("db.kdbx");
    saved(path, "one");
    const model::Time now = 1766236800; // 2025-12-20 13:20:00 UTC
    EXPECT_EQ(conflictCopyPath(path, now), file("db.unmerged-2025-12-20T132000Z.kdbx"));

    const SaveResult first = saveConflictCopy(path, database("first"), m_key, now);
    ASSERT_TRUE(first) << first.detail;
    EXPECT_EQ(first.path, file("db.unmerged-2025-12-20T132000Z.kdbx"));
    const SaveResult second = saveConflictCopy(path, database("second"), m_key, now);
    ASSERT_TRUE(second) << second.detail;
    EXPECT_EQ(second.path, file("db.unmerged-2025-12-20T132000Z-2.kdbx"));
    EXPECT_EQ(titleOn(first.path), "first");
    EXPECT_EQ(titleOn(second.path), "second");
    EXPECT_EQ(titleOn(path), "one");
    EXPECT_EQ(mode(first.path), 0600u);
}

TEST_F(StorageTest, EncryptedBytesAreWrittenAsGiven)
{
    const kdbx::Result<std::string> bytes = kdbx::write(database("one"), m_key);
    ASSERT_TRUE(bytes);
    const SaveResult result = saveEncryptedConflictCopy(file("db.kdbx"), *bytes.value, 0);
    ASSERT_TRUE(result) << result.detail;
    EXPECT_EQ(contents(result.path), *bytes.value);
}

TEST_F(StorageTest, ABackupDirectoryTakesThePreviousVersion)
{
    const std::string path = file("db.kdbx");
    const std::string backups = file("state/backups");
    for (const bool exchange : {true, false}) {
        SaveOptions options;
        options.useAtomicExchange = exchange;
        options.backupDirectory = backups;
        const FileIdentity identity = saved(path, "one", options);
        const std::string first = contents(path);
        const SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::matching(identity), options);
        ASSERT_TRUE(result) << result.detail;
        EXPECT_EQ(titleOn(path), "two");

        const std::string backup = backupPath(path, backups);
        EXPECT_EQ(fs::path(backup).parent_path(), fs::path(backups));
        EXPECT_TRUE(fs::path(backup).filename().string().starts_with("db.kdbx."));
        EXPECT_TRUE(backup.ends_with(".bak"));
        EXPECT_EQ(contents(backup), first) << exchange;
        EXPECT_EQ(mode(backup), 0600u);
        EXPECT_EQ(mode(file("state")), 0700u);
        EXPECT_EQ(mode(backups), 0700u);
        // Nothing beside the database: no backup, no temporary file.
        EXPECT_EQ(names(), (std::vector<std::string>{"db.kdbx", "state"})) << exchange;
        EXPECT_EQ(std::distance(fs::directory_iterator(backups), fs::directory_iterator()), 1);
    }
}

TEST_F(StorageTest, BackupsOfDatabasesOfOneNameKeepApart)
{
    fs::create_directory(file("a"));
    fs::create_directory(file("b"));
    const std::string backups = file("backups");
    EXPECT_NE(backupPath(file("a/db.kdbx"), backups), backupPath(file("b/db.kdbx"), backups));
    EXPECT_EQ(backupPath(file("a/db.kdbx"), backups), backupPath(file("a/../a/db.kdbx"), backups));
    EXPECT_EQ(backupPath(file("a/db.kdbx"), backups + "/"), backupPath(file("a/db.kdbx"), backups));
    EXPECT_EQ(backupPath(file("a/db.kdbx")), file("a/db.kdbx.bak"));

    SaveOptions options;
    options.backupDirectory = backups;
    for (const char* directory : {"a", "b"}) {
        const std::string path = file(std::string(directory) + "/db.kdbx");
        const FileIdentity identity = saved(path, directory, options);
        ASSERT_TRUE(saveDatabase(path, database("next"), m_key, SaveCondition::matching(identity), options));
    }
    EXPECT_EQ(titleOn(backupPath(file("a/db.kdbx"), backups)), "a");
    EXPECT_EQ(titleOn(backupPath(file("b/db.kdbx"), backups)), "b");
}

// The backup directory may be on another file system, where no rename from
// the database's directory reaches.
TEST_F(StorageTest, ABackupDirectoryOnAnotherFileSystem)
{
    std::string pattern = "/dev/shm/passwords-backups-XXXXXX";
    if (!fs::is_directory("/dev/shm") || !mkdtemp(pattern.data()))
        GTEST_SKIP() << "no second file system to test with";
    const std::string other = pattern;
    struct stat here{};
    struct stat there{};
    ::stat(m_directory.c_str(), &here);
    ::stat(other.c_str(), &there);
    if (here.st_dev == there.st_dev) {
        fs::remove_all(other);
        GTEST_SKIP() << "the scratch directories share a file system";
    }

    const std::string path = file("db.kdbx");
    const std::string backups = other + "/backups";
    for (const bool exchange : {true, false}) {
        SaveOptions options;
        options.useAtomicExchange = exchange;
        options.backupDirectory = backups;
        const FileIdentity identity = saved(path, "one", options);
        const std::string first = contents(path);
        const SaveResult result = saveDatabase(path, database("two"), m_key, SaveCondition::matching(identity), options);
        EXPECT_TRUE(result) << result.detail;
        EXPECT_EQ(titleOn(path), "two");
        EXPECT_EQ(contents(backupPath(path, backups)), first) << exchange;
        EXPECT_EQ(mode(backupPath(path, backups)), 0600u);
        EXPECT_EQ(names(), std::vector<std::string>{"db.kdbx"}) << exchange;
    }

    // A replacement by another program is still bounced back, and nothing
    // of ours is left behind.
    SaveOptions options;
    options.backupDirectory = backups;
    const FileIdentity identity = saved(path, "one", options);
    options.beforeReplace = [&] {
        SaveOptions plain;
        plain.backupDirectory = backups;
        saved(path, "elsewhere", plain);
    };
    const SaveResult result = saveDatabase(path, database("mine"), m_key, SaveCondition::matching(identity), options);
    EXPECT_EQ(result.error, StorageError::Changed);
    EXPECT_EQ(titleOn(path), "elsewhere");
    EXPECT_EQ(names(), std::vector<std::string>{"db.kdbx"});
    fs::remove_all(other);
}
