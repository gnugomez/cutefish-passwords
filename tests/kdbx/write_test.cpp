// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/kdbx.h"
#include "kdbx/outer_header.h"
#include "support.h"

#include <gtest/gtest.h>

#include <chrono>

using namespace passwords;
using namespace passwords::kdbx;

static std::string written(const model::Database& database, const TransformedKey& key)
{
    const Result<std::string> file = write(database, key);
    EXPECT_TRUE(file) << file.error.detail;
    return file.value.value_or(std::string());
}

static model::Database minimal()
{
    model::Database database;
    database.formatMinorVersion = 0;
    database.root.uuid = test::uuid(1);
    database.root.name = "Root";
    model::Entry entry;
    entry.uuid = test::uuid(2);
    entry.setValue(model::fields::Title, "Only");
    entry.setValue(model::fields::Password, "secret", true);
    database.root.entries.push_back(entry);
    return database;
}

TEST(WriteTest, EveryWriteTakesNewSeedsAndNonces)
{
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    const model::Database database = test::sampleDatabase();
    const std::string a = written(database, key);
    const std::string b = written(database, key);
    const OuterHeader headerA = parseOuterHeader(a);
    const OuterHeader headerB = parseOuterHeader(b);
    EXPECT_NE(headerA.masterSeed, headerB.masterSeed);
    EXPECT_NE(headerA.encryptionIv, headerB.encryptionIv);
    EXPECT_EQ(headerA.kdf.seed, key.kdf.seed);
    EXPECT_EQ(headerA.kdf.iterations, key.kdf.iterations);
    EXPECT_NE(a.substr(a.size() - 200), b.substr(b.size() - 200));
}

TEST(WriteTest, DoesNotRunTheKdf)
{
    TransformedKey key = test::fastKey(KdfType::AesKdf);
    // Deriving with these takes far longer than the time allowed below.
    key.kdf.iterations = 1ull << 32;
    const auto start = std::chrono::steady_clock::now();
    const std::string file = written(minimal(), key);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    EXPECT_LT(elapsed, std::chrono::seconds(2));
    EXPECT_EQ(readKdfParameters(file).value->iterations, 1ull << 32);
    const Result<model::Database> again = read(file, key);
    ASSERT_TRUE(again) << again.error.detail;
}

TEST(WriteTest, MinorVersionRisesOnlyWhenNeeded)
{
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    model::Database database = minimal();
    EXPECT_EQ(parseOuterHeader(written(database, key)).minorVersion, 0);

    database.root.entries[0].qualityCheck = false;
    EXPECT_EQ(parseOuterHeader(written(database, key)).minorVersion, 1);

    database = minimal();
    database.root.tags = {"tag"};
    EXPECT_EQ(parseOuterHeader(written(database, key)).minorVersion, 1);

    database = minimal();
    database.meta.customIcons.push_back({test::uuid(9), "png", "named", std::nullopt});
    EXPECT_EQ(parseOuterHeader(written(database, key)).minorVersion, 1);

    database = minimal();
    database.formatMinorVersion = 1;
    EXPECT_EQ(parseOuterHeader(written(database, key)).minorVersion, 1);
    const Result<model::Database> again = read(written(database, key), key);
    ASSERT_TRUE(again);
    EXPECT_EQ(again.value->formatMinorVersion, 1);
}

TEST(WriteTest, KeepsPublicCustomDataAndRefusesBadData)
{
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    const model::Database sample = test::sampleDatabase();
    EXPECT_EQ(parseOuterHeader(written(sample, key)).publicCustomData, sample.publicCustomData);

    model::Database bad = minimal();
    bad.publicCustomData = "not a dictionary";
    EXPECT_EQ(write(bad, key).error.code, ErrorCode::Corrupted);
}

TEST(WriteTest, RefusesKeptXmlThatIsNotWellFormed)
{
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    model::Database database = minimal();
    database.root.entries[0].unknown.push_back({"<Broken>"});
    EXPECT_EQ(write(database, key).error.code, ErrorCode::Corrupted);
}

TEST(WriteTest, RefusesKdfParametersItCouldNotReadBack)
{
    TransformedKey key = test::fastKey(KdfType::Argon2d);
    key.kdf.memoryBytes = 0;
    EXPECT_EQ(write(minimal(), key).error.code, ErrorCode::UnsupportedKdf);
}

TEST(WriteTest, DropsCharactersXmlCannotCarryOutsideProtectedValues)
{
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    model::Database database = minimal();
    database.root.entries[0].setValue(model::fields::Notes, "a\x01" "b");
    database.root.entries[0].setValue("Protected control", "c\x01" "d", true);
    const Result<model::Database> again = read(written(database, key), key);
    ASSERT_TRUE(again) << again.error.detail;
    EXPECT_EQ(again.value->root.entries[0].value(model::fields::Notes), "ab");
    EXPECT_EQ(again.value->root.entries[0].value("Protected control"), "c\x01" "d");
}

TEST(WriteTest, EmptyDatabase)
{
    const TransformedKey key = test::fastKey(KdfType::Argon2id);
    model::Database database;
    for (const model::Cipher cipher : {model::Cipher::Aes256, model::Cipher::ChaCha20, model::Cipher::Twofish}) {
        database.cipher = cipher;
        const Result<model::Database> again = read(written(database, key), key);
        ASSERT_TRUE(again) << again.error.detail;
        EXPECT_TRUE(*again.value == database);
    }
}
