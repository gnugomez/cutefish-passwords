// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "crafted.h"
#include "kdbx/kdbx.h"
#include "support.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::kdbx;

static CompositeKey fixtureKey(std::string_view keyFile, bool withPassword)
{
    CompositeKey key;
    if (withPassword)
        key.setPassword(test::FixturePassword);
    if (!keyFile.empty()) {
        EXPECT_TRUE(key.setKeyFile(test::fixture(keyFile)));
    }
    return key;
}

static model::Database writtenAndRead(const model::Database& database, const TransformedKey& key)
{
    const Result<std::string> file = write(database, key);
    EXPECT_TRUE(file) << file.error.detail;
    if (!file)
        return {};
    const Result<model::Database> again = read(*file.value, key);
    EXPECT_TRUE(again) << again.error.detail;
    return again ? std::move(*again.value) : model::Database();
}

TEST(RoundTripTest, EveryFixtureIsLossless)
{
    struct Fixture
    {
        const char* file;
        const char* keyFile;
        bool withPassword;
    };
    for (const Fixture& fixture : {Fixture{"password.kdbx", "", true}, Fixture{"password-keyfile.kdbx", "password-keyfile.keyx", true},
                                   Fixture{"keyfile-raw32.kdbx", "keyfile-raw32.key", false},
                                   Fixture{"keyfile-hex64.kdbx", "keyfile-hex64.key", false},
                                   Fixture{"keyfile-hashed.kdbx", "keyfile-hashed.key", false},
                                   Fixture{"keyfile-xml1.kdbx", "keyfile-xml1.key", false},
                                   Fixture{"chacha20-argon2id-uncompressed.kdbx", "", true},
                                   Fixture{"twofish-argon2d.kdbx", "", true}, Fixture{"chacha20-aeskdf.kdbx", "", true}}) {
        SCOPED_TRACE(fixture.file);
        const Result<Opened> opened = read(test::fixture(fixture.file), fixtureKey(fixture.keyFile, fixture.withPassword));
        ASSERT_TRUE(opened) << opened.error.detail;
        const model::Database again = writtenAndRead(opened.value->database, opened.value->key);
        EXPECT_TRUE(again == opened.value->database);

        // Through the composite key too, so the header's KDF parameters are
        // the ones read.
        const Result<std::string> file = write(opened.value->database, opened.value->key);
        ASSERT_TRUE(file);
        const Result<Opened> reopened = read(*file.value, fixtureKey(fixture.keyFile, fixture.withPassword));
        ASSERT_TRUE(reopened) << reopened.error.detail;
        EXPECT_TRUE(reopened.value->database == opened.value->database);
        EXPECT_EQ(reopened.value->key.key, opened.value->key.key);
    }
}

TEST(RoundTripTest, SampleThroughEveryCipherKdfAndCompression)
{
    const model::Database sample = test::sampleDatabase();
    for (const KdfType kdf : {KdfType::Argon2d, KdfType::Argon2id, KdfType::AesKdf}) {
        const TransformedKey key = test::fastKey(kdf);
        for (const model::Cipher cipher : {model::Cipher::Aes256, model::Cipher::ChaCha20, model::Cipher::Twofish}) {
            for (const model::Compression compression : {model::Compression::None, model::Compression::Gzip}) {
                SCOPED_TRACE(testing::Message() << int(kdf) << " " << int(cipher) << " " << int(compression));
                model::Database database = sample;
                database.cipher = cipher;
                database.compression = compression;
                const model::Database again = writtenAndRead(database, key);
                EXPECT_TRUE(again == database);
                EXPECT_EQ(again.cipher, cipher);
                EXPECT_EQ(again.compression, compression);
            }
        }
    }
}

TEST(RoundTripTest, SampleReadsBackThroughTheCompositeKey)
{
    const model::Database sample = test::sampleDatabase();
    const TransformedKey key = test::fastKey(KdfType::Argon2id);
    const Result<std::string> file = write(sample, key);
    ASSERT_TRUE(file);
    const Result<Opened> opened = read(*file.value, test::passwordKey());
    ASSERT_TRUE(opened) << opened.error.detail;
    EXPECT_TRUE(opened.value->database == sample);
    EXPECT_EQ(opened.value->key.kdf.type, KdfType::Argon2id);
    EXPECT_EQ(opened.value->key.kdf.seed, key.kdf.seed);
    EXPECT_EQ(opened.value->key.kdf.memoryBytes, key.kdf.memoryBytes);
    EXPECT_EQ(opened.value->key.kdf.parallelism, key.kdf.parallelism);
    EXPECT_EQ(opened.value->key.kdf.iterations, key.kdf.iterations);
    EXPECT_EQ(opened.value->key.key, key.key);
    EXPECT_EQ(read(*file.value, test::passwordKey("nope")).error.code, ErrorCode::WrongKey);
}

TEST(RoundTripTest, UnknownElementsSurviveFromTheModel)
{
    const model::Database sample = test::sampleDatabase();
    const model::Database again = writtenAndRead(sample, test::fastKey(KdfType::AesKdf));
    EXPECT_EQ(again.meta.unknown, sample.meta.unknown);
    EXPECT_EQ(again.unknownRootChildren, sample.unknownRootChildren);
    const model::Entry* login = test::findEntry(again.root, "Login");
    ASSERT_TRUE(login);
    ASSERT_EQ(login->unknown.size(), 1u);
    EXPECT_EQ(login->unknown[0].xml, "<FutureEntry><Secret Protected=\"True\">hidden in unknown</Secret></FutureEntry>");
    ASSERT_EQ(login->history.size(), 3u);
    EXPECT_EQ(login->history[2].unknown[0].xml, "<FutureHistory Protected=\"True\">older 2</FutureHistory>");
    EXPECT_EQ(login->history[1].value(model::fields::Password), "old password 1");
}

TEST(RoundTripTest, UnknownElementsSurviveFromTheFile)
{
    const char* xml = R"(<KeePassFile>
  <Meta>
    <Generator>other</Generator>
    <FutureMeta a="b"><Deep><Deeper>x</Deeper></Deep></FutureMeta>
    <MemoryProtection><ProtectTitle>True</ProtectTitle><FutureProtection>1</FutureProtection></MemoryProtection>
  </Meta>
  <FutureTopLevel>top</FutureTopLevel>
  <Root>
    <Group>
      <UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID>
      <Name>Root</Name>
      <FutureGroupField>g</FutureGroupField>
      <Entry>
        <UUID>ICEiIyQlJicoKSorLC0uLw==</UUID>
        <Times><CreationTime>2020-01-01T00:00:00Z</CreationTime><FutureTime>t</FutureTime></Times>
        <String><Key>Title</Key><Value>First</Value></String>
        <String><Key>Password</Key><Value Protected="True">pass one</Value></String>
        <FutureSecret Protected="True">unknown secret</FutureSecret>
        <History>
          <Entry>
            <UUID>ICEiIyQlJicoKSorLC0uLw==</UUID>
            <String><Key>Password</Key><Value Protected="True">old pass</Value></String>
          </Entry>
        </History>
      </Entry>
      <Entry>
        <UUID>MDEyMzQ1Njc4OTo7PD0+Pw==</UUID>
        <String><Key>Title</Key><Value>Second</Value></String>
        <String><Key>Password</Key><Value Protected="True">pass two</Value></String>
      </Entry>
    </Group>
    <Group><Name>Second root group</Name></Group>
    <DeletedObjects><DeletedObject><UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID><DeletionTime>APeRdw4AAAA=</DeletionTime></DeletedObject></DeletedObjects>
  </Root>
</KeePassFile>)";
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    const Result<model::Database> read1 = read(test::craftFile(xml, key), key);
    ASSERT_TRUE(read1) << read1.error.detail;
    const model::Database& database = *read1.value;

    EXPECT_EQ(database.meta.generator, "other");
    EXPECT_TRUE(database.meta.memoryProtection.title);
    EXPECT_EQ(database.meta.unknown,
              (std::vector<model::UnknownElement>{{"<FutureMeta a=\"b\"><Deep><Deeper>x</Deeper></Deep></FutureMeta>"},
                                                  {"<FutureProtection>1</FutureProtection>"}}));
    EXPECT_EQ(database.unknownRootChildren,
              (std::vector<model::UnknownElement>{{"<FutureTopLevel>top</FutureTopLevel>"},
                                                  {"<Group><Name>Second root group</Name></Group>"}}));
    EXPECT_EQ(database.root.unknown, (std::vector<model::UnknownElement>{{"<FutureGroupField>g</FutureGroupField>"}}));
    ASSERT_EQ(database.root.entries.size(), 2u);
    const model::Entry& first = database.root.entries[0];
    EXPECT_EQ(first.times.creation, 1577836800);
    EXPECT_EQ(first.value(model::fields::Password), "pass one");
    EXPECT_EQ(first.unknown, (std::vector<model::UnknownElement>{{"<FutureTime>t</FutureTime>"},
                                                                 {"<FutureSecret Protected=\"True\">unknown secret</FutureSecret>"}}));
    ASSERT_EQ(first.history.size(), 1u);
    EXPECT_EQ(first.history[0].value(model::fields::Password), "old pass");
    EXPECT_EQ(database.root.entries[1].value(model::fields::Password), "pass two");
    ASSERT_EQ(database.deletedObjects.size(), 1u);
    EXPECT_EQ(database.deletedObjects[0].deletionTime, 0);

    const model::Database again = writtenAndRead(database, key);
    EXPECT_TRUE(again == database);
}

TEST(RoundTripTest, SalsaInnerStreamIsRead)
{
    const char* xml = R"(<KeePassFile><Root><Group><Name>R</Name><Entry>
        <String><Key>Password</Key><Value Protected="True">one</Value></String>
        <String><Key>Other</Key><Value Protected="True">two</Value></String>
        </Entry></Group></Root></KeePassFile>)";
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    test::CraftOptions options;
    options.innerStreamId = 2;
    options.cipher = model::Cipher::Twofish;
    options.compression = model::Compression::None;
    const Result<model::Database> database = read(test::craftFile(xml, key, options), key);
    ASSERT_TRUE(database) << database.error.detail;
    ASSERT_EQ(database.value->root.entries.size(), 1u);
    EXPECT_EQ(database.value->root.entries[0].value(model::fields::Password), "one");
    EXPECT_EQ(database.value->root.entries[0].value("Other"), "two");
}

TEST(RoundTripTest, AttachmentsArePooledOncePerContent)
{
    const model::Database sample = test::sampleDatabase();
    const model::Database again = writtenAndRead(sample, test::fastKey(KdfType::AesKdf));
    const model::Entry* login = test::findEntry(again.root, "Login");
    const model::Entry* plain = test::findEntry(again.root, "Plain");
    ASSERT_TRUE(login && plain);
    EXPECT_EQ(login->attachments[0].data, plain->attachments[0].data);
    EXPECT_EQ(login->attachments[0].data, login->history[0].attachments[0].data);
    EXPECT_NE(login->attachments[0].data, login->attachments[1].data);
    ASSERT_EQ(login->history[1].attachments.size(), 2u);
    EXPECT_EQ(*login->history[1].attachments[1].data, "history only");
    EXPECT_TRUE(login->attachments[1].isProtected);
}

TEST(RoundTripTest, MisplacedElementsNamedLikeAParentFieldAreNotMovedUp)
{
    const char* xml = R"(<KeePassFile><Root><Group><Name>R</Name><Entry>
        <BackgroundColor>#00FF00</BackgroundColor>
        <Times><BackgroundColor>#FF0000</BackgroundColor><FutureTime>t</FutureTime></Times>
        <String><Key>Title</Key><Value>T</Value><String>nested</String></String>
        </Entry></Group></Root>
        <DeletedObjects><DeletedObject/></DeletedObjects></KeePassFile>)";
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    const Result<model::Database> database = read(test::craftFile(xml, key), key);
    ASSERT_TRUE(database) << database.error.detail;
    ASSERT_EQ(database.value->root.entries.size(), 1u);
    const model::Entry& entry = database.value->root.entries[0];
    EXPECT_EQ(entry.backgroundColor, "#00FF00");
    EXPECT_EQ(entry.unknown, (std::vector<model::UnknownElement>{{"<FutureTime>t</FutureTime>"}}));
    EXPECT_TRUE(database.value->unknownRootChildren.empty());

    const model::Database again = writtenAndRead(*database.value, key);
    EXPECT_TRUE(again == *database.value);
}
