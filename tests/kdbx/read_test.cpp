// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/kdbx.h"
#include "support.h"

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::kdbx;

// The interoperability fixtures were made by an independent implementation:
// a database imported from XML, then edited entry by entry, given
// attachments, a nested group, a moved entry and one moved to the recycle bin.

static model::Database openFixture(std::string_view name)
{
    Result<Opened> opened = read(test::fixture(name), test::passwordKey());
    EXPECT_TRUE(opened) << name << ": " << opened.error.detail;
    return opened ? std::move(opened.value->database) : model::Database();
}

TEST(ReadTest, PasswordFixtureHeader)
{
    const std::string file = test::fixture("password.kdbx");
    const Result<KdfParameters> parameters = readKdfParameters(file);
    ASSERT_TRUE(parameters) << parameters.error.detail;
    EXPECT_EQ(parameters.value->type, KdfType::AesKdf);
    EXPECT_EQ(parameters.value->seed.size(), 32u);
    EXPECT_GT(parameters.value->iterations, 1000u);

    const model::Database database = openFixture("password.kdbx");
    EXPECT_EQ(database.cipher, model::Cipher::Aes256);
    EXPECT_EQ(database.compression, model::Compression::Gzip);
    EXPECT_EQ(database.formatMinorVersion, 1);
}

TEST(ReadTest, PasswordFixtureMeta)
{
    const model::Database database = openFixture("password.kdbx");
    EXPECT_EQ(database.meta.generator, "handmade");
    EXPECT_EQ(database.meta.databaseName, "Interop");
    EXPECT_EQ(database.meta.databaseDescription, "Interoperability fixture");
    EXPECT_EQ(database.meta.defaultUserName, "alice");
    EXPECT_TRUE(database.meta.memoryProtection.password);
    EXPECT_FALSE(database.meta.memoryProtection.title);
    EXPECT_TRUE(database.meta.recycleBinEnabled);
    EXPECT_TRUE(database.meta.settingsChanged.has_value());
    bool foundCustomData = false;
    for (const model::CustomDataItem& item : database.meta.customData) {
        if (item.key == "fixture.kind") {
            EXPECT_EQ(item.value, "interoperability");
            foundCustomData = true;
        }
    }
    EXPECT_TRUE(foundCustomData);
}

TEST(ReadTest, PasswordFixtureTree)
{
    const model::Database database = openFixture("password.kdbx");
    const model::Group& root = database.root;
    EXPECT_EQ(root.name, "Root");
    const model::Group* personal = test::findGroup(root, "Personal");
    const model::Group* banking = test::findGroup(root, "Banking");
    const model::Group* cards = test::findGroup(root, "Cards");
    const model::Group* work = test::findGroup(root, "Work");
    const model::Group* recycle = test::findGroup(root, "Recycle Bin");
    ASSERT_TRUE(personal && banking && cards && work && recycle);
    ASSERT_EQ(personal->groups.size(), 1u);
    EXPECT_EQ(&personal->groups[0], banking);
    ASSERT_EQ(banking->groups.size(), 1u);
    EXPECT_EQ(&banking->groups[0], cards);
    EXPECT_TRUE(banking->entries.empty());
    ASSERT_EQ(cards->entries.size(), 1u);
    EXPECT_EQ(cards->entries[0].value(model::fields::Title), "Bank");
    EXPECT_EQ(database.meta.recycleBinUuid, recycle->uuid);

    ASSERT_EQ(recycle->entries.size(), 1u);
    const model::Entry& old = recycle->entries[0];
    EXPECT_EQ(old.value(model::fields::Title), "Old account");
    EXPECT_EQ(old.value(model::fields::Password), "gone");
    EXPECT_EQ(old.previousParentGroup, work->uuid);
}

TEST(ReadTest, PasswordFixtureEntryFields)
{
    const model::Database database = openFixture("password.kdbx");
    const model::Entry* mail = test::findEntry(database.root, "Mail");
    ASSERT_TRUE(mail);
    EXPECT_EQ(mail->value(model::fields::UserName), "alice@example.org");
    EXPECT_EQ(mail->value(model::fields::Password), "s3cret & <sharp> \"quoted\" \xC3\xBC\xE2\x82\xAC\xF0\x9F\x98\x80");
    EXPECT_TRUE(mail->field(model::fields::Password)->isProtected);
    EXPECT_EQ(mail->value(model::fields::Url), "https://mail.example.org/login");
    EXPECT_EQ(mail->value(model::fields::Notes), "First line\nSecond line\twith tab");
    EXPECT_EQ(mail->value("PIN"), "8642");
    EXPECT_TRUE(mail->field("PIN")->isProtected);
    EXPECT_EQ(mail->value("Account number"), "NL00 BANK 0123 4567 89");
    EXPECT_FALSE(mail->field("Account number")->isProtected);
    EXPECT_EQ(mail->value(model::fields::Otp),
              "otpauth://totp/Example:alice@example.org?secret=JBSWY3DPEHPK3PXP&issuer=Example&period=30&digits=6");
    EXPECT_TRUE(mail->field(model::fields::Otp)->isProtected);
    EXPECT_EQ(mail->tags, (std::vector<std::string>{"mail", "personal"}));
    EXPECT_FALSE(mail->field(model::fields::UserName)->isProtected);
}

TEST(ReadTest, PasswordFixtureAttachments)
{
    const model::Database database = openFixture("password.kdbx");
    const model::Entry* mail = test::findEntry(database.root, "Mail");
    const model::Entry* vpn = test::findEntry(database.root, "VPN");
    const model::Entry* bank = test::findEntry(database.root, "Bank");
    ASSERT_TRUE(mail && vpn && bank);

    ASSERT_EQ(mail->attachments.size(), 1u);
    EXPECT_EQ(mail->attachments[0].name, "note.txt");
    EXPECT_EQ(*mail->attachments[0].data, test::fixture("note.txt"));
    ASSERT_EQ(vpn->attachments.size(), 1u);
    EXPECT_EQ(vpn->attachments[0].name, "config.bin");
    EXPECT_EQ(*vpn->attachments[0].data, test::fixture("blob.bin"));
    ASSERT_EQ(bank->attachments.size(), 1u);
    EXPECT_EQ(bank->attachments[0].name, "same.txt");
    // One pool item for the same content, so one shared buffer.
    EXPECT_EQ(bank->attachments[0].data, mail->attachments[0].data);
}

TEST(ReadTest, PasswordFixtureHistoryKeepsProtectedValuesInOrder)
{
    const model::Database database = openFixture("password.kdbx");
    const model::Entry* vpn = test::findEntry(database.root, "VPN");
    ASSERT_TRUE(vpn);
    EXPECT_EQ(vpn->value(model::fields::UserName), "alice.smith");
    EXPECT_EQ(vpn->value(model::fields::Url), "https://vpn.example.com");
    EXPECT_EQ(vpn->value(model::fields::Password), "v2-pass");
    ASSERT_GE(vpn->history.size(), 3u);

    const model::Entry& first = vpn->history[0];
    EXPECT_EQ(first.value(model::fields::UserName), "a.smith");
    EXPECT_EQ(first.value(model::fields::Password), "v1");
    EXPECT_EQ(first.uuid, vpn->uuid);
    EXPECT_EQ(vpn->history[1].value(model::fields::UserName), "alice.smith");
    EXPECT_EQ(vpn->history[1].value(model::fields::Url), "");
    EXPECT_EQ(vpn->history[2].value(model::fields::Url), "https://vpn.example.com");
    EXPECT_EQ(vpn->history[2].value(model::fields::Password), "v1");
    for (const model::Entry& item : vpn->history)
        EXPECT_TRUE(item.history.empty());

    const model::Entry* mail = test::findEntry(database.root, "Mail");
    ASSERT_TRUE(mail);
    ASSERT_FALSE(mail->history.empty());
    EXPECT_EQ(mail->history[0].value("PIN"), "8642");
    EXPECT_EQ(mail->history[0].value(model::fields::Otp), mail->value(model::fields::Otp));
}

TEST(ReadTest, WrongPasswordIsWrongKey)
{
    const Result<Opened> opened = read(test::fixture("password.kdbx"), test::passwordKey("wrong"));
    EXPECT_FALSE(opened);
    EXPECT_EQ(opened.error.code, ErrorCode::WrongKey);
}

TEST(ReadTest, PasswordAndKeyFile)
{
    const std::string file = test::fixture("password-keyfile.kdbx");
    CompositeKey key = test::passwordKey();
    ASSERT_TRUE(key.setKeyFile(test::fixture("password-keyfile.keyx")));
    const Result<Opened> opened = read(file, key);
    ASSERT_TRUE(opened) << opened.error.detail;
    const model::Entry* site = test::findEntry(opened.value->database.root, "Site");
    ASSERT_TRUE(site);
    EXPECT_EQ(site->value(model::fields::UserName), "bob");
    EXPECT_EQ(site->value(model::fields::Url), "https://example.net");
    ASSERT_EQ(site->attachments.size(), 1u);
    EXPECT_EQ(*site->attachments[0].data, test::fixture("note.txt"));

    EXPECT_EQ(read(file, test::passwordKey()).error.code, ErrorCode::WrongKey);
    CompositeKey keyFileOnly;
    keyFileOnly.setKeyFile(test::fixture("password-keyfile.keyx"));
    EXPECT_EQ(read(file, keyFileOnly).error.code, ErrorCode::WrongKey);
}

TEST(ReadTest, EveryKeyFileFormat)
{
    for (const char* name : {"raw32", "hex64", "hashed", "xml1"}) {
        const std::string base = std::string("keyfile-") + name;
        CompositeKey key;
        ASSERT_TRUE(key.setKeyFile(test::fixture(base + ".key"))) << name;
        const Result<Opened> opened = read(test::fixture(base + ".kdbx"), key);
        ASSERT_TRUE(opened) << name << ": " << opened.error.detail;
        const std::string title = std::string("Entry ") + (std::string(name) == "hashed" ? "any" : std::string(name) == "xml1" ? "v1" : name);
        const model::Entry* entry = test::findEntry(opened.value->database.root, title);
        ASSERT_TRUE(entry) << name;

        CompositeKey withPassword = test::passwordKey();
        withPassword.setKeyFile(test::fixture(base + ".key"));
        EXPECT_EQ(read(test::fixture(base + ".kdbx"), withPassword).error.code, ErrorCode::WrongKey) << name;
    }
}

TEST(ReadTest, OlderFormatIsUnsupported)
{
    const std::string file = test::fixture("format3.kdbx");
    EXPECT_EQ(readKdfParameters(file).error.code, ErrorCode::UnsupportedVersion);
    EXPECT_EQ(read(file, test::passwordKey()).error.code, ErrorCode::UnsupportedVersion);

    std::string newer = test::fixture("password.kdbx");
    newer[10] = 5;
    EXPECT_EQ(readKdfParameters(newer).error.code, ErrorCode::UnsupportedVersion);
    std::string kdb = newer;
    kdb[4] = char(0x65);
    EXPECT_EQ(readKdfParameters(kdb).error.code, ErrorCode::UnsupportedVersion);
}

TEST(ReadTest, OtherBytesAreNotKdbx)
{
    for (const std::string& bytes : {std::string(), std::string("hello"), std::string("PK\x03\x04 zip file contents"),
                                     std::string(100, '\0')}) {
        EXPECT_EQ(readKdfParameters(bytes).error.code, ErrorCode::NotKdbx);
        EXPECT_EQ(read(bytes, test::passwordKey()).error.code, ErrorCode::NotKdbx);
    }
}

TEST(ReadTest, OpenedKeyReadsAgainWithoutDeriving)
{
    const std::string file = test::fixture("password.kdbx");
    const Result<Opened> opened = read(file, test::passwordKey());
    ASSERT_TRUE(opened);
    const Result<model::Database> again = read(file, opened.value->key);
    ASSERT_TRUE(again) << again.error.detail;
    EXPECT_EQ(*again.value, opened.value->database);
}

// Written by this code with each cipher and KDF, then edited and saved by an
// independent implementation, which kept the cipher, KDF and compression.
TEST(ReadTest, CiphersAndKdfsSavedByAnIndependentImplementation)
{
    struct Fixture
    {
        const char* file;
        model::Cipher cipher;
        KdfType kdf;
        model::Compression compression;
    };
    for (const Fixture& fixture : {Fixture{"chacha20-argon2id-uncompressed.kdbx", model::Cipher::ChaCha20, KdfType::Argon2id,
                                           model::Compression::None},
                                   Fixture{"twofish-argon2d.kdbx", model::Cipher::Twofish, KdfType::Argon2d, model::Compression::Gzip},
                                   Fixture{"chacha20-aeskdf.kdbx", model::Cipher::ChaCha20, KdfType::AesKdf, model::Compression::Gzip}}) {
        SCOPED_TRACE(fixture.file);
        const Result<Opened> opened = read(test::fixture(fixture.file), test::passwordKey());
        ASSERT_TRUE(opened) << opened.error.detail;
        const model::Database& database = opened.value->database;
        EXPECT_EQ(database.cipher, fixture.cipher);
        EXPECT_EQ(database.compression, fixture.compression);
        EXPECT_EQ(opened.value->key.kdf.type, fixture.kdf);

        const model::Entry* added = test::findEntry(database.root, "Added by other");
        ASSERT_TRUE(added);
        EXPECT_EQ(added->value(model::fields::UserName), "added-user");

        const model::Entry* coded = test::findEntry(database.root, "Coded");
        ASSERT_TRUE(coded);
        EXPECT_EQ(coded->value(model::fields::UserName), "dave2");
        EXPECT_EQ(coded->value("Secret field"), "very hidden");
        EXPECT_TRUE(coded->field("Secret field")->isProtected);
        EXPECT_EQ(coded->value(model::fields::Otp), "otpauth://totp/X:dave?secret=JBSWY3DPEHPK3PXP&issuer=X");
        ASSERT_EQ(coded->history.size(), 3u);
        EXPECT_EQ(coded->history[0].value(model::fields::Password), "old-0");
        EXPECT_EQ(coded->history[1].value(model::fields::Password), "old-1");
        EXPECT_EQ(coded->history[2].value(model::fields::UserName), "dave");
        ASSERT_EQ(coded->attachments.size(), 2u);
        EXPECT_EQ(*coded->attachments[0].data, "attachment from code\n");
        EXPECT_EQ(coded->attachments[1].data->size(), 5000u);

        const model::Entry* second = test::findEntry(database.root, "Second");
        ASSERT_TRUE(second);
        EXPECT_EQ(second->attachments[0].data, coded->attachments[0].data);
    }
}
