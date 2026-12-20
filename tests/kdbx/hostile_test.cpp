// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "crafted.h"
#include "kdbx/kdbx.h"
#include "kdbx/outer_header.h"
#include "kdbx/xml_node.h"
#include "support.h"

#include <gtest/gtest.h>

#include <random>

using namespace passwords;
using namespace passwords::kdbx;

// Opens with the key already derived, so that thousands of damaged copies
// cost no key derivation each.
static Result<model::Database> attempt(std::string_view file, const TransformedKey& key)
{
    readKdfParameters(file);
    return read(file, key);
}

static TransformedKey fixtureKey(const std::string& file)
{
    const Result<Opened> opened = read(file, test::passwordKey());
    EXPECT_TRUE(opened) << opened.error.detail;
    return opened ? opened.value->key : TransformedKey();
}

TEST(HostileTest, EveryTruncationFails)
{
    const std::string file = test::fixture("password.kdbx");
    const TransformedKey key = fixtureKey(file);
    for (size_t length = 0; length < file.size(); ++length) {
        const Result<model::Database> result = attempt(std::string_view(file).substr(0, length), key);
        ASSERT_FALSE(result) << length;
        ASSERT_NE(result.error.code, ErrorCode::None);
    }
}

TEST(HostileTest, EveryTruncationOfAWrittenFileFails)
{
    const TransformedKey key = test::fastKey(KdfType::Argon2id);
    model::Database database = test::sampleDatabase();
    database.cipher = model::Cipher::ChaCha20;
    const Result<std::string> file = write(database, key);
    ASSERT_TRUE(file);
    for (size_t length = 0; length < file.value->size(); ++length)
        ASSERT_FALSE(attempt(std::string_view(*file.value).substr(0, length), key)) << length;
}

TEST(HostileTest, FlippedBytesFail)
{
    const std::string file = test::fixture("password.kdbx");
    const TransformedKey key = fixtureKey(file);
    const OuterHeader header = parseOuterHeader(file);
    for (size_t position = 0; position < file.size(); ++position) {
        for (const uint8_t mask : {uint8_t(0x01), uint8_t(0x80)}) {
            std::string damaged = file;
            damaged[position] = char(damaged[position] ^ mask);
            const Result<model::Database> result = attempt(damaged, key);
            ASSERT_FALSE(result) << position;
            // Past the header's own hash and HMAC, only the blocks remain.
            if (position >= header.bytes.size() + 64) {
                ASSERT_EQ(result.error.code, ErrorCode::Corrupted) << position;
            } else if (position >= header.bytes.size() + 32) {
                ASSERT_EQ(result.error.code, ErrorCode::WrongKey) << position;
            }
        }
    }
}

TEST(HostileTest, GarbageFails)
{
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    std::mt19937 random(1234);
    const std::string signature = test::fixture("password.kdbx").substr(0, 12);
    for (int round = 0; round < 2000; ++round) {
        std::string garbage(random() % 600, '\0');
        for (char& c : garbage)
            c = char(random());
        if (round % 2)
            garbage = signature + garbage;
        ASSERT_FALSE(attempt(garbage, key)) << round;
    }
}

TEST(HostileTest, AbsurdKdfParametersInTheHeaderAreRefused)
{
    KdfParameters parameters = test::fastKdf(KdfType::Argon2d);
    parameters.memoryBytes = 1ull << 40;
    EXPECT_EQ(readKdfParameters(test::craftHeader(parameters)).error.code, ErrorCode::UnsupportedKdf);
    EXPECT_EQ(read(test::craftHeader(parameters), test::passwordKey()).error.code, ErrorCode::UnsupportedKdf);

    parameters = test::fastKdf(KdfType::Argon2id);
    parameters.iterations = 0;
    EXPECT_EQ(readKdfParameters(test::craftHeader(parameters)).error.code, ErrorCode::UnsupportedKdf);

    parameters = test::fastKdf(KdfType::AesKdf);
    parameters.iterations = ~0ull;
    EXPECT_EQ(readKdfParameters(test::craftHeader(parameters)).error.code, ErrorCode::UnsupportedKdf);
}

TEST(HostileTest, HeaderFieldSizesAreBounded)
{
    std::string file = test::fixture("password.kdbx").substr(0, 12);
    // A field claiming four gigabytes.
    file += std::string("\x02\xff\xff\xff\xff", 5);
    EXPECT_EQ(readKdfParameters(file).error.code, ErrorCode::Corrupted);

    std::string unknownCipher = test::craftHeader(test::fastKdf(KdfType::AesKdf));
    const size_t cipher = unknownCipher.find(std::string("\xD6\x03\x8A\x2B", 4));
    ASSERT_NE(cipher, std::string::npos);
    unknownCipher[cipher] = 0;
    EXPECT_EQ(readKdfParameters(unknownCipher).error.code, ErrorCode::UnsupportedCipher);
}

TEST(HostileTest, DeepXmlIsRefused)
{
    std::string xml = "<KeePassFile><Root>";
    for (size_t i = 0; i < MaxXmlDepth; ++i)
        xml += "<Group>";
    for (size_t i = 0; i < MaxXmlDepth; ++i)
        xml += "</Group>";
    xml += "</Root></KeePassFile>";
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    test::CraftOptions options;
    options.rawXml = xml;
    const Result<model::Database> result = read(test::craftFile("", key, options), key);
    EXPECT_FALSE(result);
    EXPECT_EQ(result.error.code, ErrorCode::Corrupted);
}

TEST(HostileTest, DocumentTypesAndBadReferencesAreRefused)
{
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    for (const char* xml : {
             "<?xml version=\"1.0\"?><!DOCTYPE KeePassFile [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;\">]>"
             "<KeePassFile><Meta><Generator>&b;</Generator></Meta></KeePassFile>",
             "<KeePassFile><Root><Group><Entry><Binary><Key>a</Key><Value Ref=\"7\"/></Binary></Entry></Group></Root></KeePassFile>",
             "<KeePassFile><Root><Group><Entry><Binary><Key>a</Key><Value Ref=\"-1\"/></Binary></Entry></Group></Root></KeePassFile>",
             "<KeePassFile><Root><Group><Entry><String><Key>P</Key><Value Protected=\"True\">*not base64*</Value></String></Entry></Group></Root></KeePassFile>",
             "<NotADatabase/>",
             "<KeePassFile>",
         }) {
        test::CraftOptions options;
        options.rawXml = xml;
        const Result<model::Database> result = read(test::craftFile("", key, options), key);
        EXPECT_FALSE(result) << xml;
        EXPECT_EQ(result.error.code, ErrorCode::Corrupted) << xml;
    }
}

TEST(HostileTest, UnknownInnerStreamIsRefused)
{
    const TransformedKey key = test::fastKey(KdfType::AesKdf);
    test::CraftOptions options;
    options.innerStreamId = 9;
    options.rawXml = "<KeePassFile/>";
    EXPECT_EQ(read(test::craftFile("", key, options), key).error.code, ErrorCode::Corrupted);
}
