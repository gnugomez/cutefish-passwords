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

namespace {

// A small database written with the cipher and compression.
std::string written(model::Cipher cipher, model::Compression compression, const TransformedKey& key,
                    std::shared_ptr<const std::string> attachment = nullptr)
{
    model::Database database;
    database.root.uuid = test::uuid(1);
    database.root.name = "Root";
    database.cipher = cipher;
    database.compression = compression;
    model::Entry entry;
    entry.uuid = test::uuid(2);
    entry.setValue(model::fields::Title, "Entry");
    entry.setValue(model::fields::Password, "secret", true);
    if (attachment)
        entry.attachments.push_back({"blob.bin", attachment, false});
    database.root.entries.push_back(std::move(entry));
    const Result<std::string> file = write(database, key);
    EXPECT_TRUE(file) << file.error.detail;
    return file ? *file.value : std::string();
}

// Every bit flip in the file is refused; past the header's hash and HMAC,
// as damaged blocks.
void expectEveryFlipRefused(const std::string& file, const TransformedKey& key)
{
    const OuterHeader header = parseOuterHeader(file);
    for (size_t position = 0; position < file.size(); ++position) {
        for (const uint8_t mask : {uint8_t(0x01), uint8_t(0x80)}) {
            std::string damaged = file;
            damaged[position] = char(damaged[position] ^ mask);
            const Result<model::Database> result = attempt(damaged, key);
            ASSERT_FALSE(result) << position;
            if (position >= header.bytes.size() + 64) {
                ASSERT_EQ(result.error.code, ErrorCode::Corrupted) << position;
            }
        }
    }
}

} // namespace

TEST(HostileTest, FlippedBitsFailWithEveryCipherAndWithoutCompression)
{
    const TransformedKey key = test::fastKey(KdfType::Argon2id);
    for (const model::Cipher cipher : {model::Cipher::Aes256, model::Cipher::Twofish, model::Cipher::ChaCha20}) {
        for (const model::Compression compression : {model::Compression::Gzip, model::Compression::None}) {
            SCOPED_TRACE(int(cipher) * 10 + int(compression));
            const std::string file = written(cipher, compression, key);
            ASSERT_TRUE(attempt(file, key));
            expectEveryFlipRefused(file, key);
        }
    }
}

TEST(HostileTest, FlippedBitsInTheTwofishAndUncompressedFixturesFail)
{
    for (const char* name : {"twofish-argon2d.kdbx", "chacha20-argon2id-uncompressed.kdbx"}) {
        SCOPED_TRACE(name);
        const std::string file = test::fixture(name);
        expectEveryFlipRefused(file, fixtureKey(file));
    }
}

namespace {

struct Block
{
    size_t offset = 0;
    size_t length = 0;
};

// The blocks after the header, its hash and its HMAC: each its HMAC, its
// size and its bytes.
std::vector<Block> blocksOf(const std::string& file)
{
    std::vector<Block> blocks;
    size_t offset = parseOuterHeader(file).bytes.size() + 64;
    while (offset + 36 <= file.size()) {
        uint32_t size = 0;
        for (int i = 3; i >= 0; --i)
            size = (size << 8) | uint8_t(file[offset + 32 + size_t(i)]);
        blocks.push_back({offset, 36 + size_t(size)});
        offset += 36 + size;
        if (size == 0)
            break;
    }
    return blocks;
}

} // namespace

TEST(HostileTest, ReorderedBlocksFail)
{
    const TransformedKey key = test::fastKey(KdfType::Argon2id);
    // Bytes that don't compress, past one block of a megabyte.
    std::string noise(1536 * 1024, '\0');
    std::mt19937 random(99);
    for (char& c : noise)
        c = char(random());
    const std::string file = written(model::Cipher::ChaCha20, model::Compression::None, key,
                                     std::make_shared<const std::string>(noise));
    ASSERT_TRUE(attempt(file, key));
    const std::vector<Block> blocks = blocksOf(file);
    ASSERT_EQ(blocks.size(), 3u);
    // The first two swapped, each with its own HMAC.
    std::string swapped = file.substr(0, blocks[0].offset) + file.substr(blocks[1].offset, blocks[1].length)
                          + file.substr(blocks[0].offset, blocks[0].length) + file.substr(blocks[2].offset);
    ASSERT_EQ(swapped.size(), file.size());
    EXPECT_EQ(attempt(swapped, key).error.code, ErrorCode::Corrupted);
    // The last, empty block early: what follows is refused, not dropped.
    std::string early = file.substr(0, blocks[0].offset) + file.substr(blocks[2].offset)
                        + file.substr(blocks[0].offset, blocks[0].length);
    EXPECT_EQ(attempt(early, key).error.code, ErrorCode::Corrupted);
}

// What follows the last block cannot change what is read, so taking the
// file would be safe too; it is refused because it means the file is not
// what was written.
TEST(HostileTest, BytesAfterTheLastBlockAreRefused)
{
    const TransformedKey key = test::fastKey(KdfType::Argon2id);
    const std::string file = written(model::Cipher::ChaCha20, model::Compression::Gzip, key);
    ASSERT_TRUE(attempt(file, key));
    EXPECT_EQ(attempt(file + "x", key).error.code, ErrorCode::Corrupted);
    EXPECT_EQ(attempt(file + std::string(36, '\0'), key).error.code, ErrorCode::Corrupted);
}

TEST(HostileTest, TheSmallestKdfParametersAreTakenAndNothingBelow)
{
    // Argon2: 8 KiB for each lane, and one pass.
    KdfParameters parameters = test::fastKdf(KdfType::Argon2id);
    parameters.parallelism = 2;
    parameters.memoryBytes = 16 * 1024;
    parameters.iterations = 1;
    EXPECT_TRUE(readKdfParameters(test::craftHeader(parameters)));
    EXPECT_TRUE(deriveKey(test::passwordKey(), parameters));
    parameters.memoryBytes = 15 * 1024;
    EXPECT_EQ(readKdfParameters(test::craftHeader(parameters)).error.code, ErrorCode::UnsupportedKdf);
    EXPECT_EQ(deriveKey(test::passwordKey(), parameters).error.code, ErrorCode::UnsupportedKdf);
    parameters.memoryBytes = 16 * 1024;
    parameters.iterations = 0;
    EXPECT_EQ(deriveKey(test::passwordKey(), parameters).error.code, ErrorCode::UnsupportedKdf);
    parameters.iterations = 1;
    parameters.parallelism = 0;
    EXPECT_EQ(deriveKey(test::passwordKey(), parameters).error.code, ErrorCode::UnsupportedKdf);

    // AES-KDF: one round, none refused.
    parameters = test::fastKdf(KdfType::AesKdf);
    parameters.iterations = 1;
    EXPECT_TRUE(readKdfParameters(test::craftHeader(parameters)));
    EXPECT_TRUE(deriveKey(test::passwordKey(), parameters));
    parameters.iterations = 0;
    EXPECT_EQ(readKdfParameters(test::craftHeader(parameters)).error.code, ErrorCode::UnsupportedKdf);
}

// The writer refuses what the reader would: here groups nested deeper than
// it takes. Whatever is written reads back.
TEST(HostileTest, WhatTheReaderRefusesIsNotWritten)
{
    const TransformedKey key = test::fastKey(KdfType::Argon2id);
    size_t refused = 0;
    for (size_t levels = MaxXmlDepth - 16; levels <= MaxXmlDepth; ++levels) {
        model::Database database;
        database.root.uuid = test::uuid(1);
        database.root.name = "Root";
        model::Group* group = &database.root;
        for (size_t level = 0; level < levels; ++level) {
            model::Group child;
            child.uuid.bytes[0] = uint8_t(level);
            child.uuid.bytes[1] = uint8_t(level >> 8);
            child.uuid.bytes[15] = 1;
            child.name = "Level";
            group->groups.push_back(std::move(child));
            group = &group->groups.back();
        }
        const Result<std::string> file = write(database, key);
        if (!file) {
            EXPECT_EQ(file.error.code, ErrorCode::Corrupted);
            ++refused;
            continue;
        }
        EXPECT_TRUE(read(*file.value, key)) << levels;
    }
    EXPECT_GT(refused, 0u);
    EXPECT_LT(refused, 17u);
}
