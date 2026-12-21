// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "kdbx/encoding.h"
#include "kdbx/kdbx.h"
#include "support.h"

#include <botan/hash.h>

#include <gtest/gtest.h>

using namespace passwords;
using namespace passwords::kdbx;

static std::array<uint8_t, 32> sha256(std::string_view bytes)
{
    auto hash = Botan::HashFunction::create_or_throw("SHA-256");
    hash->update(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    std::array<uint8_t, 32> digest{};
    hash->final(digest.data());
    return digest;
}

static std::string asString(const std::array<uint8_t, 32>& bytes)
{
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

// What a composite key of only this key file hashes to.
static std::array<uint8_t, 32> keyFileOnly(std::string_view keyBytes)
{
    return sha256(keyBytes);
}

TEST(CompositeKeyTest, PasswordHashesTwice)
{
    CompositeKey key;
    EXPECT_TRUE(key.isEmpty());
    key.setPassword("secret");
    EXPECT_FALSE(key.isEmpty());
    EXPECT_EQ(key.hash(), sha256(asString(sha256("secret"))));
}

TEST(CompositeKeyTest, EmptyPasswordCounts)
{
    CompositeKey key;
    key.setPassword("");
    EXPECT_FALSE(key.isEmpty());
    EXPECT_EQ(key.hash(), sha256(asString(sha256(""))));
}

TEST(CompositeKeyTest, PasswordComesBeforeKeyFile)
{
    const std::string raw(32, 'r');
    CompositeKey key;
    key.setPassword("pw");
    ASSERT_TRUE(key.setKeyFile(raw));
    EXPECT_EQ(key.hash(), sha256(asString(sha256("pw")) + raw));
}

TEST(CompositeKeyTest, ClearForgetsEverything)
{
    CompositeKey key;
    key.setPassword("pw");
    key.setKeyFile("anything");
    key.clear();
    EXPECT_TRUE(key.isEmpty());
}

TEST(CompositeKeyTest, ThePasswordIsComparedByItsHash)
{
    CompositeKey key;
    EXPECT_FALSE(key.hasPassword());
    EXPECT_FALSE(key.matchesPassword(""));
    key.setPassword("secret");
    EXPECT_TRUE(key.hasPassword());
    EXPECT_TRUE(key.matchesPassword("secret"));
    EXPECT_FALSE(key.matchesPassword("Secret"));
    EXPECT_FALSE(key.matchesPassword(""));

    CompositeKey empty;
    empty.setPassword("");
    EXPECT_TRUE(empty.matchesPassword(""));
}

TEST(CompositeKeyTest, TheKeyFileCanBeTakenOffAlone)
{
    CompositeKey key;
    key.setPassword("pw");
    ASSERT_TRUE(key.setKeyFile(std::string(32, 'r')));
    EXPECT_TRUE(key.hasKeyFile());
    key.clearKeyFile();
    EXPECT_FALSE(key.hasKeyFile());
    EXPECT_TRUE(key.hasPassword());
    EXPECT_EQ(key.hash(), sha256(asString(sha256("pw"))));
}

TEST(KeyFileTest, RawThirtyTwoBytes)
{
    std::string raw;
    for (int i = 0; i < 32; ++i)
        raw.push_back(char(i * 5));
    CompositeKey key;
    ASSERT_TRUE(key.setKeyFile(raw));
    EXPECT_EQ(key.hash(), keyFileOnly(raw));
}

TEST(KeyFileTest, SixtyFourHexCharacters)
{
    const std::string hex = "00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF";
    CompositeKey key;
    ASSERT_TRUE(key.setKeyFile(hex));
    EXPECT_EQ(key.hash(), keyFileOnly(*decodeHex(hex)));
}

TEST(KeyFileTest, AnyOtherFileIsHashed)
{
    for (const std::string& bytes : {std::string("short"), std::string(64, 'z'), std::string(1000, '\x07'), std::string()}) {
        CompositeKey key;
        ASSERT_TRUE(key.setKeyFile(bytes));
        EXPECT_EQ(key.hash(), keyFileOnly(asString(sha256(bytes))));
    }
}

TEST(KeyFileTest, XmlVersionOne)
{
    const std::string data(32, 'k');
    const std::string file = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeyFile><Meta><Version>1.00</Version></Meta>"
                             "<Key><Data>" + encodeBase64(data) + "</Data></Key></KeyFile>";
    CompositeKey key;
    ASSERT_TRUE(key.setKeyFile(file));
    EXPECT_EQ(key.hash(), keyFileOnly(data));
}

TEST(KeyFileTest, XmlVersionTwoChecksItsHash)
{
    const std::string file = test::fixture("password-keyfile.keyx");
    CompositeKey key;
    ASSERT_TRUE(key.setKeyFile(file));
    const std::string data = *decodeHex("99F4D144 E4790F0B D012BFC0 13776BD3 508F4B3C 19D6D83B 56D4FE49 BD99A397");
    EXPECT_EQ(key.hash(), keyFileOnly(data));

    std::string damaged = file;
    damaged.replace(damaged.find("99F4D144"), 8, "99F4D145");
    CompositeKey other;
    EXPECT_FALSE(other.setKeyFile(damaged));
    EXPECT_TRUE(other.isEmpty());
}

// A made key file reads back as the XML version 2.0 form, its check
// holding, and each one holds a key of its own.
TEST(KeyFileTest, ACreatedKeyFileReadsBack)
{
    const std::string file = createKeyFile();
    EXPECT_NE(file.find("<Version>2.0</Version>"), std::string::npos);
    const size_t start = file.find("<Data Hash=\"");
    ASSERT_NE(start, std::string::npos);
    const size_t open = file.find('>', start);
    const size_t close = file.find("</Data>", open);
    const std::optional<std::string> data = decodeHex(file.substr(open + 1, close - open - 1));
    ASSERT_TRUE(data);
    ASSERT_EQ(data->size(), 32u);
    CompositeKey key;
    ASSERT_TRUE(key.setKeyFile(file));
    EXPECT_EQ(key.hash(), keyFileOnly(*data));

    const std::string other = createKeyFile();
    EXPECT_NE(other, file);
    CompositeKey otherKey;
    ASSERT_TRUE(otherKey.setKeyFile(other));
    EXPECT_NE(otherKey.hash(), key.hash());
}

TEST(KeyFileTest, DamagedXmlKeyFilesAreRefused)
{
    for (const char* file : {
             "<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>c2hvcnQ=</Data></Key></KeyFile>",
             "<KeyFile><Meta><Version>3.0</Version></Meta><Key><Data>AAAA</Data></Key></KeyFile>",
             "<KeyFile><Meta><Version>2.0</Version></Meta></KeyFile>",
             "<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>zz</Data></Key></KeyFile>",
         }) {
        CompositeKey key;
        EXPECT_FALSE(key.setKeyFile(file)) << file;
    }
}

TEST(KeyFileTest, XmlThatIsNotAKeyFileIsHashed)
{
    const std::string file = "<?xml version=\"1.0\"?><Other/>";
    CompositeKey key;
    ASSERT_TRUE(key.setKeyFile(file));
    EXPECT_EQ(key.hash(), keyFileOnly(asString(sha256(file))));
}

// Computed with an independent Argon2 and AES implementation.
TEST(KdfTest, Argon2idKnownAnswer)
{
    KdfParameters parameters;
    parameters.type = KdfType::Argon2id;
    for (int i = 0; i < 32; ++i)
        parameters.seed.push_back(char(i + 1));
    parameters.iterations = 2;
    parameters.memoryBytes = 1024 * 1024;
    parameters.parallelism = 2;
    parameters.argon2Version = 0x13;
    const Result<TransformedKey> key = deriveKey(test::passwordKey(), parameters);
    ASSERT_TRUE(key) << key.error.detail;
    EXPECT_EQ(encodeHex(asString(key.value->key)), "f1a040c05f598b9c8f16098f51d8ea98a6c38834d9acd3fa602d238cffc03d62");
    EXPECT_EQ(key.value->kdf.seed, parameters.seed);
}

TEST(KdfTest, AesKdfKnownAnswer)
{
    KdfParameters parameters;
    parameters.type = KdfType::AesKdf;
    for (int i = 0; i < 32; ++i)
        parameters.seed.push_back(char(0x40 + i));
    parameters.iterations = 1000;
    const Result<TransformedKey> key = deriveKey(test::passwordKey(), parameters);
    ASSERT_TRUE(key) << key.error.detail;
    EXPECT_EQ(encodeHex(asString(key.value->key)), "d08ea9b67fe782506624ddcc18824cfc9772a1f55b6f9e3d309c8cac50dd26bf");
}

TEST(KdfTest, Argon2dDiffersFromArgon2id)
{
    const TransformedKey d = test::fastKey(KdfType::Argon2d);
    const TransformedKey id = test::fastKey(KdfType::Argon2id);
    EXPECT_NE(d.key, id.key);
}

TEST(KdfTest, DefaultsHaveARandomSeed)
{
    const KdfParameters a = KdfParameters::createDefault();
    const KdfParameters b = KdfParameters::createDefault();
    EXPECT_EQ(a.type, KdfType::Argon2id);
    EXPECT_EQ(a.memoryBytes, 64ull * 1024 * 1024);
    EXPECT_EQ(a.parallelism, 2u);
    EXPECT_EQ(a.iterations, 20u);
    EXPECT_LE(a.memoryBytes, kRecommendedMaxArgon2Memory);
    EXPECT_EQ(kdfStrength(a), KdfStrength::Fine);
    EXPECT_EQ(a.seed.size(), 32u);
    EXPECT_NE(a.seed, b.seed);
}

TEST(KdfTest, AbsurdParametersAreRefused)
{
    const auto refused = [](KdfParameters parameters) {
        const Result<TransformedKey> key = deriveKey(test::passwordKey(), parameters);
        EXPECT_FALSE(key);
        EXPECT_EQ(key.error.code, ErrorCode::UnsupportedKdf) << key.error.detail;
    };
    KdfParameters argon2 = test::fastKdf(KdfType::Argon2d);
    KdfParameters p = argon2;
    p.iterations = 0;
    refused(p);
    p = argon2;
    p.memoryBytes = 64ull * 1024 * 1024 * 1024;
    refused(p);
    p = argon2;
    p.memoryBytes = 1024;
    refused(p);
    p = argon2;
    p.parallelism = 0;
    refused(p);
    p = argon2;
    p.argon2Version = 0x12;
    refused(p);
    p = argon2;
    p.seed = "short";
    refused(p);
    p = argon2;
    p.memoryBytes = 1024ull * 1024 * 1024;
    p.iterations = 100000;
    refused(p);

    KdfParameters aes = test::fastKdf(KdfType::AesKdf);
    p = aes;
    p.iterations = 0;
    refused(p);
    p = aes;
    p.seed = std::string(16, 's');
    refused(p);
    p = aes;
    p.iterations = 1ull << 40;
    refused(p);
}

TEST(KdfTest, Argon2VersionOneZeroIsReportedUnavailable)
{
    KdfParameters parameters = test::fastKdf(KdfType::Argon2d);
    parameters.argon2Version = 0x10;
    const Result<TransformedKey> key = deriveKey(test::passwordKey(), parameters);
    EXPECT_FALSE(key);
    EXPECT_EQ(key.error.code, ErrorCode::UnsupportedKdf);
}

TEST(KdfTest, TransformedKeyClearOverwrites)
{
    TransformedKey key = test::fastKey(KdfType::AesKdf);
    ASSERT_NE(key.key, (std::array<uint8_t, 32>{}));
    key.clear();
    EXPECT_EQ(key.key, (std::array<uint8_t, 32>{}));
}

// Known answers computed independently from the construction other
// programs use: SHA-256 over the password's hash, the key file's key, and
// the SHA-256 of the 20-byte HMAC-SHA1 a hardware key answers.
static std::string unhex(std::string_view text)
{
    return decodeHex(text).value_or(std::string());
}

TEST(CompositeKeyTest, ChallengeResponseComesLast)
{
    const std::string response = unhex("5a71d850c064878342ede85ae4bdd1c5d8d9edf6");
    CompositeKey key;
    key.setPassword("correct horse");
    key.setChallengeResponse(response);
    EXPECT_TRUE(key.hasChallengeResponse());
    EXPECT_EQ(asString(key.hash()),
              unhex("adb9d97cd4b15d1130eb7532081cb1a92dc512e8e5d0d758fae07cb830a2b6f9"));

    std::string raw;
    for (int i = 0; i < 32; ++i)
        raw.push_back(char(i));
    ASSERT_TRUE(key.setKeyFile(raw));
    EXPECT_EQ(asString(key.hash()),
              unhex("e288b127bd351a15b970cfa1d14587eedb5197bf3cd8b06c3caea9519e7e9b96"));

    CompositeKey alone;
    alone.setChallengeResponse(response);
    EXPECT_FALSE(alone.isEmpty());
    EXPECT_EQ(asString(alone.hash()),
              unhex("f537d7d526ddc54bdb897434daff379139a7a79bdf4228ac45e91e45bc46e84d"));
}

TEST(CompositeKeyTest, ResponseEqualsAKeyFileOfItsHash)
{
    // What lets another program open such a file with a key file standing
    // in for the hardware key, in the interoperability tests.
    const std::string response(20, '\x42');
    CompositeKey hardware;
    hardware.setPassword("pw");
    hardware.setChallengeResponse(response);
    CompositeKey stand;
    stand.setPassword("pw");
    ASSERT_TRUE(stand.setKeyFile(asString(sha256(response))));
    EXPECT_EQ(hardware.hash(), stand.hash());

    hardware.clearChallengeResponse();
    EXPECT_FALSE(hardware.hasChallengeResponse());
    EXPECT_EQ(hardware.hash(), sha256(asString(sha256("pw"))));
}

TEST(KdfParametersTest, NewSeedKeepsTheRest)
{
    KdfParameters parameters = KdfParameters::createDefault();
    parameters.iterations = 3;
    const KdfParameters renewed = parameters.withNewSeed();
    EXPECT_NE(renewed.seed, parameters.seed);
    EXPECT_EQ(renewed.seed.size(), 32u);
    EXPECT_EQ(renewed.iterations, 3u);
    EXPECT_EQ(&hardwareChallenge(renewed), &renewed.seed);
}

TEST(CompositeKeyTest, ThePartsComeBackWithoutTheResponse)
{
    CompositeKey key;
    key.setPassword("pw");
    ASSERT_TRUE(key.setKeyFile(std::string(32, 'r')));
    CompositeKey withResponse = key;
    withResponse.setChallengeResponse(std::string(20, 'c'));
    const std::string parts = withResponse.parts();
    EXPECT_EQ(parts.find("pw"), std::string::npos);

    CompositeKey back;
    ASSERT_TRUE(back.setParts(parts));
    EXPECT_FALSE(back.hasChallengeResponse());
    EXPECT_EQ(back.hash(), key.hash());
    EXPECT_TRUE(back.matchesPassword("pw"));

    CompositeKey passwordOnly;
    passwordOnly.setPassword("pw");
    ASSERT_TRUE(back.setParts(passwordOnly.parts()));
    EXPECT_TRUE(back.hasPassword());
    EXPECT_FALSE(back.hasKeyFile());
    EXPECT_EQ(back.hash(), passwordOnly.hash());

    CompositeKey none;
    ASSERT_TRUE(back.setParts(none.parts()));
    EXPECT_TRUE(back.isEmpty());
}

TEST(CompositeKeyTest, PartsOfAnotherShapeAreRefused)
{
    CompositeKey key;
    key.setPassword("pw");
    const std::string parts = key.parts();
    EXPECT_FALSE(key.setParts(parts.substr(1)));
    EXPECT_FALSE(key.setParts(parts + "x"));
    std::string flags = parts;
    flags[0] = char(4);
    EXPECT_FALSE(key.setParts(flags));
    EXPECT_TRUE(key.matchesPassword("pw"));
}

TEST(KdfTest, CalibratedDefaultsTakeAtLeastEightPasses)
{
    const KdfParameters a = KdfParameters::createCalibrated();
    const KdfParameters b = KdfParameters::createCalibrated();
    EXPECT_EQ(a.memoryBytes, kRecommendedMaxArgon2Memory);
    EXPECT_GE(a.iterations, 8u);
    EXPECT_LE(a.iterations, 1000u);
    // Timed once: the same passes, another seed.
    EXPECT_EQ(a.iterations, b.iterations);
    EXPECT_NE(a.seed, b.seed);
    EXPECT_EQ(kdfStrength(a), KdfStrength::Fine);
}

TEST(KdfTest, StrengthAgainstTheRecommendedFigures)
{
    KdfParameters parameters = KdfParameters::createDefault();
    parameters.memoryBytes = 16ull * 1024 * 1024;
    parameters.iterations = 16;
    EXPECT_EQ(kdfStrength(parameters), KdfStrength::Fine);
    parameters.iterations = 15;
    EXPECT_EQ(kdfStrength(parameters), KdfStrength::Weak);
    parameters.memoryBytes = 4ull * 1024 * 1024;
    parameters.iterations = 1000;
    EXPECT_EQ(kdfStrength(parameters), KdfStrength::Weak);
    parameters.memoryBytes = kRecommendedMaxArgon2Memory + 1024;
    parameters.iterations = 2;
    EXPECT_EQ(kdfStrength(parameters), KdfStrength::Heavy);
    parameters.type = KdfType::AesKdf;
    parameters.iterations = 60'000;
    EXPECT_EQ(kdfStrength(parameters), KdfStrength::Weak);
    parameters.iterations = 10'000'000;
    EXPECT_EQ(kdfStrength(parameters), KdfStrength::Fine);
}
