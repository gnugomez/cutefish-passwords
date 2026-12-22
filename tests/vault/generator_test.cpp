// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/generator.h"

#include <gtest/gtest.h>

#include <cmath>
#include <map>
#include <random>

using namespace passwords::vault;

static RandomBytes seeded(uint32_t seed)
{
    auto engine = std::make_shared<std::mt19937>(seed);
    return [engine](uint8_t* data, size_t size) {
        for (size_t i = 0; i < size; ++i)
            data[i] = uint8_t((*engine)() & 0xFF);
    };
}

static bool hasAny(const std::string& text, std::string_view characters)
{
    return text.find_first_of(characters) != std::string::npos;
}

TEST(GeneratorTest, DefaultsCoverEveryClass)
{
    const RandomBytes random = seeded(1);
    for (int i = 0; i < 200; ++i) {
        const std::string password = generatePassword(GeneratorOptions(), random);
        ASSERT_EQ(password.size(), 20u);
        EXPECT_TRUE(hasAny(password, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")) << password;
        EXPECT_TRUE(hasAny(password, "abcdefghijklmnopqrstuvwxyz")) << password;
        EXPECT_TRUE(hasAny(password, "0123456789")) << password;
        EXPECT_TRUE(hasAny(password, "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")) << password;
    }
}

TEST(GeneratorTest, ShortestLengthStillCoversEveryClass)
{
    GeneratorOptions options;
    options.length = 4;
    const RandomBytes random = seeded(2);
    for (int i = 0; i < 200; ++i) {
        const std::string password = generatePassword(options, random);
        ASSERT_EQ(password.size(), 4u);
        EXPECT_TRUE(hasAny(password, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")) << password;
        EXPECT_TRUE(hasAny(password, "abcdefghijklmnopqrstuvwxyz")) << password;
        EXPECT_TRUE(hasAny(password, "0123456789")) << password;
    }
}

TEST(GeneratorTest, TinyClassIsStillCovered)
{
    GeneratorOptions options;
    options.length = 2;
    options.symbols = false;
    options.upper = false;
    options.digits = true;
    options.excluded = "012345678";
    const RandomBytes random = seeded(3);
    for (int i = 0; i < 50; ++i) {
        const std::string password = generatePassword(options, random);
        ASSERT_EQ(password.size(), 2u);
        EXPECT_NE(password.find('9'), std::string::npos) << password;
    }
}

TEST(GeneratorTest, Exclusions)
{
    GeneratorOptions options;
    options.length = 200;
    options.excludeAmbiguous = true;
    options.excluded = "abc!@#";
    const RandomBytes random = seeded(4);
    for (int i = 0; i < 20; ++i) {
        const std::string password = generatePassword(options, random);
        EXPECT_FALSE(hasAny(password, "0Oo1Il|abc!@#")) << password;
    }
    EXPECT_EQ(passwordAlphabet(options).size(), 26u + 26u + 10u + 32u - 7u - 6u);
}

TEST(GeneratorTest, AccentedLettersAreUtf8)
{
    GeneratorOptions options;
    options.upper = options.lower = options.digits = options.symbols = false;
    options.accented = true;
    EXPECT_EQ(passwordAlphabet(options).size(), 62u);
    const std::string password = generatePassword(options, seeded(8));
    ASSERT_EQ(password.size(), 40u);
    for (size_t i = 0; i < password.size(); i += 2) {
        EXPECT_EQ(password[i], '\xC3');
        EXPECT_EQ(static_cast<unsigned char>(password[i + 1]) & 0xC0, 0x80);
    }
}

TEST(GeneratorTest, LengthBounds)
{
    const RandomBytes random = seeded(5);
    GeneratorOptions options;
    options.length = 0;
    EXPECT_EQ(generatePassword(options, random), "");
    options.length = -3;
    EXPECT_EQ(generatePassword(options, random), "");
    options.length = 1;
    EXPECT_EQ(generatePassword(options, random).size(), 1u);
    options.length = kMaxPasswordLength + 500;
    EXPECT_EQ(generatePassword(options, random).size(), size_t(kMaxPasswordLength));
}

TEST(GeneratorTest, NothingAllowed)
{
    GeneratorOptions options;
    options.upper = options.lower = options.digits = options.symbols = false;
    EXPECT_EQ(generatePassword(options, seeded(6)), "");
    EXPECT_EQ(entropyBits(options), 0);

    GeneratorOptions excludedAll;
    excludedAll.upper = excludedAll.lower = excludedAll.symbols = false;
    excludedAll.excluded = "0123456789";
    EXPECT_EQ(generatePassword(excludedAll, seeded(6)), "");
}

TEST(GeneratorTest, Distribution)
{
    GeneratorOptions options;
    options.length = 1000;
    options.upper = options.symbols = false;
    options.lower = false;
    const RandomBytes random = seeded(7);
    std::map<char, int> counts;
    for (int i = 0; i < 100; ++i) {
        for (const char c : generatePassword(options, random))
            ++counts[c];
    }
    ASSERT_EQ(counts.size(), 10u);
    // 100,000 draws over 10 digits: each near 10,000, chi-square well under
    // the 0.1% critical value for 9 degrees of freedom.
    double chiSquare = 0;
    for (const auto& [digit, count] : counts)
        chiSquare += std::pow(count - 10000.0, 2) / 10000.0;
    EXPECT_LT(chiSquare, 27.88);
}

TEST(GeneratorTest, UniformBelowRejectsTheBiasedTail)
{
    // The first draw is 0xFFFFFFFF, above the largest multiple of 3; the
    // second is 4.
    std::vector<uint8_t> bytes = {0xFF, 0xFF, 0xFF, 0xFF, 4, 0, 0, 0};
    size_t position = 0;
    const RandomBytes scripted = [&](uint8_t* data, size_t size) {
        for (size_t i = 0; i < size; ++i)
            data[i] = bytes[position++];
    };
    EXPECT_EQ(uniformBelow(3, scripted), 1u);
    EXPECT_EQ(position, 8u);
}

TEST(GeneratorTest, SystemRandomWorks)
{
    const std::string a = generatePassword(GeneratorOptions());
    const std::string b = generatePassword(GeneratorOptions());
    EXPECT_EQ(a.size(), 20u);
    EXPECT_NE(a, b);
}

TEST(GeneratorTest, EntropyBits)
{
    GeneratorOptions options;
    options.length = 10;
    options.upper = options.symbols = options.lower = false;
    EXPECT_NEAR(entropyBits(options), 10 * std::log2(10.0), 1e-9);
    EXPECT_NEAR(entropyBits(GeneratorOptions()), 20 * std::log2(94.0), 1e-9);
}

TEST(GeneratorTest, StrengthEstimate)
{
    EXPECT_EQ(estimateBits(""), 0);
    EXPECT_EQ(estimateStrength(""), Strength::Weak);
    EXPECT_EQ(estimateStrength("password1"), Strength::Weak);
    EXPECT_EQ(estimateStrength("aaaaaaaaaaaaaaaaaaaa"), Strength::Weak);
    EXPECT_EQ(estimateStrength("abcdefghijklmnopqrst"), Strength::Weak);
    EXPECT_EQ(estimateStrength("k7Qm2xPw9vLr"), Strength::Good);
    EXPECT_EQ(estimateStrength("Xq7#mP2!vR9$kL4&wN8^"), Strength::Strong);
    // Repetition and sequences cost.
    EXPECT_LT(estimateBits("abab"), estimateBits("abxy"));
    EXPECT_LT(estimateBits("1234"), estimateBits("1739"));
    // Deterministic.
    EXPECT_EQ(estimateBits("Same input"), estimateBits("Same input"));
    EXPECT_EQ(strengthForBits(49.9), Strength::Weak);
    EXPECT_EQ(strengthForBits(50), Strength::Fair);
    EXPECT_EQ(strengthForBits(70), Strength::Good);
    EXPECT_EQ(strengthForBits(90), Strength::Strong);
}
