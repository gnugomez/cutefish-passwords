// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/passphrase.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <memory>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using namespace passwords::vault;

static RandomBytes seeded(uint32_t seed)
{
    auto engine = std::make_shared<std::mt19937>(seed);
    return [engine](uint8_t* data, size_t size) {
        for (size_t i = 0; i < size; ++i)
            data[i] = uint8_t((*engine)() & 0xFF);
    };
}

static std::vector<std::string> split(const std::string& text, char separator)
{
    std::vector<std::string> parts(1);
    for (const char c : text) {
        if (c == separator)
            parts.emplace_back();
        else
            parts.back().push_back(c);
    }
    return parts;
}

static bool isListed(const std::string& word, WordList list = WordList::Long)
{
    const auto words = passphraseWords(list);
    return std::find(words.begin(), words.end(), word) != words.end();
}

static int count(const std::string& text, std::string_view characters)
{
    return int(std::count_if(text.begin(), text.end(),
                             [&](char c) { return characters.find(c) != std::string_view::npos; }));
}

static std::string lowered(std::string text)
{
    for (char& c : text) {
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
    }
    return text;
}

static constexpr std::string_view kDigits = "0123456789";
static constexpr std::string_view kCapitals = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

TEST(PassphraseTest, ListsArePrefixFreeLowerCase)
{
    EXPECT_EQ(passphraseWords(WordList::Long).size(), 7772u);
    EXPECT_EQ(passphraseWords(WordList::Short).size(), 1295u);
    EXPECT_EQ(passphraseWords(WordList::Distinct).size(), 1295u);
    for (const WordList which : {WordList::Long, WordList::Short, WordList::Distinct}) {
        const auto list = passphraseWords(which);
        std::vector<std::string_view> words(list.begin(), list.end());
        std::sort(words.begin(), words.end());
        for (size_t i = 0; i < words.size(); ++i) {
            ASSERT_GE(words[i].size(), 3u);
            ASSERT_LE(words[i].size(), which == WordList::Short ? 5u : 10u);
            ASSERT_EQ(words[i].find_first_not_of("abcdefghijklmnopqrstuvwxyz"), std::string_view::npos);
            // Sorted, a word's extensions come right after it.
            if (i > 0) {
                ASSERT_FALSE(words[i].starts_with(words[i - 1]));
            }
        }
    }
}

TEST(PassphraseTest, DrawsListedWords)
{
    const RandomBytes random = seeded(1);
    std::set<std::string> seen;
    for (int i = 0; i < 100; ++i) {
        const std::vector<std::string> words = split(generatePassphrase({}, random), '-');
        ASSERT_EQ(words.size(), 6u);
        for (const std::string& word : words) {
            EXPECT_TRUE(isListed(word));
            seen.insert(word);
        }
    }
    EXPECT_GT(seen.size(), 500u);
}

TEST(PassphraseTest, Casing)
{
    PassphraseOptions options;
    options.list = WordList::Short;
    const RandomBytes random = seeded(2);
    int upper = 0;
    for (int i = 0; i < 100; ++i) {
        options.casing = Casing::Title;
        for (const std::string& word : split(generatePassphrase(options, random), '-')) {
            EXPECT_EQ(count(word, kCapitals), 1);
            EXPECT_EQ(count(word.substr(0, 1), kCapitals), 1);
            EXPECT_TRUE(isListed(lowered(word), WordList::Short));
        }
        options.casing = Casing::Upper;
        for (const std::string& word : split(generatePassphrase(options, random), '-'))
            EXPECT_EQ(count(word, kCapitals), int(word.size()));
        options.casing = Casing::Random;
        for (const std::string& word : split(generatePassphrase(options, random), '-')) {
            const int capitals = count(word, kCapitals);
            EXPECT_TRUE(capitals == 0 || capitals == int(word.size()));
            upper += capitals > 0;
        }
    }
    EXPECT_NEAR(upper, 300, 60);
}

TEST(PassphraseTest, AddsOneCharacterOfEachClass)
{
    PassphraseOptions options;
    options.words = 4;
    options.separator = "#";
    options.addUpper = options.addDigit = options.addSymbol = options.addAccented = true;
    const RandomBytes random = seeded(3);
    for (int i = 0; i < 200; ++i) {
        const std::string passphrase = generatePassphrase(options, random);
        EXPECT_EQ(count(passphrase, kCapitals), 1);
        EXPECT_EQ(count(passphrase, kDigits), 1);
        // Not the separator, nor what reads alike.
        EXPECT_EQ(count(passphrase, "#"), 3);
        EXPECT_EQ(count(passphrase, "!$%&()*+-/<=>?@[\\]^_{}~"), 1);
        EXPECT_EQ(count(passphrase, "01IO|`'\",.;:"), 0);
        // An accented letter is two bytes, the first one of these.
        EXPECT_EQ(count(passphrase, "\xC3"), 1);
        for (const std::string& word : split(passphrase, '#'))
            EXPECT_TRUE(word.front() >= 'a' && word.front() <= 'z');
    }
}

TEST(PassphraseTest, Hackerifies)
{
    PassphraseOptions options;
    const RandomBytes random = seeded(4);
    for (int i = 0; i < 100; ++i) {
        options.hackerify = Hackerify::EveryWord;
        EXPECT_EQ(count(generatePassphrase(options, random), "aeiost"), 0);
        options.hackerify = Hackerify::OneWord;
        int changed = 0;
        for (const std::string& word : split(generatePassphrase(options, random), '-'))
            changed += count(word, kDigits) > 0;
        EXPECT_LE(changed, 1);
    }
}

TEST(PassphraseTest, Salts)
{
    PassphraseOptions options;
    const RandomBytes random = seeded(5);
    for (int i = 0; i < 100; ++i) {
        options.salt = Salt::Start;
        std::vector<std::string> words = split(generatePassphrase(options, random), '-');
        ASSERT_EQ(words.size(), 7u);
        EXPECT_EQ(words.front().size(), size_t(kSaltLength));
        EXPECT_TRUE(isListed(words.back()));
        options.salt = Salt::End;
        words = split(generatePassphrase(options, random), '-');
        ASSERT_EQ(words.size(), 7u);
        EXPECT_EQ(words.back().size(), size_t(kSaltLength));
        EXPECT_TRUE(isListed(words.front()));
        options.salt = Salt::Sprinkled;
        EXPECT_EQ(split(generatePassphrase(options, random), '-').size(), 6u);
    }
}

TEST(PassphraseTest, WordCountBounds)
{
    PassphraseOptions options;
    options.words = 0;
    EXPECT_EQ(generatePassphrase(options, seeded(3)), "");
    EXPECT_EQ(entropyBits(options), 0);
    options.words = -2;
    EXPECT_EQ(generatePassphrase(options, seeded(3)), "");
    options.words = kMaxPassphraseWords + 10;
    EXPECT_EQ(split(generatePassphrase(options, seeded(3)), '-').size(), size_t(kMaxPassphraseWords));
}

TEST(PassphraseTest, EntropyBits)
{
    PassphraseOptions options;
    EXPECT_NEAR(entropyBits(options), 6 * std::log2(7772.0), 1e-9);
    // What anyone may guess adds nothing.
    options.casing = Casing::Title;
    options.separator = "";
    options.hackerify = Hackerify::EveryWord;
    EXPECT_NEAR(entropyBits(options), 6 * std::log2(7772.0), 1e-9);
    options.list = WordList::Short;
    options.casing = Casing::Random;
    EXPECT_NEAR(entropyBits(options), 6 * std::log2(1295.0) + 6, 1e-9);
    // Digits but 0 and 1; letters and digits but the six that read alike.
    options.addDigit = true;
    options.salt = Salt::End;
    EXPECT_NEAR(entropyBits(options), 6 * std::log2(1295.0) + 6 + 3 + 4 * std::log2(56.0), 1e-9);
}

TEST(PassphraseTest, SystemRandomWorks)
{
    EXPECT_NE(generatePassphrase({}), generatePassphrase({}));
}
