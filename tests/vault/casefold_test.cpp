// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/casefold.h"

#include <gtest/gtest.h>

using namespace passwords::vault;

TEST(CaseFoldTest, Ascii)
{
    EXPECT_EQ(foldCase("Hello, WORLD 123"), "hello, world 123");
    EXPECT_EQ(foldCase(""), "");
}

TEST(CaseFoldTest, Latin)
{
    EXPECT_EQ(foldCase("ÀÉÎÕÜÇÑØÞ"), "àéîõüçñøþ");
    // The multiplication sign is not a letter.
    EXPECT_EQ(foldCase("×"), "×");
    EXPECT_EQ(foldCase("ĀĞŁŃŒŠŸŽ"), "āğłńœšÿž");
    EXPECT_EQ(foldCase("İ"), "i");
    EXPECT_EQ(foldCase("ſ"), "s");
    EXPECT_EQ(foldCase("ǍȘȚ"), "ǎșț");
    EXPECT_EQ(foldCase("ẞỲẠ"), "ßỳạ");
    // No expansion or accent stripping.
    EXPECT_EQ(foldCase("ß"), "ß");
    EXPECT_NE(foldCase("é"), "e");
}

TEST(CaseFoldTest, GreekAndCyrillic)
{
    EXPECT_EQ(foldCase("ΑΒΓΔ ΩΆΈΊΌΎΏ"), "αβγδ ωάέίόύώ");
    EXPECT_EQ(foldCase("ΟΔΥΣΣΕΥΣ"), "οδυσσευσ");
    EXPECT_EQ(foldCase("ς"), "σ");
    EXPECT_EQ(foldCase("ПРИВЕТ ЁЖ ЄЇЎ"), "привет ёж єїў");
    EXPECT_EQ(foldCase("ҐӀӁӐ"), "ґӏӂӑ");
}

TEST(CaseFoldTest, OtherScriptsAndInvalidBytes)
{
    EXPECT_EQ(foldCase("日本語"), "日本語");
    EXPECT_EQ(foldCase("ＡＢＣ"), "ａｂｃ");
    const std::string invalid = "A\xFF\xC3Z";
    EXPECT_EQ(foldCase(invalid), "a\xFF\xC3z");
}

TEST(CaseFoldTest, Compare)
{
    EXPECT_EQ(compareFolded("abc", "ABC"), 0);
    EXPECT_LT(compareFolded("banana", "Cherry"), 0);
    EXPECT_GT(compareFolded("Zeta", "alpha"), 0);
    EXPECT_LT(compareFolded("ab", "abc"), 0);
    EXPECT_EQ(compareFolded("ÉCOLE", "école"), 0);
    EXPECT_EQ(compareFolded("Москва", "МОСКВА"), 0);
}

TEST(CaseFoldTest, ReusesTheBuffer)
{
    std::string out = "previous content that is long";
    foldCase("AB", out);
    EXPECT_EQ(out, "ab");
}
