// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/generatoroptions.h"
#include "ui/preferencesdata.h"

#include <gtest/gtest.h>

using namespace passwords::ui;

TEST(GeneratorOptions, KeepsTheLastClass)
{
    GeneratorViewOptions options;
    EXPECT_EQ(classCount(options), 4);
    options = withClass(options, CharacterClass::Symbols, false);
    options = withClass(options, CharacterClass::Digits, false);
    options = withClass(options, CharacterClass::UpperCase, false);
    EXPECT_EQ(classCount(options), 1);
    EXPECT_TRUE(options.lowerCase);
    const GeneratorViewOptions refused = withClass(options, CharacterClass::LowerCase, false);
    EXPECT_EQ(refused, options);
    // Turning off one that is already off changes nothing either.
    EXPECT_EQ(withClass(options, CharacterClass::Digits, false), options);
    options = withClass(options, CharacterClass::Digits, true);
    options = withClass(options, CharacterClass::LowerCase, false);
    EXPECT_FALSE(options.lowerCase);
    EXPECT_TRUE(hasClass(options, CharacterClass::Digits));
    EXPECT_FALSE(hasClass(options, CharacterClass::LowerCase));
}

TEST(GeneratorOptions, LengthStaysInRange)
{
    EXPECT_EQ(withLength({}, 1).length, GeneratorViewOptions::minimumLength);
    EXPECT_EQ(withLength({}, 500).length, GeneratorViewOptions::maximumLength);
    EXPECT_EQ(withLength({}, 33).length, 33);
}

TEST(GeneratorOptions, WordsStayInRange)
{
    EXPECT_EQ(withWords({}, 0).words, GeneratorViewOptions::minimumWords);
    EXPECT_EQ(withWords({}, 90).words, GeneratorViewOptions::maximumWords);
    EXPECT_EQ(withWords({}, 5).words, 5);
}

TEST(GeneratorOptions, Exclusions)
{
    EXPECT_EQ(excludableCharacters("a{a \t\xC3\xA9{b"), "a{b");
}

TEST(GeneratorOptions, Separators)
{
    EXPECT_TRUE(isSeparator(""));
    EXPECT_TRUE(isSeparator(" + "));
    EXPECT_FALSE(isSeparator("\t"));
    EXPECT_FALSE(isSeparator("\xC3\xA9"));
    EXPECT_FALSE(isSeparator("123456789"));
}

TEST(GeneratorOptions, PreferenceKeepsEveryOption)
{
    EXPECT_EQ(generatorOptionsFromPreference(""), GeneratorViewOptions());
    EXPECT_EQ(generatorOptionsFromPreference(generatorPreference({})), GeneratorViewOptions());

    GeneratorViewOptions options;
    options.kind = GeneratorViewOptions::Kind::Characters;
    options.words = 4;
    options.wordList = GeneratorViewOptions::WordList::Distinct;
    options.separator = " : ";
    options.casing = GeneratorViewOptions::Casing::Random;
    options.added = {CharacterClass::Digits, CharacterClass::Accented};
    options.hackerify = GeneratorViewOptions::Hackerify::EveryWord;
    options.salt = GeneratorViewOptions::Salt::Sprinkled;
    options.length = 41;
    options.upperCase = false;
    options.symbols = false;
    options.accented = true;
    options.avoidLookAlike = false;
    options.excluded = "\"%;\\=z";
    EXPECT_EQ(generatorOptionsFromPreference(generatorPreference(options)), options);
    options.separator.clear();
    EXPECT_EQ(generatorOptionsFromPreference(generatorPreference(options)), options);
}

TEST(GeneratorOptions, OddPreferencesReadAsDefaults)
{
    const GeneratorViewOptions options = generatorOptionsFromPreference(
        "kind:other words:99 list:odd separator:slash casing:odd add:odd hackerify:odd salt:odd length:x upper:0 lower:0 digits:0 symbols:0 excluded:2 :");
    EXPECT_EQ(options.kind, GeneratorViewOptions::Kind::Words);
    EXPECT_EQ(options.words, GeneratorViewOptions::maximumWords);
    EXPECT_EQ(options.separator, "-");
    EXPECT_EQ(options.length, 20);
    EXPECT_EQ(options.casing, GeneratorViewOptions::Casing::Title);
    EXPECT_TRUE(options.added.empty());
    EXPECT_EQ(options.salt, GeneratorViewOptions::Salt::None);
    EXPECT_EQ(classCount(options), 1);
    EXPECT_EQ(options.excluded, "");
}

TEST(GeneratorOptions, LinesKeepWordsWhole)
{
    using Lines = std::vector<std::string>;
    GeneratorViewOptions options;
    EXPECT_EQ(passwordLines("", options, 10), Lines());
    EXPECT_EQ(passwordLines("one-two-three", options, 10), (Lines{"one-two-", "three"}));
    EXPECT_EQ(passwordLines("one-two-three", options, 13), (Lines{"one-two-three"}));
    // A word longer than the line breaks where it must.
    EXPECT_EQ(passwordLines("three-one", options, 4), (Lines{"thre", "e-", "one"}));
    options.separator = " + ";
    EXPECT_EQ(passwordLines("one + two + three", options, 12), (Lines{"one + two + ", "three"}));
    options.separator.clear();
    EXPECT_EQ(passwordLines("OneTwoThree", options, 8), (Lines{"OneTwo", "Three"}));
    EXPECT_EQ(passwordLines("onetwothree", options, 8), (Lines{"onetwoth", "ree"}));
    options.kind = GeneratorViewOptions::Kind::Characters;
    EXPECT_EQ(passwordLines("Ab-Cd-Ef", options, 4), (Lines{"Ab-C", "d-Ef"}));
    // Characters, not bytes.
    EXPECT_EQ(passwordLines("\xC3\xA9\xC3\xB1z", options, 2), (Lines{"\xC3\xA9\xC3\xB1", "z"}));
}

TEST(PreferencesData, ChoiceIndex)
{
    const std::vector<int>& lock = lockAfterChoices();
    EXPECT_EQ(lock.front(), 0);
    EXPECT_EQ(choiceIndex(lock, 0), 0u);
    EXPECT_EQ(choiceIndex(lock, -5), 0u);
    EXPECT_EQ(choiceIndex(lock, 300), 2u);
    EXPECT_EQ(choiceIndex(lock, 3600), 5u);
    // An unlisted value takes the nearest choice, never "Never".
    EXPECT_EQ(choiceIndex(lock, 5), 1u);
    EXPECT_EQ(choiceIndex(lock, 1000), 3u);
    EXPECT_EQ(choiceIndex(lock, 999999), 5u);
    EXPECT_EQ(choiceIndex(clearClipboardChoices(), 45), 2u);
}
