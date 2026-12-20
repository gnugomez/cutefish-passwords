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
