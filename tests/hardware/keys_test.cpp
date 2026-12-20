// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "hardware/keys.h"

#include <gtest/gtest.h>

using namespace passwords::hardware;

TEST(KeySlotTest, TextRoundTrip)
{
    EXPECT_EQ(toText({12345678, 2}), "12345678:2");
    EXPECT_EQ(keySlotFromText("12345678:2"), (KeySlot{12345678, 2}));
    EXPECT_EQ(keySlotFromText("0:1"), (KeySlot{0, 1}));
    for (const char* bad : {"", "12", ":2", "12:", "12:3", "x:2", "12:2x", "-1:2"})
        EXPECT_FALSE(keySlotFromText(bad)) << bad;
}

TEST(UnsupportedKeysTest, NeverAnswers)
{
    UnsupportedKeys keys;
    EXPECT_FALSE(keys.isSupported());
    EXPECT_TRUE(keys.list().empty());
    EXPECT_EQ(keys.challenge({1, 2}, "x", Interaction()).error, Error::Unsupported);
}

TEST(ResponseTest, MovesWithoutCopyingTheBytes)
{
    Response first;
    first.bytes = std::string(20, 'r');
    Response second = std::move(first);
    EXPECT_EQ(second.bytes, std::string(20, 'r'));
    EXPECT_TRUE(first.bytes.empty());
}
