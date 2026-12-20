// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fake_device.h"

#include <gtest/gtest.h>

#include <thread>

using namespace passwords::hardware;
using namespace passwords::hardware::test;

static const std::string kSeed = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc";
static const std::string kSecret = "101112131415161718191a1b1c1d1e1f20212223";

static SoftwareKeys::Key key(uint32_t serial = 12345678, bool touch = false)
{
    return {serial, 2, unhex(kSecret), true, touch};
}

TEST(SoftwareKeysTest, AnswersAsARealSlotDoes)
{
    SoftwareKeys keys;
    keys.plug(key());
    const Response response = keys.challenge({12345678, 2}, unhex(kSeed), Interaction());
    ASSERT_TRUE(response);
    EXPECT_EQ(hex(response.bytes), "5a71d850c064878342ede85ae4bdd1c5d8d9edf6");
    EXPECT_EQ(response.serial, 12345678u);

    SoftwareKeys::Key fixed = key();
    fixed.variableLength = false;
    EXPECT_EQ(hex(SoftwareKeys::respond(fixed, unhex(kSeed))), "17fa71541df2631e37a63f98c86cf66397a210fc");
}

TEST(SoftwareKeysTest, MissingKeyAndEmptySlot)
{
    SoftwareKeys keys;
    EXPECT_EQ(keys.challenge({1, 2}, "x", Interaction()).error, Error::NoKey);
    keys.plug(key(7));
    EXPECT_EQ(keys.challenge({7, 1}, "x", Interaction()).error, Error::NotConfigured);
    EXPECT_EQ(keys.challenge({8, 2}, "x", Interaction()).error, Error::NoKey);
    EXPECT_TRUE(keys.challenge({0, 2}, "x", Interaction()));
}

TEST(SoftwareKeysTest, ListsSlotsAndTouch)
{
    SoftwareKeys keys;
    keys.plug(key(7, true));
    const std::vector<KeyInfo> listed = keys.list();
    ASSERT_EQ(listed.size(), 1u);
    EXPECT_EQ(listed[0].serial, 7u);
    EXPECT_FALSE(listed[0].slots[0].challengeResponse);
    EXPECT_TRUE(listed[0].slots[1].challengeResponse);
    EXPECT_TRUE(listed[0].slots[1].needsTouch);
}

TEST(SoftwareKeysTest, TouchFromAnotherThread)
{
    SoftwareKeys keys;
    keys.plug(key(7, true));
    Interaction interaction;
    interaction.touchNeeded = [&] { std::thread([&] { keys.touch(); }).detach(); };
    const Response response = keys.challenge({7, 2}, unhex(kSeed), interaction);
    ASSERT_TRUE(response);
    EXPECT_TRUE(response.touched);
    EXPECT_EQ(keys.touchesAsked(), 1);
}

TEST(SoftwareKeysTest, CancelAndUnplugEndTheWait)
{
    SoftwareKeys keys;
    keys.plug(key(7, true));
    Interaction interaction;
    interaction.cancelled = makeCancelFlag();
    interaction.touchNeeded = [&] { interaction.cancelled->store(true); };
    EXPECT_EQ(keys.challenge({7, 2}, "x", interaction).error, Error::Cancelled);

    Interaction unplugging;
    unplugging.touchNeeded = [&] { std::thread([&] { keys.unplug(7); }).detach(); };
    EXPECT_EQ(keys.challenge({7, 2}, "x", unplugging).error, Error::Failed);

    keys.plug(key(7, true));
    Interaction hurried;
    hurried.mayBlock = false;
    EXPECT_EQ(keys.challenge({7, 2}, "x", hurried).error, Error::WouldBlock);
}
