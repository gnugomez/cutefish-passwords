// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "quick_unlock_fakes.h"
#include "support.h"

using namespace passwords::app;
using namespace passwords::app::test;

namespace {

class ClipboardGuardTest : public testing::Test
{
protected:
    FakeClipboard clipboard;
    FakeTimers timers;
    FakeElapsed elapsed;
    ClipboardGuard guard{clipboard, timers.factory(), elapsed.clock()};

    FakeTimer& timer() { return timers.at(0); }
};

} // namespace

TEST_F(ClipboardGuardTest, ASecretIsMarkedAndClearedAfterTheTime)
{
    guard.setClearAfterSeconds(45);
    guard.copySecret("hunter2");
    EXPECT_EQ(clipboard.text, "hunter2");
    EXPECT_TRUE(clipboard.secret);
    EXPECT_TRUE(guard.holdsSecret());
    EXPECT_TRUE(timer().isActive());
    EXPECT_EQ(timer().interval(), std::chrono::seconds(45));

    ASSERT_TRUE(timer().fire());
    EXPECT_EQ(clipboard.clears, 1);
    EXPECT_TRUE(clipboard.text.empty());
    EXPECT_FALSE(guard.holdsSecret());
}

TEST_F(ClipboardGuardTest, WhatAnotherApplicationCopiedSinceStays)
{
    guard.copySecret("hunter2");
    clipboard.takenByAnother("their text");
    ASSERT_TRUE(timer().fire());
    EXPECT_EQ(clipboard.clears, 0);
    EXPECT_EQ(clipboard.text, "their text");
}

TEST_F(ClipboardGuardTest, PlainTextIsNeitherMarkedNorCleared)
{
    guard.copyPlain("user@example.com");
    EXPECT_FALSE(clipboard.secret);
    EXPECT_FALSE(timer().isActive());
    guard.clearSecret();
    EXPECT_EQ(clipboard.clears, 0);
    EXPECT_EQ(clipboard.text, "user@example.com");
}

TEST_F(ClipboardGuardTest, PlainTextReplacingASecretStopsTheTimer)
{
    guard.copySecret("hunter2");
    guard.copyPlain("user");
    EXPECT_FALSE(timer().isActive());
    EXPECT_FALSE(guard.holdsSecret());
}

TEST_F(ClipboardGuardTest, LockAndQuitClearASecretStillHeld)
{
    guard.copySecret("hunter2");
    guard.clearSecret();
    EXPECT_EQ(clipboard.clears, 1);
    EXPECT_FALSE(timer().isActive());
    guard.clearSecret();
    EXPECT_EQ(clipboard.clears, 1);
}

TEST_F(ClipboardGuardTest, ZeroSecondsNeverClearsOnATimer)
{
    guard.setClearAfterSeconds(0);
    guard.copySecret("hunter2");
    EXPECT_FALSE(timer().isActive());
    EXPECT_TRUE(guard.holdsSecret());
}

TEST(ClipboardHintTest, TheHintIsTheConventionalOne)
{
    EXPECT_EQ(kPasswordManagerHintType, "x-kde-passwordManagerHint");
    EXPECT_EQ(kPasswordManagerHintSecret, "secret");
}

TEST_F(ClipboardGuardTest, TimeAsleepCountsOnResume)
{
    guard.setClearAfterSeconds(30);
    guard.copySecret("hunter2");
    // Asleep past the time: the loop's timer has not fired, the resume
    // clears at once.
    elapsed.now += std::chrono::seconds(31);
    guard.resumed();
    EXPECT_EQ(clipboard.clears, 1);
    EXPECT_FALSE(guard.holdsSecret());
    EXPECT_FALSE(timer().isActive());
}

TEST_F(ClipboardGuardTest, AShortSleepLeavesTheRestOfTheTime)
{
    guard.setClearAfterSeconds(30);
    guard.copySecret("hunter2");
    elapsed.now += std::chrono::seconds(20);
    guard.resumed();
    EXPECT_EQ(clipboard.clears, 0);
    EXPECT_TRUE(timer().isActive());
    EXPECT_EQ(timer().interval(), std::chrono::seconds(10));
    ASSERT_TRUE(timer().fire());
    EXPECT_EQ(clipboard.clears, 1);
}
