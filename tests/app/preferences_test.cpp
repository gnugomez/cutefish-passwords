// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/preferences.h"

using namespace passwords::app;
using namespace passwords::app::test;

TEST(PreferencesTest, DefaultsWithoutAFile)
{
    ScratchDir scratch;
    const Preferences preferences(scratch.file("passwords.conf"));
    EXPECT_EQ(preferences.databasePath(), "");
    EXPECT_EQ(preferences.autoLockMinutes(), 5);
    EXPECT_TRUE(preferences.lockOnScreenLock());
    EXPECT_EQ(preferences.clipboardClearSeconds(), 30);
    EXPECT_TRUE(preferences.showInMenuBar());
    EXPECT_EQ(preferences.lastSidebarItem(), "");
    EXPECT_TRUE(preferences.columnWidths().empty());
    EXPECT_EQ(preferences.keyFilePath("/any/db.kdbx"), "");
}

TEST(PreferencesTest, ValuesSurviveARoundTrip)
{
    ScratchDir scratch;
    const std::string file = scratch.file("passwords.conf");
    int changes = 0;
    {
        Preferences preferences(file);
        auto subscription = preferences.changed.connect([&changes] { ++changes; });
        preferences.setDatabasePath("/home/me/Sync/Passwords.kdbx");
        preferences.setAutoLockMinutes(0);
        preferences.setLockOnScreenLock(false);
        preferences.setClipboardClearSeconds(12);
        preferences.setShowInMenuBar(false);
        preferences.setLastSidebarItem("group:0123");
        preferences.setColumnWidths({180, 260, 400});
        preferences.setKeyFilePath("/home/me/Sync/Passwords.kdbx", "/media/key/my.key");
        preferences.setKeyFilePath("/other/db.kdbx", "/other/key");
        // The same value again changes nothing.
        preferences.setClipboardClearSeconds(12);
        preferences.setColumnWidths({180, 260, 400});
    }
    EXPECT_EQ(changes, 9);

    Preferences preferences(file);
    EXPECT_EQ(preferences.databasePath(), "/home/me/Sync/Passwords.kdbx");
    EXPECT_EQ(preferences.autoLockMinutes(), 0);
    EXPECT_FALSE(preferences.lockOnScreenLock());
    EXPECT_EQ(preferences.clipboardClearSeconds(), 12);
    EXPECT_FALSE(preferences.showInMenuBar());
    EXPECT_EQ(preferences.lastSidebarItem(), "group:0123");
    EXPECT_EQ(preferences.columnWidths(), (std::vector<int>{180, 260, 400}));
    EXPECT_EQ(preferences.keyFilePath("/home/me/Sync/Passwords.kdbx"), "/media/key/my.key");
    EXPECT_EQ(preferences.keyFilePath("/other/db.kdbx"), "/other/key");

    preferences.setKeyFilePath("/other/db.kdbx", "");
    EXPECT_EQ(Preferences(file).keyFilePath("/other/db.kdbx"), "");
}

TEST(PreferencesTest, NegativeValuesMeanNever)
{
    ScratchDir scratch;
    Preferences preferences(scratch.file("passwords.conf"));
    preferences.setAutoLockMinutes(-3);
    preferences.setClipboardClearSeconds(-1);
    EXPECT_EQ(preferences.autoLockMinutes(), 0);
    EXPECT_EQ(preferences.clipboardClearSeconds(), 0);
}
