// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/preferences.h"

#include <sys/stat.h>

#include <fstream>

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
    EXPECT_EQ(preferences.lastSidebarItem(), "");
    EXPECT_TRUE(preferences.columnWidths().empty());
    EXPECT_EQ(preferences.keyFilePath("/any/db.kdbx"), "");
    EXPECT_FALSE(preferences.keyring());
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
        preferences.setLastSidebarItem("group:0123");
        preferences.setColumnWidths({180, 260, 400});
        preferences.setKeyFilePath("/home/me/Sync/Passwords.kdbx", "/media/key/my.key");
        preferences.setKeyFilePath("/other/db.kdbx", "/other/key");
        preferences.setKeyring(true);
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
    EXPECT_EQ(preferences.lastSidebarItem(), "group:0123");
    EXPECT_EQ(preferences.columnWidths(), (std::vector<int>{180, 260, 400}));
    EXPECT_EQ(preferences.keyFilePath("/home/me/Sync/Passwords.kdbx"), "/media/key/my.key");
    EXPECT_EQ(preferences.keyFilePath("/other/db.kdbx"), "/other/key");
    EXPECT_TRUE(preferences.keyring());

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

TEST(PreferencesTest, HardwareKeysAreRememberedPerDatabase)
{
    ScratchDir scratch;
    const std::string file = scratch.file("passwords.conf");
    {
        Preferences preferences(file);
        preferences.setHardwareKey("/home/me/Sync/Passwords.kdbx", passwords::hardware::KeySlot{12345678, 2});
        preferences.setHardwareKey("/other/db.kdbx", passwords::hardware::KeySlot{0, 1});
    }
    Preferences preferences(file);
    EXPECT_EQ(preferences.hardwareKey("/home/me/Sync/Passwords.kdbx"), (passwords::hardware::KeySlot{12345678, 2}));
    EXPECT_EQ(preferences.hardwareKey("/other/db.kdbx"), (passwords::hardware::KeySlot{0, 1}));
    EXPECT_FALSE(preferences.hardwareKey("/never/seen.kdbx"));
    // Only the serial and slot are written.
    EXPECT_NE(contents(file).find("12345678:2"), std::string::npos);

    preferences.setHardwareKey("/other/db.kdbx", std::nullopt);
    EXPECT_FALSE(Preferences(file).hardwareKey("/other/db.kdbx"));
}

TEST(PreferencesTest, FileHandlingDefaultsAndLimits)
{
    ScratchDir scratch;
    const std::string file = scratch.file("passwords.conf");
    {
        Preferences preferences(file);
        EXPECT_FALSE(preferences.writeInPlace());
        EXPECT_TRUE(preferences.backupsEnabled());
        EXPECT_EQ(preferences.backupsToKeep(), 3);
        EXPECT_EQ(preferences.backupDirectory(), "");
        preferences.setWriteInPlace(true);
        preferences.setBackupsEnabled(false);
        preferences.setBackupsToKeep(0);
        preferences.setBackupDirectory("/media/backups");
    }
    Preferences preferences(file);
    EXPECT_TRUE(preferences.writeInPlace());
    EXPECT_FALSE(preferences.backupsEnabled());
    // Turning backups off is its own switch: the count stays at least one.
    EXPECT_EQ(preferences.backupsToKeep(), 1);
    EXPECT_EQ(preferences.backupDirectory(), "/media/backups");
}

// Each Settings window opens at the section it last showed.
TEST(PreferencesTest, EachSettingsWindowRemembersItsSection)
{
    ScratchDir scratch;
    const std::string file = scratch.file("passwords.conf");
    {
        Preferences preferences(file);
        EXPECT_EQ(preferences.settingsSection(), "");
        EXPECT_EQ(preferences.databaseSettingsSection(), "");
        EXPECT_EQ(preferences.generatorOptions(), "");
        preferences.setGeneratorOptions("kind:words words:5");
        preferences.setSettingsSection("files");
        preferences.setDatabaseSettingsSection("database-security");
    }
    Preferences preferences(file);
    EXPECT_EQ(preferences.settingsSection(), "files");
    EXPECT_EQ(preferences.generatorOptions(), "kind:words words:5");
    EXPECT_EQ(preferences.databaseSettingsSection(), "database-security");
}

TEST(PreferencesTest, SyncIsKeptPerDatabase)
{
    ScratchDir scratch;
    const std::string file = scratch.file("passwords.conf");
    const std::string first = "/home/me/Passwords.kdbx";
    const std::string second = "/home/me/Other/Work.kdbx";
    SyncSettings settings;
    settings.downloadCommand = "transfer-tool copy 'remote:My Files/Passwords.kdbx' {file}";
    settings.uploadCommand = "transfer-tool copy {file} \"remote:My Files/\\\"quoted\\\"\" --flag=a\\b";
    settings.automatic = true;
    settings.timeoutSeconds = 90;
    int changes = 0;
    {
        Preferences preferences(file);
        auto subscription = preferences.changed.connect([&changes] { ++changes; });
        EXPECT_EQ(preferences.syncSettings(first), SyncSettings());
        EXPECT_FALSE(preferences.lastSync(first));
        preferences.setSyncSettings(first, settings);
        // The same again changes nothing.
        preferences.setSyncSettings(first, settings);
        preferences.setLastSync(first, SyncRecord{1'800'000'000, "ab12"});
    }
    EXPECT_EQ(changes, 2);

    Preferences preferences(file);
    EXPECT_EQ(preferences.syncSettings(first), settings);
    EXPECT_EQ(preferences.lastSync(first), (SyncRecord{1'800'000'000, "ab12"}));
    EXPECT_EQ(preferences.syncSettings(second), SyncSettings());
    EXPECT_FALSE(preferences.lastSync(second));

    // The timeout stays within reason; empty commands and the defaults are
    // not kept.
    settings.timeoutSeconds = 0;
    preferences.setSyncSettings(second, settings);
    EXPECT_EQ(Preferences(file).syncSettings(second).timeoutSeconds, 1);
    preferences.setSyncSettings(first, SyncSettings());
    preferences.setLastSync(first, std::nullopt);
    EXPECT_EQ(Preferences(file).syncSettings(first), SyncSettings());
    EXPECT_FALSE(Preferences(file).lastSync(first));
    EXPECT_EQ(contents(file).find("SyncDownload/2f686f6d652f6d652f50617373776f7264732e6b646278"), std::string::npos);
}

TEST(PreferencesTest, UnlockingWithTheSystemPasswordIsOffForADay)
{
    ScratchDir scratch;
    const std::string file = scratch.file("passwords.conf");
    {
        Preferences preferences(file);
        EXPECT_FALSE(preferences.quickUnlock());
        EXPECT_EQ(preferences.quickUnlockMinutes(), 24 * 60);
        preferences.setQuickUnlock(true);
        preferences.setQuickUnlockMinutes(0);
    }
    {
        Preferences preferences(file);
        EXPECT_TRUE(preferences.quickUnlock());
        EXPECT_EQ(preferences.quickUnlockMinutes(), 0);
        for (const int minutes : Preferences::quickUnlockChoices()) {
            preferences.setQuickUnlockMinutes(minutes);
            EXPECT_EQ(preferences.quickUnlockMinutes(), minutes);
        }
        // Only the choices offered.
        preferences.setQuickUnlockMinutes(90);
        EXPECT_EQ(preferences.quickUnlockMinutes(), 24 * 60);
    }
    writeRaw(file, "[Security]\nquickUnlock=true\nquickUnlockMinutes=-5\n");
    Preferences preferences(file);
    EXPECT_TRUE(preferences.quickUnlock());
    EXPECT_EQ(preferences.quickUnlockMinutes(), 24 * 60);
}

TEST(PreferencesTest, TheCompactListIsOffUntilTurnedOn)
{
    ScratchDir scratch;
    const std::string file = scratch.file("passwords.conf");
    {
        Preferences preferences(file);
        EXPECT_FALSE(preferences.compactList());
        int changes = 0;
        auto counted = preferences.changed.connect([&changes] { ++changes; });
        preferences.setCompactList(true);
        EXPECT_TRUE(preferences.compactList());
        EXPECT_EQ(changes, 1);
    }
    EXPECT_TRUE(Preferences(file).compactList());
    EXPECT_NE(contents(file).find("[Appearance]"), std::string::npos);
    Preferences(file).setCompactList(false);
    EXPECT_FALSE(Preferences(file).compactList());
}

TEST(PreferencesTest, TheListKeepsAWidthForEachForm)
{
    ScratchDir scratch;
    const std::string file = scratch.file("passwords.conf");
    {
        Preferences preferences(file);
        EXPECT_EQ(preferences.listWidth(), 0);
        EXPECT_EQ(preferences.compactListWidth(), 0);
        // A file from before the list's own key: its width followed the sidebar's.
        preferences.setColumnWidths({210, 300});
        EXPECT_EQ(preferences.listWidth(), 300);
        preferences.setListWidth(320);
        preferences.setCompactListWidth(560);
    }
    Preferences preferences(file);
    EXPECT_EQ(preferences.listWidth(), 320);
    EXPECT_EQ(preferences.compactListWidth(), 560);
    EXPECT_NE(contents(file).find("compactListWidth=560"), std::string::npos);
    preferences.setCompactListWidth(-5);
    EXPECT_EQ(Preferences(file).compactListWidth(), 0);
}

namespace {

mode_t modeOf(const std::string& path)
{
    struct stat status{};
    return ::stat(path.c_str(), &status) == 0 ? status.st_mode & 07777 : 0;
}

} // namespace

TEST(PreferencesTest, TheFileIsTheOwnersOnly)
{
    ScratchDir scratch;
    const std::string file = scratch.file("settings/passwords.conf");
    const mode_t before = ::umask(022);
    ASSERT_TRUE(makePreferencesPrivate(file));
    EXPECT_EQ(modeOf(file), 0600u);
    {
        Preferences preferences(file);
        EXPECT_EQ(preferences.autoLockMinutes(), 5);
        preferences.setDatabasePath("/home/me/Passwords.kdbx");
        preferences.setAutoLockMinutes(9);
    }
    // Each save replaces the file and keeps its mode.
    EXPECT_EQ(modeOf(file), 0600u);
    EXPECT_EQ(Preferences(file).autoLockMinutes(), 9);

    // One written before, under the umask, is tightened.
    const std::string old = scratch.file("old.conf");
    std::ofstream(old) << "[Security]\nautoLockMinutes=7\n";
    ASSERT_EQ(modeOf(old), 0644u);
    ASSERT_TRUE(makePreferencesPrivate(old));
    EXPECT_EQ(modeOf(old), 0600u);
    EXPECT_EQ(Preferences(old).autoLockMinutes(), 7);
    ::umask(before);
}
