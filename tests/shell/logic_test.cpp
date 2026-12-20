// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "support.h"

#include "app/preferences.h"
#include "app/service.h"
#include "shell/privatefile.h"
#include "shell/services.h"
#include "shell/settingscontroller.h"
#include "shell/texts.h"

#include <gtest/gtest.h>

#include <filesystem>

using namespace passwords;
using namespace passwords::shell;

TEST(ShellLogic, OnlyWebAddressesOpen)
{
    EXPECT_EQ(websiteAddress("https://example.org/a?b"), "https://example.org/a?b");
    EXPECT_EQ(websiteAddress("  HTTP://example.org "), "HTTP://example.org");
    EXPECT_EQ(websiteAddress("example.org"), "https://example.org");
    EXPECT_EQ(websiteAddress("example.org:8443/login"), "https://example.org:8443/login");
    EXPECT_EQ(websiteAddress(""), std::nullopt);
    EXPECT_EQ(websiteAddress("   "), std::nullopt);
    EXPECT_EQ(websiteAddress("file:///etc/passwd"), std::nullopt);
    EXPECT_EQ(websiteAddress("javascript:alert(1)"), std::nullopt);
    EXPECT_EQ(websiteAddress("mailto:sam@example.org"), std::nullopt);
    EXPECT_EQ(websiteAddress("ftp://example.org"), std::nullopt);
    EXPECT_EQ(websiteAddress("https://"), std::nullopt);
    EXPECT_EQ(websiteAddress("two words"), std::nullopt);
}

TEST(ShellLogic, AnotherSettingsFileIsAnotherInstance)
{
    EXPECT_EQ(instanceServiceName(""), app::Service::kName);
    const std::string a = instanceServiceName("/tmp/a/passwords.conf");
    const std::string b = instanceServiceName("/tmp/b/passwords.conf");
    EXPECT_NE(a, app::Service::kName);
    EXPECT_NE(a, b);
    EXPECT_EQ(a, instanceServiceName("/tmp/a/passwords.conf"));
    EXPECT_EQ(a.rfind(std::string(app::Service::kName) + ".Config_", 0), 0u);
}

TEST(ShellLogic, PreferencesRoundTripThroughTheDialogsData)
{
    app::test::ScratchDir scratch;
    app::Preferences preferences(scratch.file("passwords.conf"));
    ui::PreferencesData data = preferencesData(preferences);
    EXPECT_EQ(data.lockAfterSeconds, 300);
    EXPECT_EQ(data.clearClipboardSeconds, 30);
    data.lockAfterSeconds = 90;
    data.clearClipboardSeconds = 0;
    data.showInMenuBar = false;
    data.lockWithScreen = false;
    int changes = 0;
    auto counted = preferences.changed.connect([&changes] { ++changes; });
    applyPreferencesData(data, preferences);
    EXPECT_EQ(preferences.autoLockMinutes(), 2);
    EXPECT_EQ(preferences.clipboardClearSeconds(), 0);
    EXPECT_FALSE(preferences.showInMenuBar());
    EXPECT_FALSE(preferences.lockOnScreenLock());
    EXPECT_EQ(changes, 4);
    applyPreferencesData(data, preferences);
    EXPECT_EQ(changes, 4);
}

TEST(ShellLogic, PrivateFilesAreTheUsersAlone)
{
    app::test::ScratchDir scratch;
    const std::string path = scratch.file("out.bin");
    app::test::writeRaw(path, "old and longer content");
    std::filesystem::permissions(path, std::filesystem::perms::all);
    ASSERT_TRUE(writePrivateFile(path, std::string("new\0bytes", 9)));
    EXPECT_EQ(app::test::contents(path), std::string("new\0bytes", 9));
    EXPECT_EQ(std::filesystem::status(path).permissions() & std::filesystem::perms::all,
              std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    EXPECT_FALSE(writePrivateFile(scratch.file("missing/out.bin"), "x"));
}

TEST(ShellLogic, Sentences)
{
    EXPECT_EQ(copiedText("Password", true, 30), "Password copied. It will be cleared from the clipboard in 30 seconds.");
    EXPECT_EQ(copiedText("Password", true, 0), "Password copied.");
    EXPECT_EQ(copiedText("PIN", true, 1), "“PIN” copied. It will be cleared from the clipboard in 1 second.");
    EXPECT_EQ(copiedText("UserName", false, 30), "User name copied.");
    for (app::UnlockError error : {app::UnlockError::WrongKey, app::UnlockError::UnreadableFile,
                                   app::UnlockError::UnreadableKeyFile, app::UnlockError::UnsupportedFormat,
                                   app::UnlockError::Corrupted, app::UnlockError::OlderVersion})
        EXPECT_FALSE(unlockErrorText(error).empty());
    EXPECT_NE(unlockErrorText(app::UnlockError::OlderVersion).find("version 4"), std::string::npos);
}
