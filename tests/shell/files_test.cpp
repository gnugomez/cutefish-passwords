// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "shell/settingscontroller.h"
#include "ui/preferencesdialog.h"
#include "vault/storage.h"

#include <filesystem>
#include <sys/stat.h>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using cutefish::ui::TestDriver;

TEST_F(ShellTest, SettingsChoosesHowTheFileIsSaved)
{
    startUnlocked();
    shell->settings()->open();
    std::unique_ptr<TestDriver> dialog = dialogDriver();
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:saveMethod"), "Replace the File Safely");
    EXPECT_NE(dialog->text("preferences:filesNote").find("checked before it takes the old one’s place"),
              std::string::npos);

    ASSERT_TRUE(dialog->click("preferences:saveMethod"));
    dialog->choosePopupItem("Write Directly to the File");
    EXPECT_TRUE(preferences->writeInPlace());
    EXPECT_TRUE(session->fileOptions().writeInPlace);

    // The next save writes over the file itself.
    struct stat before{};
    ::stat(databasePath.c_str(), &before);
    model::Entry edited = *session->findEntry(uuidOf("Chat"));
    edited.setValue(model::fields::Notes, "written in place");
    ASSERT_TRUE(session->updateEntry(edited.uuid, edited));
    saveNow();
    struct stat after{};
    ::stat(databasePath.c_str(), &after);
    EXPECT_EQ(after.st_ino, before.st_ino);
    EXPECT_TRUE(readBack());
}

TEST_F(ShellTest, SettingsKeepsAsManyBackupsAsAsked)
{
    startUnlocked();
    shell->settings()->open();
    std::unique_ptr<TestDriver> dialog = dialogDriver();
    EXPECT_TRUE(dialog->shows("preferences:keepBackups"));
    EXPECT_EQ(dialog->text("preferences:backupCount"), "3");
    ASSERT_TRUE(dialog->click("preferences:backupCount"));
    dialog->choosePopupItem("5");
    EXPECT_EQ(preferences->backupsToKeep(), 5);
    EXPECT_EQ(session->fileOptions().backupsToKeep, 5);

    ASSERT_TRUE(dialog->click("preferences:keepBackups"));
    dialog->layout();
    EXPECT_FALSE(preferences->backupsEnabled());
    EXPECT_EQ(session->fileOptions().backupsToKeep, 0);
    EXPECT_FALSE(dialog->shows("preferences:backupCount"));
    EXPECT_FALSE(dialog->shows("preferences:backups"));
}

TEST_F(ShellTest, SettingsMovesTheBackupsAndWarnsAboutASyncedFolder)
{
    startUnlocked();
    shell->settings()->open();
    std::unique_ptr<TestDriver> dialog = dialogDriver();
    const std::string elsewhere = scratch.file("elsewhere");
    std::filesystem::create_directory(elsewhere);
    files.answers.push_back(elsewhere);
    ASSERT_TRUE(dialog->click("preferences:changeBackupFolder"));
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::BackupFolder);
    EXPECT_EQ(preferences->backupDirectory(), elsewhere);
    EXPECT_EQ(session->backupDirectory(), elsewhere);
    dialog->layout();
    EXPECT_EQ(dialog->text("preferences:backups"), elsewhere);
    // It lies in the database's folder: whatever syncs that carries it.
    EXPECT_TRUE(dialog->shows("preferences:backupWarning"));

    model::Entry edited = *session->findEntry(uuidOf("Chat"));
    edited.setValue(model::fields::Notes, "backed up elsewhere");
    ASSERT_TRUE(session->updateEntry(edited.uuid, edited));
    saveNow();
    EXPECT_TRUE(std::filesystem::exists(vault::backupPath(databasePath, elsewhere)));

    // Choosing the default again follows the state directory.
    files.answers.push_back(scratch.file("backups"));
    ASSERT_TRUE(dialog->click("preferences:changeBackupFolder"));
    EXPECT_EQ(preferences->backupDirectory(), "");
    EXPECT_EQ(session->backupDirectory(), scratch.file("backups"));
}

TEST_F(ShellTest, AFolderThatRefusesReplacementIsToldOnce)
{
    if (::geteuid() == 0)
        GTEST_SKIP() << "Permissions do not bind the superuser";
    startUnlocked();
    // The backups are elsewhere, as they are out of the box.
    std::filesystem::create_directories(scratch.file("backups"));
    std::filesystem::permissions(scratch.path(), std::filesystem::perms::owner_read | std::filesystem::perms::owner_exec);
    model::Entry edited = *session->findEntry(uuidOf("Chat"));
    edited.setValue(model::fields::Notes, "in place");
    ASSERT_TRUE(session->updateEntry(edited.uuid, edited));
    saveNow();
    std::filesystem::permissions(scratch.path(), std::filesystem::perms::owner_all);
    driver().layout();
    EXPECT_EQ(session->saveState(), app::SaveState::Idle);
    EXPECT_TRUE(driver().showsText("This folder doesn’t let a new file replace the database, so changes are "
                                   "written directly to the file. A copy is taken before each save."));
    EXPECT_TRUE(readBack());
}
