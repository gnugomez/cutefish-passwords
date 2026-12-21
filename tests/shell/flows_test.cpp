// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "shell/windowcontroller.h"
#include "ui/entrylist.h"
#include "ui/newdatabasedialog.h"
#include "ui/unlockview.h"

#include "ui/keys.h"
#include "ui/window.h"

#include <algorithm>
#include <filesystem>
#include <fstream>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using Content = ui::PasswordsWindow::Content;
namespace key = cutefish::ui::key;

TEST_F(ShellTest, FirstRunCreatesADatabaseAndShowsTheBrowser)
{
    start();
    EXPECT_EQ(window().content(), Content::Welcome);

    files.answers.push_back(scratch.file("Mine"));
    driver().click("welcome:create");
    ASSERT_EQ(files.requests.size(), 1u);
    EXPECT_EQ(files.requests[0].purpose, FileDialogs::Purpose::CreateDatabase);

    std::unique_ptr<cutefish::ui::TestDriver> sheet = dialogDriver();
    ASSERT_NE(sheet, nullptr);
    EXPECT_EQ(sheet->text("newDatabase:name"), "Mine");
    EXPECT_EQ(sheet->text("newDatabase:place"), scratch.file("Mine.kdbx"));
    sheet->focus("newDatabase:password");
    sheet->typeText("a much longer passphrase");
    EXPECT_FALSE(sheet->text("newDatabase:strengthLabel").empty());
    sheet->focus("newDatabase:confirm");
    sheet->typeText("a much longer passphras");
    EXPECT_EQ(sheet->text("newDatabase:problem"), "The passwords are not the same.");
    sheet->click("newDatabase:create");
    EXPECT_NE(driver().dialog(), nullptr);
    sheet->typeText("e");
    sheet->click("newDatabase:create");
    sheet.reset();

    ASSERT_TRUE(waitForState(app::State::Unlocked));
    driver().layout();
    EXPECT_EQ(window().content(), Content::Browser);
    EXPECT_EQ(preferences->databasePath(), scratch.file("Mine.kdbx"));
    EXPECT_EQ(session->database().meta.databaseName, "Mine");
    databasePath = scratch.file("Mine.kdbx");
    const std::optional<model::Database> onDisk = readBack("a much longer passphrase");
    ASSERT_TRUE(onDisk);
    EXPECT_EQ(onDisk->meta.databaseName, "Mine");
}

TEST_F(ShellTest, CreatingRefusesToReplaceAFile)
{
    start();
    std::ofstream(scratch.file("taken.kdbx")) << "precious";
    files.answers.push_back(scratch.file("taken.kdbx"));
    driver().click("welcome:create");
    std::unique_ptr<cutefish::ui::TestDriver> sheet = dialogDriver();
    ASSERT_NE(sheet, nullptr);
    sheet->focus("newDatabase:password");
    sheet->typeText("pw");
    sheet->focus("newDatabase:confirm");
    sheet->typeText("pw");
    sheet->typeKey(key::Return);
    sheet.reset();
    driver().layout();
    EXPECT_EQ(session->state(), app::State::NoDatabase);
    EXPECT_TRUE(driver().showsText(
        "A file named “taken.kdbx” is already there. Choose another name for the new database."));
    EXPECT_EQ(app::test::contents(scratch.file("taken.kdbx")), "precious");
}

TEST_F(ShellTest, OpenThenWrongThenRightPassword)
{
    writeSampleDatabase(databasePath);
    start();
    files.answers.push_back(databasePath);
    driver().click("welcome:open");
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::OpenDatabase);
    EXPECT_EQ(preferences->databasePath(), databasePath);
    EXPECT_EQ(window().content(), Content::Unlock);
    EXPECT_EQ(unlockPath(), databasePath);

    unlockWith("wrong");
    EXPECT_EQ(session->state(), app::State::Locked);
    EXPECT_EQ(window().content(), Content::Unlock);
    EXPECT_EQ(driver().text("unlock:error"), "The password or key file is not correct.");
    // A hardware key on other devices looks the same: the quieter line says so.
    EXPECT_TRUE(driver().shows("unlock:hint"));
    EXPECT_NE(driver().text("unlock:hint").find("hardware key"), std::string::npos);
    EXPECT_FALSE(window().unlockView().isBusy());

    unlockWith(kPassword);
    EXPECT_EQ(session->state(), app::State::Unlocked);
    EXPECT_EQ(window().content(), Content::Browser);
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Bank", "Chat", "Mail"}));
}

TEST_F(ShellTest, UnlockingIsBusyWhileTheKeyIsDerived)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    start();
    driver().focus("unlock:password");
    driver().typeText(kPassword);
    driver().typeKey(key::Return);
    EXPECT_EQ(session->state(), app::State::Unlocking);
    EXPECT_TRUE(window().unlockView().isBusy());
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    EXPECT_FALSE(window().unlockView().isBusy());
}

TEST_F(ShellTest, AMissingFileGivesItsOwnSentence)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    start();
    std::filesystem::remove(databasePath);
    unlockWith(kPassword);
    EXPECT_EQ(driver().text("unlock:error"), "The database file can’t be read.");
    EXPECT_FALSE(driver().shows("unlock:hint"));
}

TEST_F(ShellTest, TheKeyFileIsRememberedForTheDatabase)
{
    const std::string keyFile = scratch.file("my.key");
    std::ofstream(keyFile) << "any bytes at all make a key file";
    model::Database database = vault::createDatabase("Keyed", now);
    kdbx::CompositeKey composite;
    composite.setPassword(kPassword);
    ASSERT_TRUE(composite.setKeyFile(app::test::contents(keyFile)));
    const kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(composite, app::test::fastKdf());
    ASSERT_TRUE(derived);
    ASSERT_TRUE(vault::saveDatabase(databasePath, database, *derived.value));
    preferences->setDatabasePath(databasePath);
    start();

    files.answers.push_back(keyFile);
    window().unlockView().chooseKeyFileRequested.emit();
    EXPECT_EQ(window().unlockView().keyFile(), keyFile);
    unlockWith(kPassword);
    ASSERT_EQ(session->state(), app::State::Unlocked);
    EXPECT_EQ(preferences->keyFilePath(databasePath), keyFile);

    session->lock();
    driver().layout();
    EXPECT_EQ(window().unlockView().keyFile(), keyFile);
}

TEST_F(ShellTest, OtherCopiesOfTheDatabaseAreOfferedAndMerged)
{
    writeSampleDatabase(databasePath);
    // A sync service's conflict file with an entry this one lacks, and one
    // that does not open with this password.
    const std::string copy = scratch.file("db (conflicted copy 2026-12-01).kdbx");
    writeDatabase(copy, {{"", {{"Laptop only", "sam", "laptop secret", "", {}, {}}}}});
    const std::string foreign = scratch.file("db.sync-conflict-20261201.kdbx");
    ASSERT_TRUE(shell::test::writeDatabase(foreign, "another password", now, {{"", {{"x", "", "", "", {}, {}}}}}));
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    ASSERT_EQ(session->state(), app::State::Unlocked);
    EXPECT_TRUE(driver().showsText("2 other copies of this database have changes this one may lack."));
    EXPECT_TRUE(driver().clickText("Merge"));
    cutefish::ui::TestDriver::waitFor([this] { return saveTimer().isActive(); });
    saveNow();
    cutefish::ui::TestDriver::waitFor([&copy] { return !std::filesystem::exists(copy); });
    driver().layout();
    const std::vector<std::string> titles = listedTitles();
    EXPECT_NE(std::ranges::find(titles, "Laptop only"), titles.end());
    EXPECT_FALSE(std::filesystem::exists(copy));
    EXPECT_TRUE(std::filesystem::exists(scratch.file("backups/db (conflicted copy 2026-12-01).kdbx")));
    EXPECT_TRUE(std::filesystem::exists(foreign));
    EXPECT_TRUE(driver().showsText(
        "Merged the other copy and moved it to the backups. These don’t open with this database’s password and were "
        "left in place: db.sync-conflict-20261201.kdbx."));
}
