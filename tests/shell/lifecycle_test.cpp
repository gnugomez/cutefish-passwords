// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "app/clipboard_guard.h"
#include "shell/settingscontroller.h"
#include "ui/browserview.h"
#include "ui/entrydetail.h"
#include "ui/entryeditor.h"
#include "ui/entrylist.h"
#include "ui/settingswindow.h"
#include "ui/sidebar.h"
#include "ui/unlockview.h"
#include "vault/search.h"

#include "ui/keys.h"
#include "ui/window.h"

#include <filesystem>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using cutefish::ui::TestDriver;
using Content = ui::PasswordsWindow::Content;
namespace key = cutefish::ui::key;

TEST_F(ShellTest, InactivityLocksAndEmptiesTheViews)
{
    startUnlocked();
    selectTitle("Mail");
    driver().focus("header:search");
    driver().typeText("ma");
    ASSERT_TRUE(window().entryDetail().entry());

    ASSERT_TRUE(idleTimer().isActive());
    EXPECT_EQ(idleTimer().interval(), std::chrono::minutes(5));
    idleTimer().fire();
    driver().layout();
    EXPECT_EQ(session->state(), app::State::Locked);
    EXPECT_EQ(window().content(), Content::Unlock);
    EXPECT_TRUE(window().entryList().rows().empty());
    EXPECT_FALSE(window().entryDetail().entry().has_value());
    EXPECT_TRUE(window().sidebar().items().empty());
    EXPECT_TRUE(window().searchText().empty());
    EXPECT_TRUE(driver().hasFocus("unlock:password"));
}

TEST_F(ShellTest, InputInTheWindowCountsAsActivity)
{
    startUnlocked();
    const int starts = idleTimer().starts;
    driver().click("entries:list");
    EXPECT_GT(idleTimer().starts, starts);
    const int afterClick = idleTimer().starts;
    driver().typeKey(key::Down);
    EXPECT_GT(idleTimer().starts, afterClick);
}

TEST_F(ShellTest, SettingsAreAppliedAtOnce)
{
    startUnlocked();
    std::unique_ptr<TestDriver> dialog = openSettings(ui::SettingsSection::General);
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:path"), databasePath);
    dialog->click("preferences:lockAfter");
    ASSERT_TRUE(dialog->choosePopupItem("15 minutes"));
    EXPECT_EQ(preferences->autoLockMinutes(), 15);
    session->noteActivity();
    EXPECT_EQ(idleTimer().interval(), std::chrono::minutes(15));

    scrollTo(*dialog, "page:general", "preferences:clearClipboard");
    dialog->click("preferences:clearClipboard");
    ASSERT_TRUE(dialog->choosePopupItem("10 seconds"));
    EXPECT_EQ(preferences->clipboardClearSeconds(), 10);
    EXPECT_EQ(guard->clearAfterSeconds(), 10);

    dialog->click("preferences:lockWithScreen");
    EXPECT_FALSE(preferences->lockOnScreenLock());
    systemEvents.screenLocked.emit();
    EXPECT_EQ(session->state(), app::State::Unlocked);
    dialog->click("preferences:lockWithScreen");
    systemEvents.screenLocked.emit();
    EXPECT_EQ(session->state(), app::State::Locked);

    // Another database, from General.
    const std::string other = scratch.file("other.kdbx");
    writeSampleDatabase(other);
    files.answers.push_back(other);
    ASSERT_TRUE(dialog->click("settings:section:files"));
    ASSERT_TRUE(dialog->click("settings:section:general"));
    dialog->layout();
    EXPECT_EQ(preferences->settingsSection(), "general");
    scrollTo(*dialog, "page:general", "preferences:change");
    dialog->click("preferences:change");
    EXPECT_EQ(preferences->databasePath(), other);
    EXPECT_EQ(session->databasePath(), other);
    dialog->layout();
    EXPECT_EQ(dialog->text("preferences:path"), other);
    driver().layout();
    EXPECT_EQ(unlockPath(), other);

    // The preferences file holds what was chosen, and nothing secret.
    const std::string written = app::test::contents(preferencesPath);
    EXPECT_NE(written.find("other.kdbx"), std::string::npos);
    EXPECT_EQ(written.find(kPassword), std::string::npos);
}

TEST_F(ShellTest, ChangingTheDatabaseLocksTheOneOpen)
{
    startUnlocked();
    const std::string other = scratch.file("other.kdbx");
    writeSampleDatabase(other);
    preferences->setDatabasePath(other);
    EXPECT_EQ(session->state(), app::State::Locked);
    EXPECT_EQ(session->databasePath(), other);
    EXPECT_TRUE(window().entryList().rows().empty());
}

TEST_F(ShellTest, ASavedEntryOutsideTheSearchIsShownWithTheSearchCleared)
{
    startUnlocked();
    driver().focus("header:search");
    driver().typeText("chat");
    ASSERT_EQ(listedTitles(), std::vector<std::string>{"Chat"});
    driver().click("header:add");
    ASSERT_TRUE(window().browserView().isEditing());
    driver().focus("editor:input:Title");
    driver().typeText("Garden");
    driver().click("header:save");
    driver().layout();
    EXPECT_FALSE(window().browserView().isEditing());
    EXPECT_EQ(window().entryList().selected(), uuidOf("Garden"));
    EXPECT_EQ(window().entryDetail().entry()->title, "Garden");
    EXPECT_TRUE(window().searchText().empty());
}

TEST_F(ShellTest, ClosingWithoutBrowserIntegrationQuitsAfterSaving)
{
    startUnlocked();
    selectTitle("Chat");
    model::Entry edited = *session->findEntry(uuidOf("Chat"));
    edited.setValue(model::fields::Notes, "written before quitting");
    ASSERT_TRUE(session->updateEntry(edited.uuid, edited));
    shell->closeWindow();
    EXPECT_TRUE(shell->isQuitting());
    EXPECT_EQ(session->state(), app::State::Locked);
    ASSERT_TRUE(TestDriver::waitFor([this] { return exits == 1; }, std::chrono::seconds(20)));
    const std::optional<model::Database> onDisk = readBack();
    ASSERT_TRUE(onDisk);
    bool found = false;
    vault::forEachEntry(*onDisk, [&](const model::Entry& entry, auto) {
        found = found || entry.value(model::fields::Notes) == "written before quitting";
    });
    EXPECT_TRUE(found);
}

TEST_F(ShellTest, BrowserIntegrationKeepsItRunningWithoutAWindow)
{
    keepRunningForBrowsers();
    startUnlocked();
    shell->closeWindow();
    TestDriver::waitFor([this] { return shell->window() == nullptr; });
    EXPECT_EQ(shell->window(), nullptr);
    EXPECT_FALSE(shell->isQuitting());
    EXPECT_EQ(session->state(), app::State::Unlocked);

    // Opened again, as a second launch asks, then turned off: closing the
    // window now quits.
    shell->activate();
    ASSERT_NE(shell->window(), nullptr);
    preferences->setBrowserIntegration(false);
    EXPECT_FALSE(shell->isQuitting());
    shell->closeWindow();
    EXPECT_TRUE(shell->isQuitting());
    ASSERT_TRUE(TestDriver::waitFor([this] { return exits == 1; }, std::chrono::seconds(20)));
}

TEST_F(ShellTest, StartedInTheBackgroundWithoutBrowsersItQuits)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    ShellOptions options;
    options.exit = [this] { ++exits; };
    options.browser = browserOptions;
    shell = std::make_unique<Shell>(*services, std::move(options));
    const size_t timers = uiTimers.size();
    shell->startInBackground();
    EXPECT_EQ(shell->window(), nullptr);
    // A grace first, for a window the call that started it may ask for.
    EXPECT_FALSE(shell->isQuitting());
    ASSERT_EQ(uiTimers.size(), timers + 1);
    uiTimers.at(timers).fire();
    EXPECT_TRUE(shell->isQuitting());
    ASSERT_TRUE(TestDriver::waitFor([this] { return exits == 1; }, std::chrono::seconds(20)));
}

TEST_F(ShellTest, StartedInTheBackgroundAWindowAskedForStays)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    ShellOptions options;
    options.exit = [this] { ++exits; };
    shell = std::make_unique<Shell>(*services, std::move(options));
    const size_t timers = uiTimers.size();
    shell->startInBackground();
    ASSERT_EQ(uiTimers.size(), timers + 1);
    shell->activate();
    ASSERT_NE(shell->window(), nullptr);
    uiTimers.at(timers).fire();
    EXPECT_FALSE(shell->isQuitting());
}

TEST_F(ShellTest, StartedInTheBackgroundForBrowsersItStaysWindowless)
{
    keepRunningForBrowsers();
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    ShellOptions options;
    options.exit = [this] { ++exits; };
    options.browser = browserOptions;
    shell = std::make_unique<Shell>(*services, std::move(options));
    const size_t timers = uiTimers.size();
    shell->startInBackground();
    EXPECT_EQ(shell->window(), nullptr);
    EXPECT_FALSE(shell->isQuitting());
    EXPECT_EQ(uiTimers.size(), timers);
    EXPECT_TRUE(shell->browserIntegration().isListening());
    // The remembered database waits, locked.
    EXPECT_EQ(session->state(), app::State::Locked);
    // A launch from the menu then shows the window as usual.
    shell->activate();
    EXPECT_NE(shell->window(), nullptr);
}

TEST_F(ShellTest, QuitFromTheMenuGoesThroughTheSession)
{
    startUnlocked();
    selectTitle("Mail");
    chooseForField("Password", "Copy Password");
    window().quitRequested.emit();
    EXPECT_TRUE(clipboard.text.empty());
    ASSERT_TRUE(TestDriver::waitFor([this] { return exits == 1; }));
    shell->quit();
    EXPECT_EQ(exits, 1);
}

TEST_F(ShellTest, LockingClosesTheFileDialogInProgress)
{
    writeSampleDatabase(databasePath);
    app::test::OtherProgram other(databasePath, kPassword);
    ASSERT_TRUE(other.change([](model::Database& database) {
        model::Attachment attachment;
        attachment.name = "recovery.txt";
        attachment.data = std::make_shared<const std::string>("recovery codes");
        database.root.entries.front().attachments.push_back(attachment);
    }));
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    selectTitle("Chat");
    EXPECT_TRUE(clickInRow("detail:attachment:recovery.txt", "detail:save:recovery.txt"));
    ASSERT_TRUE(files.pending);
    shell->lock();
    EXPECT_EQ(files.cancels, 1);
    EXPECT_FALSE(files.pending);

    // A dialog asked for while locked, the key file's, stays open through
    // a failed unlock.
    driver().click("unlock:moreOptions");
    driver().layout();
    ASSERT_TRUE(driver().click("unlock:keyFile"));
    ASSERT_TRUE(files.pending);
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::KeyFile);
    unlockWith("not the password");
    EXPECT_EQ(files.cancels, 1);
}

TEST_F(ShellTest, ClosingTheWindowOrQuittingClosesTheFileDialog)
{
    keepRunningForBrowsers();
    startUnlocked();
    shell->closeWindow();
    EXPECT_EQ(files.cancels, 1);
    shell->quit();
    EXPECT_GE(files.cancels, 2);
}

TEST_F(ShellTest, AFailedSaveOffersToRetry)
{
    startUnlocked();
    selectTitle("Chat");
    model::Entry edited = *session->findEntry(uuidOf("Chat"));
    edited.setValue(model::fields::Notes, "kept until it can be written");
    ASSERT_TRUE(session->updateEntry(edited.uuid, edited));
    // Neither a new file nor a write over this one is allowed.
    std::filesystem::permissions(databasePath, std::filesystem::perms::owner_read);
    std::filesystem::permissions(scratch.path(), std::filesystem::perms::owner_read | std::filesystem::perms::owner_exec);
    saveNow();
    driver().layout();
    EXPECT_EQ(session->saveState(), app::SaveState::Failed);
    EXPECT_TRUE(driver().showsText("Changes can’t be saved: writing the database file isn’t allowed."));
    std::filesystem::permissions(scratch.path(), std::filesystem::perms::owner_all);
    std::filesystem::permissions(databasePath, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    EXPECT_TRUE(driver().clickText("Retry"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20)));
    EXPECT_EQ(session->saveState(), app::SaveState::Idle);
    const std::optional<model::Database> onDisk = readBack();
    ASSERT_TRUE(onDisk);
    EXPECT_EQ(vault::findEntry(*onDisk, edited.uuid).item->value(model::fields::Notes), "kept until it can be written");
}

TEST_F(ShellTest, ACopyKeptByAFailedSaveIsNamedUntilShown)
{
    preferences->setWriteInPlace(true);
    startUnlocked();
    *writesInPlaceFail = true;
    model::Entry edited = *session->findEntry(uuidOf("Chat"));
    edited.setValue(model::fields::Notes, "first try");
    ASSERT_TRUE(session->updateEntry(edited.uuid, edited));
    saveNow();
    const std::string kept = session->keptCopy();
    ASSERT_FALSE(kept.empty());
    driver().layout();
    EXPECT_TRUE(driver().showsText("Changes can’t be saved, and the database file may be damaged. Its previous "
                                   "version is kept at " + kept + "."));

    // The next failure has another cause, and the copy is named again.
    edited.setValue(model::fields::Notes, "second try");
    ASSERT_TRUE(session->updateEntry(edited.uuid, edited));
    saveNow();
    while (session->saveState() == app::SaveState::Saving && saveTimer().isActive())
        saveNow();
    ASSERT_EQ(session->saveState(), app::SaveState::Failed);
    ASSERT_NE(session->saveFailure().error, vault::StorageError::NotRestored);
    driver().layout();
    const std::string named = "The database file’s previous version is still kept at " + kept + ".";
    EXPECT_TRUE(driver().showsText(named));
    EXPECT_TRUE(driver().clickText("Show in Files"));
    EXPECT_EQ(urls.revealedFiles, std::vector<std::string>{kept});
    EXPECT_TRUE(session->keptCopy().empty());
}

TEST_F(ShellTest, AKeyChangedElsewhereAsksForTheNewOne)
{
    startUnlocked();
    app::test::OtherProgram other(databasePath, kPassword);
    ASSERT_TRUE(other.rekey("a new password"));
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(waitForState(app::State::Locked));
    TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20));
    driver().layout();
    EXPECT_EQ(window().content(), Content::Unlock);
    EXPECT_EQ(driver().text("unlock:error"),
              "The database’s password or key file was changed on another device. Unlock it with the new one.");
    unlockWith("a new password");
    EXPECT_EQ(session->state(), app::State::Unlocked);
}

TEST_F(ShellTest, SettingsShowsWhereBackupsGo)
{
    urls.canReveal = true;
    startUnlocked();
    std::unique_ptr<cutefish::ui::TestDriver> dialog = openSettings(ui::SettingsSection::Files);
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:backups"), scratch.file("backups"));
    // Without the browser integration there is no Browsers section.
    EXPECT_FALSE(dialog->shows("settings:section:browsers"));
    ASSERT_TRUE(dialog->shows("preferences:revealBackups"));
    EXPECT_TRUE(dialog->click("preferences:revealBackups"));
    EXPECT_EQ(urls.revealed, std::vector<std::string>{scratch.file("backups")});
}
