// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "app/commands.h"
#include "app/sync.h"
#include "shell/settingscontroller.h"
#include "ui/settingswindow.h"
#include "vault/editing.h"

#include "ui/button.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/text_field.h"

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <mutex>
#include <thread>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using cutefish::ui::TestDriver;
namespace fs = std::filesystem;
namespace key = cutefish::ui::key;

namespace {

constexpr const char* kDownload = "transfer-tool get remote:Passwords.kdbx {file}";
constexpr const char* kUpload = "transfer-tool put {file} remote:Passwords.kdbx";

// The transfer tool over a file standing for the other copy, as in the
// app's tests: "get" copies it to {file}, "put" copies {file} over it.
class FakeTransfer final : public app::CommandRunner
{
public:
    explicit FakeTransfer(std::string remote) : m_remote(std::move(remote)) {}

    app::CommandOutcome run(const std::vector<std::string>& arguments, std::chrono::milliseconds,
                            const app::CommandCancel& cancel) override
    {
        const bool get = arguments.at(1) == "get";
        {
            std::lock_guard lock(m_mutex);
            (get ? gets : puts) += 1;
        }
        app::CommandOutcome outcome;
        outcome.kind = app::CommandOutcome::Kind::Exited;
        if (hold) {
            held = true;
            while (hold && !cancel->load())
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            if (cancel->load()) {
                outcome.kind = app::CommandOutcome::Kind::Cancelled;
                held = false;
                return outcome;
            }
            held = false;
        }
        if (get && failDownloads) {
            outcome.exitCode = exitCode;
            outcome.output = "transfer-tool: connecting to remote\ntransfer-tool: remote:Passwords.kdbx: not found";
            return outcome;
        }
        std::error_code error;
        if (get)
            fs::copy_file(m_remote, arguments.at(3), fs::copy_options::overwrite_existing, error);
        else
            fs::copy_file(arguments.at(2), m_remote, fs::copy_options::overwrite_existing, error);
        outcome.exitCode = error ? 1 : 0;
        return outcome;
    }

    int getCount()
    {
        std::lock_guard lock(m_mutex);
        return gets;
    }

    int putCount()
    {
        std::lock_guard lock(m_mutex);
        return puts;
    }

    std::atomic<bool> failDownloads = false;
    std::atomic<int> exitCode = 3;
    // Keeps each command running until cleared, or until cancelled.
    std::atomic<bool> hold = false;
    std::atomic<bool> held = false;

private:
    std::mutex m_mutex;
    std::string m_remote;
    int gets = 0;
    int puts = 0;
};

class SyncShellTest : public ShellTest
{
protected:
    SyncShellTest()
    {
        remote = scratch.file("remote.kdbx");
        transfer = std::make_shared<FakeTransfer>(remote);
        syncOptions.runner = transfer;
        syncOptions.pool = &pool;
        syncOptions.directory = scratch.file("sync");
    }

    void setCommands(bool automatic = false)
    {
        app::SyncSettings settings;
        settings.downloadCommand = kDownload;
        settings.uploadCommand = kUpload;
        settings.automatic = automatic;
        preferences->setSyncSettings(databasePath, settings);
    }

    // Unlocks the sample database already written, of which the remote is a
    // copy: startUnlocked() would write another database in its place.
    void unlockSample()
    {
        preferences->setDatabasePath(databasePath);
        start();
        unlockWith(kPassword);
        ASSERT_EQ(session->state(), app::State::Unlocked);
    }

    // Lets the sync's save happen as its timer would, until it is over.
    bool finishSync()
    {
        app::Syncer& sync = *shell->syncer();
        for (int i = 0; i < 20; ++i) {
            const bool waited = TestDriver::waitFor(
                [&] { return !sync.isRunning() || (sync.phase() == app::SyncPhase::Saving && saveTimer().isActive()); },
                std::chrono::seconds(20));
            if (!waited)
                return false;
            if (!sync.isRunning())
                return true;
            saveTimer().fire();
        }
        return false;
    }

    std::unique_ptr<TestDriver> syncPage()
    {
        return openDatabaseSettings(ui::SettingsSection::DatabaseSync);
    }

    std::unique_ptr<TestDriver> confirmation()
    {
        cutefish::ui::ConfirmDialog* dialog = shell->settings()->confirmation();
        if (!dialog || !dialog->window())
            return nullptr;
        auto result = std::make_unique<TestDriver>(*dialog->window(), [](const std::string& message) {
            ADD_FAILURE() << message;
        });
        result->setKeyboardFocus(true);
        result->setActive(true);
        result->layout();
        return result;
    }

    // Scrolls the page as far as the view shows whole, then clicks it.
    static bool clickOn(TestDriver& page, const std::string& name)
    {
        page.layout();
        const double end = page.frame("page:database-sync").bottom() - 24;
        const double bottom = page.frame(name).bottom();
        if (bottom > end) {
            cutefish::ui::ScrollEvent event;
            event.deltaY = bottom - end;
            event.precise = true;
            page.scroll("page:database-sync", event);
            event.deltaY = 0;
            event.stop = true;
            page.scroll("page:database-sync", event);
            page.layout();
        }
        return page.click(name);
    }

    // Types into the field and ends its editing as Tab does.
    static void enter(TestDriver& page, const std::string& field, const std::string& text)
    {
        ASSERT_TRUE(page.focus(field));
        page.typeKey(key::letter('a'), cutefish::ui::ControlModifier);
        page.typeKey(key::Delete);
        page.typeText(text);
        page.typeKey(key::Return);
        page.layout();
    }

    std::string remote;
    std::shared_ptr<FakeTransfer> transfer;
};

} // namespace

TEST_F(SyncShellTest, NoSectionWithoutARunner)
{
    syncOptions = {};
    startUnlocked();
    EXPECT_EQ(shell->syncer(), nullptr);
    std::unique_ptr<TestDriver> page = openDatabaseSettings(ui::SettingsSection::DatabaseGeneral);
    ASSERT_NE(page, nullptr);
    EXPECT_FALSE(page->shows("settings:section:database-sync"));
    EXPECT_TRUE(page->shows("settings:section:database-security"));
}

TEST_F(SyncShellTest, CommandsAreCheckedAndKeptPerDatabase)
{
    startUnlocked();
    std::unique_ptr<TestDriver> page = syncPage();
    ASSERT_NE(page, nullptr);
    EXPECT_TRUE(page->shows("settings:section:database-sync"));
    EXPECT_EQ(page->text("preferences:syncStatus"), "Never");
    EXPECT_FALSE(page->find("preferences:syncNow")->isEnabled());
    EXPECT_EQ(page->text("preferences:syncNowDetail"), "Enter both commands to sync.");
    EXPECT_FALSE(page->find("preferences:uploadDatabase")->isEnabled());
    EXPECT_FALSE(page->shows("preferences:commandProblem"));
    EXPECT_FALSE(page->shows("preferences:syncFailure"));

    // A command without the file is refused, and stays as typed.
    enter(*page, "preferences:downloadCommand", "transfer-tool get remote:Passwords.kdbx");
    EXPECT_EQ(preferences->syncSettings(databasePath).downloadCommand, "");
    EXPECT_TRUE(page->shows("preferences:commandProblem"));
    EXPECT_EQ(page->text("preferences:commandProblem"), "The command needs {file}, where the database file goes.");
    EXPECT_EQ(page->text("preferences:downloadCommand"), "transfer-tool get remote:Passwords.kdbx");

    enter(*page, "preferences:downloadCommand", kDownload);
    EXPECT_FALSE(page->shows("preferences:commandProblem"));
    EXPECT_EQ(preferences->syncSettings(databasePath).downloadCommand, kDownload);
    EXPECT_FALSE(page->find("preferences:syncNow")->isEnabled());
    enter(*page, "preferences:uploadCommand", std::string("  ") + kUpload + " ");
    EXPECT_EQ(preferences->syncSettings(databasePath).uploadCommand, kUpload);
    EXPECT_TRUE(page->find("preferences:syncNow")->isEnabled());
    EXPECT_TRUE(page->find("preferences:uploadDatabase")->isEnabled());

    ASSERT_TRUE(clickOn(*page, "preferences:syncAutomatic"));
    EXPECT_TRUE(preferences->syncSettings(databasePath).automatic);
    // Clearing a command turns automatic sync off.
    enter(*page, "preferences:uploadCommand", "");
    EXPECT_FALSE(preferences->syncSettings(databasePath).automatic);
    EXPECT_EQ(transfer->getCount() + transfer->putCount(), 0);
    // Kept for this database only.
    EXPECT_EQ(preferences->syncSettings(scratch.file("other.kdbx")), app::SyncSettings());
}

TEST_F(SyncShellTest, CommandsStillBeingTypedAllowAndStartASync)
{
    startUnlocked();
    std::unique_ptr<TestDriver> page = syncPage();
    ASSERT_NE(page, nullptr);
    enter(*page, "preferences:downloadCommand", kDownload);
    EXPECT_FALSE(page->find("preferences:syncNow")->isEnabled());

    ASSERT_TRUE(page->focus("preferences:uploadCommand"));
    page->typeText("transfer-tool put");
    page->layout();
    EXPECT_FALSE(page->find("preferences:syncNow")->isEnabled());
    EXPECT_FALSE(page->find("preferences:uploadDatabase")->isEnabled());
    page->typeText(std::string(kUpload).substr(std::string("transfer-tool put").size()));
    page->layout();
    EXPECT_EQ(preferences->syncSettings(databasePath).uploadCommand, "");
    EXPECT_TRUE(page->find("preferences:syncNow")->isEnabled());
    EXPECT_TRUE(page->find("preferences:uploadDatabase")->isEnabled());

    ASSERT_TRUE(clickOn(*page, "preferences:syncNow"));
    EXPECT_EQ(preferences->syncSettings(databasePath).uploadCommand, kUpload);
    EXPECT_TRUE(shell->syncer()->isRunning());
}

TEST_F(SyncShellTest, SyncNowShowsWhereItIsAndHowItWent)
{
    writeSampleDatabase(databasePath);
    fs::copy_file(databasePath, remote);
    ASSERT_TRUE(app::test::OtherProgram(remote, kPassword).change([this](model::Database& database) {
        vault::addEntry(database, database.root.uuid, app::test::entryTitled("From elsewhere"), now);
    }));
    setCommands();
    unlockSample();
    std::unique_ptr<TestDriver> page = syncPage();
    ASSERT_NE(page, nullptr);

    transfer->hold = true;
    ASSERT_TRUE(clickOn(*page, "preferences:syncNow"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return transfer->held.load(); }));
    page->layout();
    EXPECT_EQ(page->text("preferences:syncStatus"), "Syncing…");
    EXPECT_FALSE(page->find("preferences:syncNow")->isEnabled());
    EXPECT_FALSE(page->find("preferences:uploadDatabase")->isEnabled());
    transfer->hold = false;
    ASSERT_TRUE(finishSync());
    page->layout();
    EXPECT_TRUE(driver().showsText("Synced. Changes from the other copy were merged in."));
    EXPECT_EQ(page->text("preferences:syncStatus"), ui::savedDateText(now));
    EXPECT_TRUE(page->find("preferences:syncNow")->isEnabled());
    const std::vector<std::string> titles = app::test::titles(session->database());
    EXPECT_NE(std::find(titles.begin(), titles.end(), "From elsewhere"), titles.end());
    // The first sync uploads what it merged.
    EXPECT_EQ(transfer->putCount(), 1);
}

TEST_F(SyncShellTest, AFailureShowsTheCommandsOutput)
{
    writeSampleDatabase(databasePath);
    fs::copy_file(databasePath, remote);
    setCommands();
    transfer->failDownloads = true;
    unlockSample();
    std::unique_ptr<TestDriver> page = syncPage();
    ASSERT_NE(page, nullptr);
    ASSERT_TRUE(clickOn(*page, "preferences:syncNow"));
    ASSERT_TRUE(finishSync());
    page->layout();
    EXPECT_EQ(page->text("preferences:syncStatus"), "Failed");
    EXPECT_TRUE(page->shows("preferences:syncFailure"));
    EXPECT_EQ(page->text("preferences:syncError"),
              "The download command failed with exit status 3. Nothing was uploaded.");
    EXPECT_EQ(page->text("preferences:syncOutput"),
              "transfer-tool: connecting to remote\ntransfer-tool: remote:Passwords.kdbx: not found");
    EXPECT_TRUE(driver().showsText(
        "Sync failed: The download command failed with exit status 3. Nothing was uploaded."));
    EXPECT_EQ(transfer->putCount(), 0);

    // It got through: the failure goes.
    transfer->failDownloads = false;
    ASSERT_TRUE(clickOn(*page, "preferences:syncNow"));
    ASSERT_TRUE(finishSync());
    page->layout();
    EXPECT_FALSE(page->shows("preferences:syncFailure"));
    EXPECT_EQ(page->text("preferences:syncStatus"), ui::savedDateText(now));
}

TEST_F(SyncShellTest, AutomaticFailuresSayItOncePerStreak)
{
    writeSampleDatabase(databasePath);
    fs::copy_file(databasePath, remote);
    setCommands(true);
    transfer->failDownloads = true;
    unlockSample();
    app::Syncer& sync = *shell->syncer();
    ASSERT_TRUE(sync.syncNow());
    ASSERT_TRUE(finishSync());
    EXPECT_TRUE(
        driver().showsText("Sync failed: The download command failed with exit status 3. Nothing was uploaded."));

    // Saves that follow start automatic syncs, which fail quietly.
    transfer->exitCode = 4;
    for (int i = 0; i < 2; ++i) {
        ASSERT_TRUE(session->addEntry(session->database().root.uuid, app::test::entryTitled("n" + std::to_string(i))));
        saveNow();
        ASSERT_EQ(uiTimers.running(std::chrono::seconds(5)), 1u);
        ASSERT_EQ(uiTimers.fire(std::chrono::seconds(5)), 1u);
        ASSERT_TRUE(finishSync());
        driver().layout();
        EXPECT_FALSE(driver().showsText(
            "Sync failed: The download command failed with exit status 4. Nothing was uploaded."));
        ASSERT_TRUE(sync.lastError());
        EXPECT_EQ(sync.lastError()->command.exitCode, 4);
    }
    EXPECT_EQ(transfer->getCount(), 3);
    EXPECT_EQ(transfer->putCount(), 0);
}

TEST_F(SyncShellTest, UploadingTheDatabaseAsksFirst)
{
    writeSampleDatabase(databasePath);
    setCommands();
    startUnlocked();
    std::unique_ptr<TestDriver> page = syncPage();
    ASSERT_NE(page, nullptr);
    ASSERT_TRUE(clickOn(*page, "preferences:uploadDatabase"));
    std::unique_ptr<TestDriver> alert = confirmation();
    ASSERT_NE(alert, nullptr);
    EXPECT_TRUE(alert->showsText("Replace the Other Copy?"));
    ASSERT_TRUE(alert->clickText("Cancel"));
    EXPECT_FALSE(fs::exists(remote));

    ASSERT_TRUE(clickOn(*page, "preferences:uploadDatabase"));
    alert = confirmation();
    ASSERT_NE(alert, nullptr);
    ASSERT_TRUE(alert->clickText("Upload"));
    ASSERT_TRUE(finishSync());
    EXPECT_EQ(transfer->getCount(), 0);
    EXPECT_EQ(transfer->putCount(), 1);
    EXPECT_EQ(app::test::contents(remote), app::test::contents(databasePath));
    EXPECT_TRUE(driver().showsText("Uploaded the database."));
}

TEST_F(SyncShellTest, LockingStopsTheSync)
{
    writeSampleDatabase(databasePath);
    fs::copy_file(databasePath, remote);
    setCommands();
    unlockSample();
    transfer->hold = true;
    ASSERT_TRUE(shell->syncer()->syncNow());
    ASSERT_TRUE(TestDriver::waitFor([this] { return transfer->held.load(); }));
    session->lock();
    EXPECT_FALSE(shell->syncer()->isRunning());
    ASSERT_TRUE(TestDriver::waitFor([this] { return !transfer->held.load(); }));
    EXPECT_EQ(transfer->putCount(), 0);
    driver().layout();
    EXPECT_FALSE(driver().showsText("Sync failed: The sync was stopped."));
    // Its download goes once the command is over.
    EXPECT_TRUE(TestDriver::waitFor([this] { return fs::is_empty(scratch.file("sync")); }));
}
