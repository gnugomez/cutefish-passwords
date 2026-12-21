// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "quick_unlock_fakes.h"
#include "sample.h"
#include "support.h"

#include "app/preferences.h"
#include "shell/services.h"
#include "shell/shell.h"
#include "ui/passwordswindow.h"
#include "ui/preferencesdata.h"

#include "ui/test_driver.h"

#include <gtest/gtest.h>

#include <atomic>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace passwords::shell::test {

using app::test::FakeClipboard;
using app::test::FakeDirectoryWatches;
using app::test::FakeTimer;
using app::test::FakeTimers;
using app::test::FakeWatches;
using app::test::ScratchDir;

// Answers each request with the next path queued, or keeps it waiting.
class FakeFileDialogs final : public FileDialogs
{
public:
    void choose(const Request& request, std::function<void(std::optional<std::string> path)> done) override
    {
        requests.push_back(request);
        if (answers.empty()) {
            pending = std::move(done);
            return;
        }
        std::optional<std::string> answer = answers.front();
        answers.pop_front();
        done(std::move(answer));
    }
    // A waiting request then never answers.
    void cancel() override
    {
        ++cancels;
        pending = nullptr;
    }

    std::deque<std::optional<std::string>> answers;
    std::vector<Request> requests;
    std::function<void(std::optional<std::string>)> pending;
    int cancels = 0;
};

class FakeUrlOpener final : public UrlOpener
{
public:
    void open(const std::string& url) override { opened.push_back(url); }
    bool canRevealFolders() override { return canReveal; }
    void revealFolder(const std::string& path) override { revealed.push_back(path); }
    void revealFile(const std::string& path) override { revealedFiles.push_back(path); }

    std::vector<std::string> opened;
    bool canReveal = false;
    std::vector<std::string> revealed;
    std::vector<std::string> revealedFiles;
};

// The whole application around a real session on files in a scratch
// directory: fake timers, file notifications, clipboard, file dialogs and
// browser, and the preferences in the scratch directory too.
class ShellTest : public testing::Test
{
protected:
    ShellTest();
    ~ShellTest() override;

    static constexpr const char* kPassword = "correct horse";

    // Writes a database with a group "Work" holding "Mail", a group "Home"
    // holding "Bank" (with a one-time password and the tag "money") and
    // "Chat" at the root.
    void writeSampleDatabase(const std::string& path);
    void writeDatabase(const std::string& path, const std::vector<std::pair<std::string, std::vector<EntrySpec>>>& groups,
                       const std::map<std::string, EntryExtras>& extras = {});
    // Makes the shell (and its window, shown) over the preferences as they are.
    void start();
    // Makes the shell as the bus starts it: no window, --background.
    void startInBackground();
    // The browser integration on, in the scratch directory, so the process
    // stays with its window closed; before start().
    void keepRunningForBrowsers();
    // The sample database chosen, unlocked through the window.
    void startUnlocked();
    // Types the password into the unlock view and waits for the outcome.
    void unlockWith(const std::string& password);
    bool waitForState(app::State state);
    // Fires the session's save timer and waits for the save to end.
    void saveNow();
    std::optional<model::Database> readBack(const std::string& password = kPassword) const;

    ui::PasswordsWindow& window() { return *shell->window(); }
    cutefish::ui::TestDriver& driver();
    // A driver for the window kept over the main one, such as a dialog.
    std::unique_ptr<cutefish::ui::TestDriver> dialogDriver();
    // Opens Settings at the section and drives its window.
    std::unique_ptr<cutefish::ui::TestDriver> openSettings(ui::SettingsSection section);
    // Null while the database is locked: the window is not offered then.
    std::unique_ptr<cutefish::ui::TestDriver> openDatabaseSettings(ui::SettingsSection section);
    // Answers the dialog asking for the current password before a change
    // of the key, typing `password` and Return; false when none is open.
    bool giveCurrentPassword(const std::string& password = kPassword);
    // Scrolls the settings page named until the view named shows whole.
    static void scrollTo(cutefish::ui::TestDriver& settings, const std::string& page, const std::string& name);
    // Answers the open alert by its button's text.
    void answerAlert(const std::string& button);
    // The row titles the list shows.
    std::vector<std::string> listedTitles();
    model::Uuid uuidOf(const std::string& title);
    void selectTitle(const std::string& title);
    // The pointer over the view, as a row's actions show only then, and a
    // click on its action.
    bool clickInRow(const std::string& row, const std::string& action);
    // A click on a field of the entry shown, and an item of the menu it opens.
    bool chooseForField(const std::string& key, const std::string& item);
    // The file the unlock view names, which its text shows by name only.
    std::string unlockPath();
    // The ticker: the newest timer the window's controllers made.
    FakeTimer* ticker();

    FakeTimer& saveTimer() { return sessionTimers.at(0); }
    FakeTimer& reloadTimer() { return sessionTimers.at(1); }
    FakeTimer& idleTimer() { return sessionTimers.at(2); }
    FakeTimer& clipboardTimer() { return clipboardTimers.at(0); }
    FakeTimer& deviceTimer() { return sessionTimers.at(3); }

    cutefish::base::ThreadPool pool{1};
    ScratchDir scratch;
    FakeTimers sessionTimers;
    FakeTimers clipboardTimers;
    FakeTimers uiTimers;
    FakeWatches watches;
    // Nothing plugged in until a test plugs a key.
    std::shared_ptr<hardware::SoftwareKeys> hardwareKeys = std::make_shared<hardware::SoftwareKeys>();
    FakeDirectoryWatches deviceWatches;
    // Unlocking with the system's password: a store and an authorization
    // service that are there, until a test says otherwise.
    std::shared_ptr<app::test::FakeKeptKeyStore> keptKeys = std::make_shared<app::test::FakeKeptKeyStore>();
    std::shared_ptr<app::test::FakeAuthorizer> authorizer = std::make_shared<app::test::FakeAuthorizer>();
    app::test::FakeElapsed elapsed;
    // While set, a write over the file in place stops halfway, the restore
    // of what it held too.
    std::shared_ptr<std::atomic<bool>> writesInPlaceFail = std::make_shared<std::atomic<bool>>(false);
    app::SystemEvents systemEvents;
    model::Time now = 1'800'000'000;
    FakeClipboard clipboard;
    FakeFileDialogs files;
    FakeUrlOpener urls;
    std::string databasePath;
    std::string preferencesPath;
    // What start() gives the shell for the browser integration: none.
    BrowserOptions browserOptions;
    // And for the keyring: none.
    KeyringOptions keyringOptions;
    // And for syncing: none, so no Sync section.
    SyncOptions syncOptions;
    std::unique_ptr<app::ClipboardGuard> guard;
    std::unique_ptr<app::Preferences> preferences;
    std::unique_ptr<app::Session> session;
    std::unique_ptr<Services> services;
    std::unique_ptr<Shell> shell;
    int exits = 0;

private:
    std::unique_ptr<cutefish::ui::TestDriver> m_driver;
    ui::PasswordsWindow* m_driven = nullptr;
};

} // namespace passwords::shell::test
