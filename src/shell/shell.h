// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/session.h"
#include "model/model.h"
#include "shell/browserintegration.h"

#include "base/signal.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace passwords::app {
class CopyMerger;
struct CopiesMerged;
}

namespace passwords::ui {
class PasswordsWindow;
class QuickAccess;
}

namespace passwords::shell {

class ActivityWatcher;
class BrowserController;
class BrowserPrompter;
class EditingController;
class QuickAccessController;
class SettingsController;
class WindowController;
struct Services;

struct ShellOptions
{
    // Hang quick access from a status item, where the compositor shows them.
    bool statusItems = false;
    // The window opens at the size the user left it at (the real
    // application only: tests must not touch the toolkit's settings file).
    bool restoresSize = false;
    // The application's themed icon.
    std::string iconSource;
    // Where the session keeps the previous versions of the database, as
    // Settings shows it; empty: none shown.
    std::string backupDirectory;
    BrowserOptions browser;
    // Ends the process's loop, once the session has written everything.
    std::function<void()> exit;
};

// The running application around one session: it applies the preferences
// to the session and the clipboard guard as they change, takes copied
// secrets off the clipboard when the database locks, keeps the menu bar's
// quick access, and makes the window when it is wanted.
//
// Closing the window while the menu bar item shows destroys the window and
// its controllers: the process stays, holding the session (locked or not,
// with its auto-lock), and runs no timer of its own and updates no view
// until the window or quick access is opened again. With the item hidden,
// closing the window quits. Quitting always goes through
// Session::shutdown(), so edits not written yet are.
class Shell
{
public:
    Shell(Services& services, ShellOptions options);
    ~Shell();

    Shell(const Shell&) = delete;
    Shell& operator=(const Shell&) = delete;

    // The window, made and shown if need be, and raised with the token.
    void activate(const std::string& activationToken = {});
    void showQuickAccess(const std::string& activationToken = {});
    void lock();
    void quit();
    // The window's close button.
    void closeWindow();

    // Null while the window is closed.
    ui::PasswordsWindow* window() const;
    BrowserController* browser() const;
    WindowController* windowController() const;
    SettingsController* settings() const;
    ui::QuickAccess& quickAccess() const { return *m_quick; }
    BrowserIntegration& browserIntegration() const { return *m_browser; }
    BrowserPrompter& prompter() const { return *m_prompter; }
    app::CopyMerger& copies() const { return *m_copies; }
    bool isQuitting() const { return m_quitting; }

private:
    struct MainWindow;

    void applyPreferences();
    void noteActivity();
    void showEntry(const model::Uuid& uuid);
    // A browser waits for the database: the unlock form, in front.
    void showUnlock();
    // Unmerged copies beside the database: a toast in the window offers to
    // merge them.
    void offerCopies();
    void copiesMerged(const app::CopiesMerged& result);

    Services& m_services;
    ShellOptions m_options;
    std::unique_ptr<MainWindow> m_main;
    std::unique_ptr<ui::QuickAccess> m_quick;
    std::unique_ptr<QuickAccessController> m_quickController;
    std::unique_ptr<ActivityWatcher> m_quickActivity;
    std::unique_ptr<BrowserPrompter> m_prompter;
    std::unique_ptr<BrowserIntegration> m_browser;
    std::unique_ptr<app::CopyMerger> m_copies;
    // The database path last taken from the preferences.
    std::string m_appliedPath;
    bool m_quitting = false;
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::shell
