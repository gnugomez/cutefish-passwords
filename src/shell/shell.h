// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/session.h"
#include "model/model.h"
#include "shell/browserintegration.h"
#include "shell/keyring.h"

#include "base/signal.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace passwords::app {
class CommandRunner;
class CopyMerger;
class Syncer;
struct CopiesMerged;
struct SyncResult;
}

namespace cutefish::base {
class ThreadPool;
}

namespace passwords::ui {
class PasswordsWindow;
}

namespace passwords::shell {

class BrowserController;
class BrowserPrompter;
class EditingController;
class KeyringPrompter;
class ImportController;
class SettingsController;
class UnlockPrompt;
class WindowController;
struct Services;

// Syncing the database through the user's commands; without a runner,
// no Sync section.
struct SyncOptions
{
    std::shared_ptr<app::CommandRunner> runner;
    cutefish::base::ThreadPool* pool = nullptr;
    // Where downloads go, private to the user.
    std::string directory;
};

struct ShellOptions
{
    // The window opens at the size the user left it at (the real
    // application only: tests must not touch the toolkit's settings file).
    bool restoresSize = false;
    // The application's themed icon.
    std::string iconSource;
    // Where the session keeps the previous versions of the database, as
    // Settings shows it; empty: none shown.
    std::string backupDirectory;
    // The user's trash, where an imported CSV file can go; empty: none.
    std::string trashDirectory;
    BrowserOptions browser;
    KeyringOptions keyring;
    SyncOptions sync;
    // Other programs of the user may read the application's memory on this
    // system (no tracing restriction), which Settings warns of.
    bool memoryReadableByOthers = false;
    // Ends the process's loop, once the session has written everything.
    std::function<void()> exit;
};

// The running application around one session: it applies the preferences
// to the session and the clipboard guard as they change, takes copied
// secrets off the clipboard when the database locks, and makes the window
// when it is wanted.
//
// The process lives while its window is open, or while a background
// service is on: Browser Integration, to answer browsers, or the keyring,
// to answer other programs. Closing the window with one on destroys the
// window and its controllers: the process stays, holding the session
// (locked or not, with its auto-lock), and runs no timer of its own and
// updates no view until a window is wanted again. With both off,
// closing the last window quits, and a start in the background (as the
// session bus starts it for a browser) quits after a short grace.
// Quitting always goes through Session::shutdown(), so edits not written
// yet are; the keyring's waiting programs are answered first.
class Shell
{
public:
    Shell(Services& services, ShellOptions options);
    ~Shell();

    Shell(const Shell&) = delete;
    Shell& operator=(const Shell&) = delete;

    // The window, made and shown if need be, and raised with the token.
    void activate(const std::string& activationToken = {});
    // Started without a window, to answer browsers: it stays only while
    // keepsRunning(), or for a short grace for a window asked for by the
    // call that had the bus start it.
    void startInBackground();
    // Whether the process stays with no window open: a background
    // service is on.
    bool keepsRunning() const;
    void lock();
    void quit();
    // The window's close button.
    void closeWindow();

    // Null while the window is closed.
    ui::PasswordsWindow* window() const;
    BrowserController* browser() const;
    WindowController* windowController() const;
    SettingsController* settings() const;
    ImportController* importer() const;
    BrowserIntegration& browserIntegration() const { return *m_browser; }
    BrowserPrompter& prompter() const { return *m_prompter; }
    UnlockPrompt& unlockPrompt() const { return *m_unlock; }
    Keyring& keyring() const { return *m_keyring; }
    KeyringPrompter& keyringPrompter() const { return *m_keyringPrompter; }
    app::CopyMerger& copies() const { return *m_copies; }
    // Null without SyncOptions' runner.
    app::Syncer* syncer() const { return m_syncer.get(); }
    bool isQuitting() const { return m_quitting; }

private:
    struct MainWindow;

    void applyPreferences();
    void noteActivity();
    // A browser waits for the database: the unlock prompt, in front.
    void showUnlock();
    // A program waits for the keyring while the main window, in front,
    // shows the unlock form: it says so there. False when it is not.
    bool unlockInWindow(const std::string& name);
    // Quits when no window is open and nothing keeps the process.
    void quitIfIdle();
    // Unmerged copies beside the database: a toast in the window offers to
    // merge them.
    void offerCopies();
    void copiesMerged(const app::CopiesMerged& result);
    // A manual sync says how it went; an automatic one only its first
    // failure after one that got through.
    void syncFinished(const app::SyncResult& result);

    Services& m_services;
    ShellOptions m_options;
    std::unique_ptr<MainWindow> m_main;
    // Closed windows, until the handler that closed them returns.
    std::vector<std::unique_ptr<MainWindow>> m_closing;
    std::unique_ptr<BrowserPrompter> m_prompter;
    std::unique_ptr<BrowserIntegration> m_browser;
    std::unique_ptr<UnlockPrompt> m_unlock;
    std::unique_ptr<KeyringPrompter> m_keyringPrompter;
    std::unique_ptr<Keyring> m_keyring;
    std::unique_ptr<app::CopyMerger> m_copies;
    std::unique_ptr<app::Syncer> m_syncer;
    // The database path last taken from the preferences.
    std::string m_appliedPath;
    bool m_quitting = false;
    std::unique_ptr<app::Timer> m_backgroundGrace;
    std::shared_ptr<bool> m_alive = std::make_shared<bool>(true);
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::shell
