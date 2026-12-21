// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/shell.h"

#include "shell/activity.h"
#include "shell/browsercontroller.h"
#include "shell/browserprompter.h"
#include "shell/unlockprompt.h"
#include "shell/editingcontroller.h"
#include "shell/importcontroller.h"
#include "shell/keyringprompter.h"
#include "shell/services.h"
#include "shell/settingscontroller.h"
#include "shell/texts.h"
#include "shell/windowcontroller.h"

#include "app/clipboard_guard.h"
#include "app/copies.h"
#include "app/preferences.h"
#include "app/sync.h"
#include "browser/server.h"
#include "ui/passwordswindow.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "ui/application.h"
#include "ui/toast.h"
#include "ui/window.h"

#include <filesystem>

namespace passwords::shell {

static constexpr std::chrono::milliseconds kBackgroundGrace{2000};

using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

// The window and what works it, made together and gone together.
struct Shell::MainWindow
{
    MainWindow(Services& services, const ShellOptions& options, BrowserIntegration& integration, Keyring& keyring,
               app::Syncer* sync, std::function<void()> onActivity)
        : window(ui::PasswordsWindow::Options{.restoresSize = options.restoresSize})
        , controller(window, services)
        , browser(window, services)
        , editing(window, services, browser)
        , settings(window, services, SettingsSources{&integration, options.backupDirectory, &keyring, sync})
        , importer(window, services, options.trashDirectory)
        , activity(&window.window(), std::move(onActivity))
    {
        settings.onNewDatabase = [this] { controller.createDatabase(); };
        settings.onImport = [this] { importer.start(settings.dialogParent()); };
        settings.onSaveCopy = [this] { importer.saveCopy(settings.dialogParent()); };
        browser.keyringItem = [&keyring](const model::Uuid& uuid) {
            return keyring.isAvailable() && keyring.isServedEntry(uuid);
        };
    }

    ui::PasswordsWindow window;
    WindowController controller;
    BrowserController browser;
    EditingController editing;
    SettingsController settings;
    ImportController importer;
    ActivityWatcher activity;
    cutefish::base::Subscription quitRequested;
};

Shell::Shell(Services& services, ShellOptions options)
    : m_services(services)
    , m_options(std::move(options))
{
    // Started by the bus for the keyring, the name is published and taken
    // first, before anything slow.
    m_unlock = std::make_unique<UnlockPrompt>(m_services, m_options.iconSource);
    m_keyringPrompter = std::make_unique<KeyringPrompter>(m_services, *m_unlock, m_options.iconSource);
    m_keyringPrompter->quitting = [this] { return m_quitting; };
    m_keyringPrompter->inWindow = [this](const std::string& name) { return unlockInWindow(name); };
    m_keyring = std::make_unique<Keyring>(m_services, *m_keyringPrompter, m_options.keyring);

    m_prompter = std::make_unique<BrowserPrompter>(m_options.iconSource, m_services.timers);
    m_browser = std::make_unique<BrowserIntegration>(m_services, *m_prompter, m_options.browser);
    // Keyring clients may write a URL and a user name into their items.
    m_browser->excludedGroup = [this] { return m_keyring ? m_keyring->servedGroup() : model::Uuid(); };
    m_prompter->setSuffixList(m_browser->suffixList());
    m_subscriptions.push_back(m_browser->unlockRequested.connect([this] { showUnlock(); }));
    m_subscriptions.push_back(m_unlock->declined.connect([this] {
        if (browser::Server* server = m_browser ? m_browser->server() : nullptr)
            server->unlockDismissed();
    }));

    m_copies = std::make_unique<app::CopyMerger>(m_services.session);
    m_subscriptions.push_back(m_copies->copiesChanged.connect([this] { offerCopies(); }));
    m_subscriptions.push_back(
        m_copies->finished.connect([this](const app::CopiesMerged& result) { copiesMerged(result); }));

    // Made before anything that saves, so that it sees each save; its
    // timers are made here, and only here.
    if (m_options.sync.runner && m_options.sync.pool) {
        app::SyncEnvironment sync;
        sync.pool = m_options.sync.pool;
        sync.runner = m_options.sync.runner;
        sync.clock = m_services.clock;
        sync.timers = m_services.timers;
        sync.directory = m_options.sync.directory;
        m_syncer = std::make_unique<app::Syncer>(m_services.session, m_services.preferences, std::move(sync));
        m_subscriptions.push_back(
            m_syncer->finished.connect([this](const app::SyncResult& result) { syncFinished(result); }));
    }

    m_subscriptions.push_back(m_services.preferences.changed.connect([this] {
        applyPreferences();
        quitIfIdle();
    }));
    m_lastState = m_services.session.state();
    m_subscriptions.push_back(m_services.session.stateChanged.connect([this](app::State state) {
        if (state != app::State::Unlocked)
            m_services.clipboard.clearSecret();
        // A dialog asked for while unlocked, such as where an attachment
        // goes, is not answered once locked.
        if (m_lastState == app::State::Unlocked && state != app::State::Unlocked)
            m_services.files.cancel();
        m_lastState = state;
    }));

    const std::string path = m_services.preferences.databasePath();
    m_appliedPath = path;
    if (!path.empty())
        m_services.session.setDatabasePath(path);
    applyPreferences();
}

Shell::~Shell()
{
    *m_alive = false;
    m_services.files.cancel();
    // The windows' settings follow the keyring and the browsers: they go
    // first.
    m_main.reset();
    m_closing.clear();
    // Its waiting programs are answered while the card is still there.
    m_keyring.reset();
    m_keyringPrompter.reset();
    m_unlock.reset();
    // The server's questions go before the prompter that shows them.
    m_browser.reset();
    m_prompter.reset();
    m_copies.reset();
    m_syncer.reset();
}

void Shell::applyPreferences()
{
    app::Preferences& preferences = m_services.preferences;
    app::Session& session = m_services.session;
    session.setAutoLockMinutes(preferences.autoLockMinutes());
    session.setLockOnSystemEvents(preferences.lockOnScreenLock());
    app::QuickUnlockLifetime quickUnlockLifetime;
    if (const int minutes = preferences.quickUnlockMinutes(); minutes > 0)
        quickUnlockLifetime = std::chrono::minutes(minutes);
    session.setQuickUnlock(preferences.quickUnlock(), quickUnlockLifetime);
    m_services.clipboard.setClearAfterSeconds(preferences.clipboardClearSeconds());
    app::FileOptions files;
    files.writeInPlace = preferences.writeInPlace();
    files.backupsToKeep = preferences.backupsEnabled() ? preferences.backupsToKeep() : 0;
    files.backupDirectory = preferences.backupDirectory();
    session.setFileOptions(std::move(files));
    if (m_browser)
        m_browser->apply();
    if (m_keyring)
        m_keyring->apply();

    // Only a path the preferences changed to is applied: the session is
    // told of the database it created itself before the preferences are.
    const std::string path = preferences.databasePath();
    if (path == m_appliedPath)
        return;
    m_appliedPath = path;
    if (path != session.databasePath() || session.state() == app::State::NoDatabase)
        session.setDatabasePath(path);
}

void Shell::noteActivity()
{
    m_services.session.noteActivity();
}

void Shell::activate(const std::string& activationToken)
{
    if (m_quitting)
        return;
    if (!m_main) {
        m_main = std::make_unique<MainWindow>(m_services, m_options, *m_browser, *m_keyring, m_syncer.get(),
                                              [this] { noteActivity(); });
        ui::PasswordsWindow& window = m_main->window;
        if (!m_options.iconSource.empty())
            window.setIconSource(m_options.iconSource);
        m_main->quitRequested = window.quitRequested.connect([this] { quit(); });
        window.window().onCloseRequested = [this] { closeWindow(); };
        window.window().show();
        offerCopies();
    }
    m_main->window.window().activate(activationToken);
}

void Shell::closeWindow()
{
    if (!m_main)
        return;
    if (!keepsRunning()) {
        quit();
        return;
    }
    m_services.files.cancel();
    // The close button's handler is still running on the window: it goes
    // once that is over.
    m_main->window.window().onCloseRequested = nullptr;
    m_closing.push_back(std::move(m_main));
    cutefish::ui::Application::instance()->loop().post([this, alive = m_alive] {
        if (*alive)
            m_closing.clear();
    });
}

void Shell::startInBackground()
{
    if (keepsRunning())
        return;
    // Started by the bus for a call that may open a window, which comes
    // once the loop runs.
    m_backgroundGrace = m_services.timers();
    m_backgroundGrace->onTimeout = [this] { quitIfIdle(); };
    m_backgroundGrace->start(kBackgroundGrace);
}

bool Shell::keepsRunning() const
{
    const bool browsers = m_browser && m_browser->isAvailable() && m_services.preferences.browserIntegration();
    const bool keyring = m_keyring && m_keyring->isAvailable() && m_services.preferences.keyring();
    return browsers || keyring;
}

void Shell::quitIfIdle()
{
    if (m_backgroundGrace && m_backgroundGrace->isActive())
        return;
    if (!m_quitting && !m_main && !keepsRunning())
        quit();
}

void Shell::showUnlock()
{
    // The main window in front already shows the form. Anything else is
    // raised only by a new window, which the compositor focuses as it maps.
    const bool inFront = m_main && m_main->window.window().isActive();
    if (m_quitting || inFront || !m_unlock->show(UnlockReason{UnlockReason::Asker::Browser, {}, {}})) {
        if (browser::Server* server = m_browser ? m_browser->server() : nullptr)
            server->unlockNotShown();
    }
}

bool Shell::unlockInWindow(const std::string& name)
{
    if (!m_main || !m_main->window.window().isActive() || m_unlock->isOpen())
        return false;
    m_main->window.toast().show(name.empty() ? std::string(tr("An app is waiting for the database to be unlocked."))
                                             : format(tr("“{app}” is waiting for the database to be unlocked."),
                                                      {{"app", name}}),
                                cutefish::ui::Toast::Long);
    return true;
}

static std::string fileNames(const std::vector<std::string>& paths)
{
    std::string names;
    for (const std::string& path : paths) {
        if (!names.empty())
            names += ", ";
        names += std::filesystem::path(path).filename().string();
    }
    return names;
}

void Shell::offerCopies()
{
    if (!m_main || m_copies->copies().empty() || m_copies->isMerging())
        return;
    const size_t count = m_copies->copies().size();
    m_main->window.toast().show(
        trn("Another copy of this database has changes this one may lack.",
            "{n} other copies of this database have changes this one may lack.", uint64_t(count)),
        cutefish::ui::Toast::Long, tr("Merge"), [this] { m_copies->merge(); });
}

void Shell::copiesMerged(const app::CopiesMerged& result)
{
    if (!m_main)
        return;
    std::string text;
    if (!result.merged.empty()) {
        text = m_services.session.backupDirectory().empty()
                   ? trn("Merged the other copy.", "Merged {n} other copies.", uint64_t(result.merged.size()))
                   : trn("Merged the other copy and moved it to the backups.",
                         "Merged {n} other copies and moved them to the backups.", uint64_t(result.merged.size()));
    }
    if (!result.unreadable.empty()) {
        if (!text.empty())
            text += " ";
        text += format(tr("These don’t open with this database’s password and were left in place: {files}."),
                       {{"files", fileNames(result.unreadable)}});
    }
    if (!result.notMoved.empty()) {
        if (!text.empty())
            text += " ";
        text += format(tr("These couldn’t be moved and were left in place: {files}."),
                       {{"files", fileNames(result.notMoved)}});
    }
    if (!text.empty())
        m_main->window.toast().show(text, cutefish::ui::Toast::Long);
}

void Shell::syncFinished(const app::SyncResult& result)
{
    if (!m_main || (!result.manual && !(result.error && result.firstFailure)))
        return;
    cutefish::ui::Toast& toast = m_main->window.toast();
    if (!result.error) {
        toast.show(result.uploadOnly ? tr("Uploaded the database.")
                   : result.merged   ? tr("Synced. Changes from the other copy were merged in.")
                                     : tr("Synced."));
        return;
    }
    // Cancelled: the database locked, which says enough.
    if (result.error->kind == app::SyncError::Kind::Command
        && result.error->command.kind == app::CommandOutcome::Kind::Cancelled)
        return;
    toast.show(format(tr("Sync failed: {reason}"), {{"reason", syncErrorText(*result.error)}}),
               cutefish::ui::Toast::Long, tr("Details"), [this] {
                   if (m_main)
                       m_main->settings.showSyncSettings();
               });
}

void Shell::lock()
{
    m_services.session.lock();
}

void Shell::quit()
{
    if (m_quitting)
        return;
    m_quitting = true;
    m_services.files.cancel();
    // Programs waiting for the keyring are answered and the name released
    // before the last save, which may take a while.
    m_keyring->shutdown();
    m_unlock->close();
    m_browser->shutdown();
    m_services.clipboard.clearSecret();
    if (m_syncer)
        m_syncer->stop();
    m_services.session.shutdown([this] {
        if (m_options.exit)
            m_options.exit();
    });
}

ui::PasswordsWindow* Shell::window() const
{
    return m_main ? &m_main->window : nullptr;
}

BrowserController* Shell::browser() const
{
    return m_main ? &m_main->browser : nullptr;
}

WindowController* Shell::windowController() const
{
    return m_main ? &m_main->controller : nullptr;
}

SettingsController* Shell::settings() const
{
    return m_main ? &m_main->settings : nullptr;
}

ImportController* Shell::importer() const
{
    return m_main ? &m_main->importer : nullptr;
}

} // namespace passwords::shell
