// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/shell.h"

#include "shell/activity.h"
#include "shell/browsercontroller.h"
#include "shell/browserprompter.h"
#include "shell/editingcontroller.h"
#include "shell/quickaccesscontroller.h"
#include "shell/services.h"
#include "shell/settingscontroller.h"
#include "shell/windowcontroller.h"

#include "app/clipboard_guard.h"
#include "app/copies.h"
#include "app/preferences.h"
#include "ui/passwordswindow.h"
#include "ui/quickaccess.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "ui/application.h"
#include "ui/shortcut_convention.h"
#include "ui/toast.h"
#include "ui/window.h"

#include <filesystem>

namespace passwords::shell {

using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

// The window and what works it, made together and gone together.
struct Shell::MainWindow
{
    MainWindow(Services& services, const ShellOptions& options, BrowserIntegration& integration,
               std::function<void()> onActivity)
        : window(ui::PasswordsWindow::Options{.restoresSize = options.restoresSize})
        , controller(window, services)
        , browser(window, services)
        , editing(window, services, browser)
        , settings(window, services, SettingsContext{&integration, options.backupDirectory})
        , activity(&window.window(), std::move(onActivity))
    {
    }

    ui::PasswordsWindow window;
    WindowController controller;
    BrowserController browser;
    EditingController editing;
    SettingsController settings;
    ActivityWatcher activity;
    cutefish::base::Subscription quitRequested;
};

Shell::Shell(Services& services, ShellOptions options)
    : m_services(services)
    , m_options(std::move(options))
    , m_quick(std::make_unique<ui::QuickAccess>(m_options.statusItems))
{
    m_quick->view().setCommandKeys(cutefish::ui::commandKeys());
    m_quickController = std::make_unique<QuickAccessController>(*m_quick, m_services);
    m_quickController->onShowEntry = [this](const model::Uuid& uuid) { showEntry(uuid); };
    m_quickController->onOpenApplication = [this] { activate(); };
    m_quickController->onNewEntry = [this] {
        activate();
        if (m_main && m_services.session.state() == app::State::Unlocked)
            m_main->editing.newEntry();
    };
    m_subscriptions.push_back(m_quick->openApplicationRequested.connect([this] { activate(); }));
    m_subscriptions.push_back(m_quick->lockRequested.connect([this] { lock(); }));
    m_subscriptions.push_back(m_quick->quitRequested.connect([this] { quit(); }));
    m_subscriptions.push_back(m_quick->opened.connect([this] {
        m_quickActivity = std::make_unique<ActivityWatcher>(m_quick->window(), [this] { noteActivity(); });
    }));

    m_prompter = std::make_unique<BrowserPrompter>();
    m_browser = std::make_unique<BrowserIntegration>(m_services, *m_prompter, m_options.browser);
    m_prompter->setSuffixList(m_browser->suffixList());
    m_subscriptions.push_back(m_browser->unlockRequested.connect([this] { showUnlock(); }));
    m_subscriptions.push_back(m_prompter->pendingChanged.connect(
        [this] { m_quick->setAttention(!m_prompter->prompts().empty()); }));
    m_subscriptions.push_back(m_quick->attentionRequested.connect([this] { m_prompter->presentOldest(); }));

    m_copies = std::make_unique<app::CopyMerger>(m_services.session);
    m_subscriptions.push_back(m_copies->copiesChanged.connect([this] { offerCopies(); }));
    m_subscriptions.push_back(
        m_copies->finished.connect([this](const app::CopiesMerged& result) { copiesMerged(result); }));

    m_subscriptions.push_back(m_services.preferences.changed.connect([this] { applyPreferences(); }));
    m_subscriptions.push_back(m_services.session.stateChanged.connect([this](app::State state) {
        if (state != app::State::Unlocked)
            m_services.clipboard.clearSecret();
    }));

    const std::string path = m_services.preferences.databasePath();
    m_appliedPath = path;
    if (!path.empty())
        m_services.session.setDatabasePath(path);
    applyPreferences();
}

Shell::~Shell()
{
    m_quickActivity.reset();
    m_main.reset();
    // The server's questions go before the prompter that shows them.
    m_browser.reset();
    m_prompter.reset();
    m_copies.reset();
}

void Shell::applyPreferences()
{
    app::Preferences& preferences = m_services.preferences;
    app::Session& session = m_services.session;
    session.setAutoLockMinutes(preferences.autoLockMinutes());
    session.setLockOnSystemEvents(preferences.lockOnScreenLock());
    m_services.clipboard.setClearAfterSeconds(preferences.clipboardClearSeconds());
    m_quick->setStatusItemVisible(m_options.statusItems && preferences.showInMenuBar());
    if (m_browser)
        m_browser->apply();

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
        m_main = std::make_unique<MainWindow>(m_services, m_options, *m_browser, [this] { noteActivity(); });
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
    if (!m_quick->isStatusItemVisible()) {
        quit();
        return;
    }
    // The close button's handler is still running on the window: it goes
    // once that is over.
    std::shared_ptr<MainWindow> closing = std::move(m_main);
    closing->window.window().onCloseRequested = nullptr;
    cutefish::ui::Application::instance()->loop().post([closing] {});
}

void Shell::showQuickAccess(const std::string&)
{
    if (m_quitting)
        return;
    m_quick->open();
}

void Shell::showUnlock()
{
    if (m_quitting || m_services.session.state() != app::State::Locked)
        return;
    // The main window in front already shows the form. Anything else is
    // raised only by a new window, which the compositor focuses as it maps.
    if (m_main && m_main->window.window().isActive())
        return;
    m_quick->openCentred();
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

void Shell::showEntry(const model::Uuid& uuid)
{
    activate();
    if (m_main)
        m_main->browser.showEntry(uuid);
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
    m_quick->close();
    m_browser.reset();
    m_services.clipboard.clearSecret();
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

} // namespace passwords::shell
