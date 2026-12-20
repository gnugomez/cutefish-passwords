// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/shell.h"

#include "shell/activity.h"
#include "shell/browsercontroller.h"
#include "shell/editingcontroller.h"
#include "shell/quickaccesscontroller.h"
#include "shell/services.h"
#include "shell/settingscontroller.h"
#include "shell/windowcontroller.h"

#include "app/clipboard_guard.h"
#include "app/preferences.h"
#include "ui/passwordswindow.h"
#include "ui/quickaccess.h"

#include "base/event_loop.h"
#include "ui/application.h"
#include "ui/shortcut_convention.h"
#include "ui/window.h"

namespace passwords::shell {

// The window and what works it, made together and gone together.
struct Shell::MainWindow
{
    MainWindow(Services& services, const ShellOptions& options, std::function<void()> onActivity)
        : window(ui::PasswordsWindow::Options{.restoresSize = options.restoresSize})
        , controller(window, services)
        , browser(window, services)
        , editing(window, services, browser)
        , settings(window, services)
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
}

void Shell::applyPreferences()
{
    app::Preferences& preferences = m_services.preferences;
    app::Session& session = m_services.session;
    session.setAutoLockMinutes(preferences.autoLockMinutes());
    session.setLockOnSystemEvents(preferences.lockOnScreenLock());
    m_services.clipboard.setClearAfterSeconds(preferences.clipboardClearSeconds());
    m_quick->setStatusItemVisible(m_options.statusItems && preferences.showInMenuBar());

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
        m_main = std::make_unique<MainWindow>(m_services, m_options, [this] { noteActivity(); });
        ui::PasswordsWindow& window = m_main->window;
        if (!m_options.iconSource.empty())
            window.setIconSource(m_options.iconSource);
        m_main->quitRequested = window.quitRequested.connect([this] { quit(); });
        window.window().onCloseRequested = [this] { closeWindow(); };
        window.window().show();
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
