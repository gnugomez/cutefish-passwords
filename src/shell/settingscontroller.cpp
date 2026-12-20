// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/settingscontroller.h"

#include "shell/browserintegration.h"
#include "shell/services.h"

#include "app/preferences.h"
#include "app/session.h"
#include "ui/dialog_window.h"
#include "ui/dialogs.h"
#include "ui/passwordswindow.h"
#include "ui/preferencesdialog.h"

#include <algorithm>

namespace passwords::shell {

ui::PreferencesData preferencesData(const app::Preferences& preferences)
{
    ui::PreferencesData data;
    data.databasePath = preferences.databasePath();
    data.lockAfterSeconds = preferences.autoLockMinutes() * 60;
    data.lockWithScreen = preferences.lockOnScreenLock();
    data.clearClipboardSeconds = preferences.clipboardClearSeconds();
    data.showInMenuBar = preferences.showInMenuBar();
    return data;
}

void applyPreferencesData(const ui::PreferencesData& data, app::Preferences& preferences)
{
    const int minutes = data.lockAfterSeconds <= 0 ? 0 : (data.lockAfterSeconds + 59) / 60;
    if (minutes != preferences.autoLockMinutes())
        preferences.setAutoLockMinutes(minutes);
    if (data.lockWithScreen != preferences.lockOnScreenLock())
        preferences.setLockOnScreenLock(data.lockWithScreen);
    const int seconds = std::max(0, data.clearClipboardSeconds);
    if (seconds != preferences.clipboardClearSeconds())
        preferences.setClipboardClearSeconds(seconds);
    if (data.showInMenuBar != preferences.showInMenuBar())
        preferences.setShowInMenuBar(data.showInMenuBar);
    if (data.browsersAvailable && data.browserIntegration != preferences.browserIntegration())
        preferences.setBrowserIntegration(data.browserIntegration);
}

SettingsController::SettingsController(ui::PasswordsWindow& window, Services& services, SettingsContext context)
    : m_window(window)
    , m_services(services)
    , m_context(std::move(context))
    , m_dialog(std::make_unique<ui::PreferencesDialog>(&window.window()))
{
    m_subscriptions.push_back(m_window.preferencesRequested.connect([this] { open(); }));
    m_subscriptions.push_back(m_dialog->changed.connect([this](ui::PreferencesData data) { changed(data); }));
    m_subscriptions.push_back(m_dialog->changeDatabaseRequested.connect([this] { changeDatabase(); }));
    m_subscriptions.push_back(m_dialog->revealBackupsRequested.connect(
        [this] { m_services.urls.revealFolder(m_context.backupDirectory); }));
    m_subscriptions.push_back(m_dialog->browserToggled.connect(
        [this](std::string id, bool on) { toggleBrowser(id, on); }));
    m_subscriptions.push_back(m_services.preferences.changed.connect([this] { refresh(); }));
    if (m_context.browsers)
        m_subscriptions.push_back(m_context.browsers->changed.connect([this] { refresh(); }));
}

SettingsController::~SettingsController() = default;

ui::PreferencesData SettingsController::currentData() const
{
    ui::PreferencesData data = preferencesData(m_services.preferences);
    data.backupDirectory = m_context.backupDirectory;
    data.canRevealBackups = !data.backupDirectory.empty() && m_services.urls.canRevealFolders();
    BrowserIntegration* browsers = m_context.browsers;
    if (!browsers || !browsers->isAvailable())
        return data;
    data.browsersAvailable = true;
    data.browserIntegration = m_services.preferences.browserIntegration();
    data.extensionName = browser::extensionDisplayName();
    data.browserError = browsers->errorText();
    data.missingSuffixList = !browsers->hasSuffixList();
    for (const BrowserState& state : browsers->browsers()) {
        data.browsers.push_back({state.id, state.name, state.manifest == BrowserState::Manifest::Ours,
                                 state.manifest == BrowserState::Manifest::Another});
    }
    return data;
}

void SettingsController::refresh()
{
    const ui::PreferencesData data = currentData();
    if (data != m_dialog->data())
        m_dialog->setData(data);
}

void SettingsController::open()
{
    m_dialog->setData(currentData());
    m_dialog->show();
}

void SettingsController::toggleBrowser(const std::string& id, bool on)
{
    BrowserIntegration* browsers = m_context.browsers;
    if (!browsers)
        return;
    const BrowserIntegration::ManifestResult result = browsers->setManifest(id, on);
    if (result != BrowserIntegration::ManifestResult::OwnedByAnother) {
        refresh();
        return;
    }
    // Another program answers this browser now: replacing it is the user's call.
    std::string name = id;
    for (const BrowserState& state : browsers->browsers()) {
        if (state.id == id)
            name = state.name;
    }
    cutefish::ui::Window* parent = m_dialog->window() ? m_dialog->window() : &m_window.window();
    m_confirmation = ui::replaceBrowserConnectionConfirmation(parent, name);
    m_confirmation->onAccepted = [this, id] {
        if (m_context.browsers)
            m_context.browsers->setManifest(id, true, true);
        refresh();
    };
    m_confirmation->onRejected = [this] { refresh(); };
    m_confirmation->show();
    // The switch stays off until the user decides.
    refresh();
}

void SettingsController::changed(const ui::PreferencesData& data)
{
    applyPreferencesData(data, m_services.preferences);
}

void SettingsController::changeDatabase()
{
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::OpenDatabase;
    request.parent = m_dialog->window() ? m_dialog->window() : &m_window.window();
    std::weak_ptr<char> alive = m_alive;
    m_services.files.choose(request, [this, alive](std::optional<std::string> path) {
        if (!alive.lock() || !path || path->empty())
            return;
        m_services.preferences.setDatabasePath(*path);
    });
}

} // namespace passwords::shell
