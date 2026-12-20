// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/settingscontroller.h"

#include "shell/services.h"

#include "app/preferences.h"
#include "app/session.h"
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
}

SettingsController::SettingsController(ui::PasswordsWindow& window, Services& services)
    : m_window(window)
    , m_services(services)
    , m_dialog(std::make_unique<ui::PreferencesDialog>(&window.window()))
{
    m_subscriptions.push_back(m_window.preferencesRequested.connect([this] { open(); }));
    m_subscriptions.push_back(m_dialog->changed.connect([this](ui::PreferencesData data) { changed(data); }));
    m_subscriptions.push_back(m_dialog->changeDatabaseRequested.connect([this] { changeDatabase(); }));
    m_subscriptions.push_back(m_services.preferences.changed.connect([this] {
        const ui::PreferencesData data = preferencesData(m_services.preferences);
        if (data != m_dialog->data())
            m_dialog->setData(data);
    }));
}

SettingsController::~SettingsController() = default;

void SettingsController::open()
{
    m_dialog->setData(preferencesData(m_services.preferences));
    m_dialog->show();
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
