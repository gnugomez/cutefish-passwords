// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/preferencesdata.h"

#include "base/signal.h"

#include <memory>
#include <string>
#include <vector>

namespace cutefish::ui {
class ConfirmDialog;
}

namespace passwords::app {
class Preferences;
}

namespace passwords::ui {
class PasswordsWindow;
class PreferencesDialog;
}

namespace passwords::shell {

class BrowserIntegration;
struct Services;

// What Settings shows besides the preferences.
struct SettingsContext
{
    // Null: no Browsers section.
    BrowserIntegration* browsers = nullptr;
    std::string backupDirectory;
};

// The Settings dialog over the preferences: it shows them, and each change
// is written at once; the shell applies what the preferences hold.
class SettingsController
{
public:
    SettingsController(ui::PasswordsWindow& window, Services& services, SettingsContext context = {});
    ~SettingsController();

    SettingsController(const SettingsController&) = delete;
    SettingsController& operator=(const SettingsController&) = delete;

    void open();
    ui::PreferencesDialog& dialog() const { return *m_dialog; }

private:
    void changed(const ui::PreferencesData& data);
    void changeDatabase();
    void toggleBrowser(const std::string& id, bool on);
    ui::PreferencesData currentData() const;
    void refresh();

    ui::PasswordsWindow& m_window;
    Services& m_services;
    SettingsContext m_context;
    std::unique_ptr<ui::PreferencesDialog> m_dialog;
    std::unique_ptr<cutefish::ui::ConfirmDialog> m_confirmation;
    std::shared_ptr<char> m_alive = std::make_shared<char>();
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

ui::PreferencesData preferencesData(const app::Preferences& preferences);
// Writes what differs; the lock time is kept in whole minutes, rounded up.
void applyPreferencesData(const ui::PreferencesData& data, app::Preferences& preferences);

} // namespace passwords::shell
