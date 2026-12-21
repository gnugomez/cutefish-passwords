// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "hardware/keys.h"
#include "ui/keyringview.h"
#include "ui/preferencesdata.h"

#include "base/signal.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::ui {
class ConfirmDialog;
}

namespace passwords::app {
class Preferences;
}

namespace passwords::ui {
class HardwareKeyDialog;
class PasswordsWindow;
class PreferencesDialog;
}

namespace passwords::shell {

class BrowserIntegration;
class Keyring;
struct Services;

// What Settings shows besides the preferences.
struct SettingsContext
{
    // Null: no Browsers section.
    BrowserIntegration* browsers = nullptr;
    std::string backupDirectory;
    // Null: no Keyring section.
    Keyring* keyring = nullptr;
};

// The Settings dialog over the preferences: it shows them, and each change
// is written at once; the shell applies what the preferences hold. While
// the database is unlocked it also adds, changes or takes off its
// hardware key, after a confirmation, re-keying and saving the database.
class SettingsController
{
public:
    SettingsController(ui::PasswordsWindow& window, Services& services, SettingsContext context = {});
    ~SettingsController();

    SettingsController(const SettingsController&) = delete;
    SettingsController& operator=(const SettingsController&) = delete;

    void open();
    ui::PreferencesDialog& dialog() const { return *m_dialog; }
    ui::HardwareKeyDialog* hardwareKeyDialog() const { return m_keyDialog.get(); }
    cutefish::ui::ConfirmDialog* confirmation() const { return m_confirmation.get(); }

private:
    void changed(const ui::PreferencesData& data);
    void changeDatabase();
    void changeBackupFolder();
    void toggleBrowser(const std::string& id, bool on);
    void keyringRequested(ui::KeyringAction action, const std::string& text);
    void chooseHardwareKey();
    void confirmHardwareKey(std::optional<hardware::KeySlot> key);
    void listKeys();
    // Once the new credentials are on disk: the backups from before still
    // open with the old ones, so deleting them is offered, once.
    void offerBackupCleanup();
    ui::PreferencesData currentData() const;
    void refresh();

    ui::PasswordsWindow& m_window;
    Services& m_services;
    SettingsContext m_context;
    std::unique_ptr<ui::PreferencesDialog> m_dialog;
    std::unique_ptr<cutefish::ui::ConfirmDialog> m_confirmation;
    std::unique_ptr<ui::HardwareKeyDialog> m_keyDialog;
    // The key a change in progress puts on, remembered once it worked.
    std::optional<std::optional<hardware::KeySlot>> m_changingTo;
    bool m_offerBackupCleanup = false;
    std::shared_ptr<char> m_alive = std::make_shared<char>();
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

ui::PreferencesData preferencesData(const app::Preferences& preferences);
// The Keyring pages' data, the hand-over steps while another program has
// the keyring.
ui::KeyringData keyringData(const Keyring& keyring, const app::Preferences& preferences, bool unlocked);
// Writes what differs; the lock time is kept in whole minutes, rounded up.
void applyPreferencesData(const ui::PreferencesData& data, app::Preferences& preferences);

} // namespace passwords::shell
