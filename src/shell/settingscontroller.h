// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "hardware/keys.h"
#include "kdbx/kdbx.h"
#include "model/model.h"
#include "ui/keyringview.h"
#include "ui/preferencesdata.h"

#include "base/signal.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::ui {
class ConfirmDialog;
class Window;
}

namespace passwords::app {
class Preferences;
}

namespace passwords::ui {
class HardwareKeyDialog;
class PasswordsWindow;
class SettingsWindow;
}

namespace passwords::shell {

class BrowserIntegration;
class Keyring;
struct Services;

// What Settings shows besides the preferences.
struct SettingsSources
{
    // Null: no Browsers section.
    BrowserIntegration* browsers = nullptr;
    std::string backupDirectory;
    // Null: no Keyring section.
    Keyring* keyring = nullptr;
};

// The Settings window over the preferences: it shows them, and each change
// is written at once; the shell applies what the preferences hold. It
// shows what the database is, and while it is unlocked adds, changes or
// takes off its hardware key, after a confirmation, re-keying and saving
// the database, and removes browsers' pairings from it. It opens at the
// section last shown.
class SettingsController
{
public:
    SettingsController(ui::PasswordsWindow& window, Services& services, SettingsSources sources = {});
    ~SettingsController();

    SettingsController(const SettingsController&) = delete;
    SettingsController& operator=(const SettingsController&) = delete;

    void open();
    ui::SettingsWindow& settingsWindow() const { return *m_settings; }
    ui::HardwareKeyDialog* hardwareKeyDialog() const { return m_keyDialog.get(); }
    cutefish::ui::ConfirmDialog* confirmation() const { return m_confirmation.get(); }
    // Over the Settings window while shown, else the main window.
    cutefish::ui::Window* dialogParent() const;

    // What the General and Import & Export sections start; unset, their
    // buttons do nothing.
    std::function<void()> onNewDatabase;
    std::function<void()> onImport;
    std::function<void()> onSaveCopy;

private:
    void changed(const ui::PreferencesData& data);
    void changeDatabase();
    void changeBackupFolder();
    void toggleBrowser(const std::string& id, bool on);
    void forgetPairing(const std::string& name);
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
    SettingsSources m_sources;
    std::unique_ptr<ui::SettingsWindow> m_settings;
    std::unique_ptr<cutefish::ui::ConfirmDialog> m_confirmation;
    std::unique_ptr<ui::HardwareKeyDialog> m_keyDialog;
    // The key a change in progress puts on, remembered once it worked.
    std::optional<std::optional<hardware::KeySlot>> m_changingTo;
    bool m_offerBackupCleanup = false;
    std::shared_ptr<char> m_alive = std::make_shared<char>();
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

ui::PreferencesData preferencesData(const app::Preferences& preferences);
// What General shows of the file at `path` and, when given, of the
// database read from it and the parameters its key was derived with.
ui::DatabaseInfo databaseInfo(const std::string& path, const model::Database* database,
                              const std::optional<kdbx::KdfParameters>& kdf);
// The Keyring pages' data, the hand-over steps while another program has
// the keyring.
ui::KeyringData keyringData(const Keyring& keyring, const app::Preferences& preferences, bool unlocked);
// Writes what differs; the lock time is kept in whole minutes, rounded up.
void applyPreferencesData(const ui::PreferencesData& data, app::Preferences& preferences);

} // namespace passwords::shell
