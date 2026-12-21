// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/session.h"
#include "hardware/keys.h"
#include "kdbx/kdbx.h"
#include "model/model.h"
#include "ui/keyringview.h"
#include "ui/preferencesdata.h"
#include "ui/settingsrows.h"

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
class Syncer;
}

namespace passwords::ui {
class ChangePasswordDialog;
class CurrentPasswordDialog;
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
    // Null: no Sync section.
    app::Syncer* sync = nullptr;
};

// The two Settings windows. The application's shows the preferences, and
// each change is written at once; the shell applies what the preferences
// hold. The database's, offered while it is unlocked and closed when it
// locks, renames it, changes its password and key file and, after a
// confirmation, adds, changes or takes off its hardware key, re-keying and
// saving the database, and removes browsers' pairings from it. Each opens
// at the section it last showed.
class SettingsController
{
public:
    SettingsController(ui::PasswordsWindow& window, Services& services, SettingsSources sources = {});
    ~SettingsController();

    SettingsController(const SettingsController&) = delete;
    SettingsController& operator=(const SettingsController&) = delete;

    void open();
    // Does nothing unless the database is unlocked.
    void openDatabaseSettings();
    ui::SettingsWindow& settingsWindow() const { return *m_settings; }
    ui::SettingsWindow& databaseSettingsWindow() const { return *m_databaseSettings; }
    // Database Settings at its Sync section; nothing unless unlocked.
    void showSyncSettings();
    ui::HardwareKeyDialog* hardwareKeyDialog() const { return m_keyDialog.get(); }
    ui::ChangePasswordDialog* changePasswordDialog() const { return m_passwordDialog.get(); }
    // While it asks for the password before another change of the key.
    ui::CurrentPasswordDialog* currentPasswordDialog() const;
    cutefish::ui::ConfirmDialog* confirmation() const { return m_confirmation.get(); }
    // Over the Settings window while shown, else the main window.
    cutefish::ui::Window* dialogParent() const;
    // Over the Database Settings window while shown, else the main window.
    cutefish::ui::Window* databaseDialogParent() const;

    // What the General and Import & Export sections start; unset, their
    // buttons do nothing.
    std::function<void()> onNewDatabase;
    std::function<void()> onImport;
    std::function<void()> onSaveCopy;

private:
    // What a change of the key needs of the password the database opens
    // with now, kept until the change has it and wiped when it goes.
    struct HeldPassword;

    void changed(const ui::PreferencesData& data);
    void changeDatabase();
    void changeBackupFolder();
    void toggleBrowser(const std::string& id, bool on);
    void keyringRequested(ui::KeyringAction action, const std::string& text);
    ui::PreferencesData currentData() const;
    void refresh();

    // The Database Settings window's, in databasesettings.cpp.
    void connectDatabaseSettings();
    void closeDatabaseSettings();
    void forgetPairing(const std::string& name);
    void chooseHardwareKey();
    void showHardwareKeyDialog(std::shared_ptr<HeldPassword> current);
    void confirmHardwareKey(std::optional<hardware::KeySlot> key, std::shared_ptr<HeldPassword> current);
    void listKeys();
    void changePassword();
    void strengthenKdf();
    // Asks for the password the database opens with now and, once it is
    // the right one, calls `then` with it; a database without one calls it
    // at once. A cancel calls nothing.
    void withCurrentPassword(std::string title, std::string message, std::string confirmText,
                             std::function<void(std::shared_ptr<HeldPassword>)> then);
    void keyFileRequested(ui::KeyFileAction action);
    void keyFileChosen(ui::KeyFileAction action, std::shared_ptr<HeldPassword> current);
    void confirmKeyFile(const std::string& path, bool created, std::shared_ptr<HeldPassword> current);
    // Starts the change, `done` called with its outcome while this lives.
    bool changeKey(app::KeyChange change, std::function<void(const app::KeyChangeResult&)> done);
    // Once new credentials are on disk: the backups from before still open
    // with the old ones, so deleting them is offered, once.
    void offerBackupCleanup();
    void showConfirmation(std::unique_ptr<cutefish::ui::ConfirmDialog> confirmation);

    // The Sync section's, in syncsettings.cpp.
    void connectSync();
    void syncCommandEdited(ui::SyncCommand command, const std::string& text);
    void syncCommandTyped(ui::SyncCommand command, const std::string& text);
    void commitTypedCommands();
    bool commandIsReady(ui::SyncCommand command) const;
    void syncAutomaticToggled(bool on);
    void syncTimeoutChosen(int seconds);
    void syncNow();
    void uploadDatabase();
    ui::SyncData syncData() const;

    ui::PasswordsWindow& m_window;
    Services& m_services;
    SettingsSources m_sources;
    std::unique_ptr<ui::SettingsWindow> m_settings;
    std::unique_ptr<ui::SettingsWindow> m_databaseSettings;
    std::unique_ptr<cutefish::ui::ConfirmDialog> m_confirmation;
    // The confirmation is over the Database Settings window.
    bool m_databaseConfirmation = false;
    std::unique_ptr<ui::HardwareKeyDialog> m_keyDialog;
    std::unique_ptr<ui::ChangePasswordDialog> m_passwordDialog;
    std::unique_ptr<ui::CurrentPasswordDialog> m_currentPasswordDialog;
    // The key a change in progress puts on, remembered once it worked.
    std::optional<std::optional<hardware::KeySlot>> m_changingTo;
    bool m_offerBackupCleanup = false;
    // A sync command refused, as typed, and why: kept in its field instead
    // of what the preferences hold, until the database or the command
    // changes.
    struct RejectedCommand
    {
        std::string path;
        std::string text;
        std::string problem;
    };
    std::optional<RejectedCommand> m_rejected[2];
    // A sync command still being typed: what Sync and Upload go by, and
    // commit, before its editing ends.
    struct TypedCommand
    {
        std::string path;
        std::string text;
    };
    std::optional<TypedCommand> m_typed[2];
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
