// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/session.h"
#include "ui/hardwarekeydialog.h"

#include "base/signal.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace passwords::ui {
class NewDatabaseDialog;
class PasswordsWindow;
}

namespace passwords::shell {

struct Services;

// What the window shows for the session's state: the welcome without a
// database, the unlock view while locked or unlocking (busy while the key
// is derived, a sentence for each failure), the browser while unlocked.
// It opens or creates a database from the welcome, remembers the database,
// its key file and hardware key in the preferences, and tells of saves
// that failed, of a key changed elsewhere and of conflict copies. While
// the hardware key is missing at unlock the password stays and the unlock
// is tried again when a key is plugged in; while it waits for a touch the
// view says so and offers Cancel. While a key is kept for the system's
// authentication the unlock view offers that first, as an Unlock… button
// that asks the system only when clicked or given Return: opening or
// raising the window asks nothing by itself, since any program of the user
// can open it. A denial, or a system that cannot ask, brings the password
// form.
class WindowController
{
public:
    WindowController(ui::PasswordsWindow& window, Services& services);
    ~WindowController();

    WindowController(const WindowController&) = delete;
    WindowController& operator=(const WindowController&) = delete;

    // The file dialog for an existing database, then the unlock view.
    void openDatabase();
    // A place for a new database, then its name and password.
    void createDatabase();

    ui::NewDatabaseDialog* newDatabaseDialog() const { return m_newDatabase.get(); }
    ui::HardwareKeyDialog* hardwareKeyDialog() const { return m_keyDialog.get(); }

private:
    void stateChanged(app::State state);
    void showUnlock();
    void unlock(std::string password, const std::string& keyFile);
    void chooseKeyFile();
    void chooseHardwareKey();
    void listKeys(std::function<void(std::vector<ui::KeyChoice>)> done);
    void hardwareKeysChanged();
    void keyWaitChanged(app::KeyWait wait);
    void askForNewDatabase(const std::string& path);
    void saveStateChanged(app::SaveState state);
    void startQuickUnlock();
    void quickUnlockFinished(app::QuickUnlockResult result);
    // The unlock with the kept key failed for another reason than the key.
    void quickUnlockFailed(app::UnlockError error);

    ui::PasswordsWindow& m_window;
    Services& m_services;
    std::unique_ptr<ui::NewDatabaseDialog> m_newDatabase;
    cutefish::base::Subscription m_newDatabaseAccepted;
    cutefish::base::Subscription m_newDatabaseKeys;
    std::unique_ptr<ui::HardwareKeyDialog> m_keyDialog;
    cutefish::base::Subscription m_keyAccepted;
    // The database the unlock view shows.
    std::string m_shownPath;
    // While a database is being created there.
    std::string m_creating;
    // The key file the unlock in progress uses, remembered once it worked.
    std::optional<std::string> m_unlockKeyFile;
    bool m_unlockWithHardwareKey = false;
    // The unlock failed for want of the hardware key: plugging one in
    // tries again.
    bool m_awaitingKey = false;
    // The unlock under way was asked for with the system's authentication
    // from this window.
    bool m_quickAttempt = false;
    std::shared_ptr<char> m_alive = std::make_shared<char>();
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::shell
