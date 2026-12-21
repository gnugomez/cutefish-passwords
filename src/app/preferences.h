// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/settings.h"
#include "hardware/keys.h"

#include "base/signal.h"

#include <optional>
#include <string>
#include <vector>

// The application's settings file. It never holds a password, a key or a
// key file's contents: for the key file only its path is remembered, per
// database, so the unlock view can offer it again.
namespace passwords::app {

class Preferences
{
public:
    static constexpr int kDefaultAutoLockMinutes = 5;
    static constexpr int kDefaultClipboardClearSeconds = 30;

    // Reads the file at `path`; a missing one gives the defaults.
    explicit Preferences(std::string path);
    ~Preferences();

    Preferences(const Preferences&) = delete;
    Preferences& operator=(const Preferences&) = delete;

    // Empty when none was chosen.
    std::string databasePath() const;
    void setDatabasePath(const std::string& path);

    // 0 never locks on inactivity.
    int autoLockMinutes() const;
    void setAutoLockMinutes(int minutes);

    // Lock when the screen locks and before the machine sleeps.
    bool lockOnScreenLock() const;
    void setLockOnScreenLock(bool enabled);

    // 0 never clears.
    int clipboardClearSeconds() const;
    void setClipboardClearSeconds(int seconds);

    // The user interface's own identifier of the sidebar item last
    // selected; empty when none.
    std::string lastSidebarItem() const;
    void setLastSidebarItem(const std::string& item);

    // The Settings window's section last shown, as the user interface
    // spells it; empty when none.
    std::string settingsSection() const;
    void setSettingsSection(const std::string& section);
    // And the Database Settings window's.
    std::string databaseSettingsSection() const;
    void setDatabaseSettingsSection(const std::string& section);

    // In logical pixels, left to right; empty for the defaults.
    std::vector<int> columnWidths() const;
    void setColumnWidths(const std::vector<int>& widths);

    // The entry list's order, as the user interface spells it; empty for
    // its default.
    std::string sortOrder() const;
    void setSortOrder(const std::string& order);

    // Serve the browser extension; off until the user turns it on.
    bool browserIntegration() const;
    void setBrowserIntegration(bool enabled);
    // The browsers (by their location's identifier) whose native messaging
    // manifest the user asked for, sorted.
    std::vector<std::string> browserManifests() const;
    void setBrowserManifests(std::vector<std::string> browsers);

    // Serve other programs' secrets from the database as the desktop's
    // keyring; off until the user turns it on.
    bool keyring() const;
    void setKeyring(bool enabled);
    // Whether the keyring asks before a program uses an item another
    // program stored; on until the user turns it off.
    bool keyringAsksBeforeAccess() const;
    void setKeyringAsksBeforeAccess(bool ask);

    // Saves write over the database file instead of replacing it.
    bool writeInPlace() const;
    void setWriteInPlace(bool enabled);
    // Previous versions kept by each save; on by default.
    bool backupsEnabled() const;
    void setBackupsEnabled(bool enabled);
    // How many, at least 1.
    int backupsToKeep() const;
    void setBackupsToKeep(int count);
    // Where they go; empty for the application's state directory.
    std::string backupDirectory() const;
    void setBackupDirectory(const std::string& directory);

    // The key file last used with the database at `databasePath`; empty
    // for none. An empty `keyFilePath` forgets it.
    std::string keyFilePath(const std::string& databasePath) const;
    void setKeyFilePath(const std::string& databasePath, const std::string& keyFilePath);
    // The hardware key and slot last used with the database at
    // `databasePath`: its serial and slot only, nothing secret. nullopt
    // forgets it.
    std::optional<hardware::KeySlot> hardwareKey(const std::string& databasePath) const;
    void setHardwareKey(const std::string& databasePath, std::optional<hardware::KeySlot> key);

    // After any setter changed a value; the file is written by then.
    cutefish::base::Signal<> changed;

private:
    void store(const std::string& key, const std::string& value);
    void storeInt(const std::string& key, int value);
    void storeBool(const std::string& key, bool value);

    cutefish::base::Settings m_settings;
};

} // namespace passwords::app
