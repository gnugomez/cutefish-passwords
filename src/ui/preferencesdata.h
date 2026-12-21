// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace passwords::ui {

// The keyring's page in Settings: serving other programs' secrets, and
// moving them over from the program that serves them now.
struct KeyringData
{
    bool operator==(const KeyringData&) const = default;

    enum class Status {
        Off,
        Serving,
        // Another program has the keyring's name.
        Taken,
        Failed,
    };

    struct Failure
    {
        bool operator==(const Failure&) const = default;

        std::string collection;
        std::string label;
        std::string reason;
    };

    struct Report
    {
        bool operator==(const Report&) const = default;

        size_t imported = 0;
        size_t updated = 0;
        size_t unchanged = 0;
        size_t failed = 0;
        std::vector<Failure> failures;
        // Nothing could be read; in English.
        std::string error;
    };

    bool enabled = false;
    // Apps ask before they use what another app stored.
    bool askBeforeAccess = true;
    Status status = Status::Off;
    // The group served.
    std::string group;
    // While Taken: the other program's file name, "" when unknown.
    std::string owner;
    // While Failed, in English.
    std::string error;
    // Another program's activation file is in the way.
    bool activationFileTaken = false;
    bool databaseUnlocked = false;

    bool importing = false;
    // While importing: the collection read and how far.
    std::string importCollection;
    size_t importItem = 0;
    size_t importItems = 0;
    bool hasReport = false;
    Report report;

    // To hand over from the other program, and to go back to it; empty
    // commands when it runs in no unit of the user's.
    std::vector<std::string> handOverCommands;
    std::vector<std::string> backCommands;
    // Lines of the login configuration that start a program at login.
    std::vector<std::string> loginLines;
};

// What the preferences dialog shows and changes.
struct PreferencesData
{
    bool operator==(const PreferencesData&) const = default;

    std::string databasePath;
    // Of inactivity before the database locks; 0 for never.
    int lockAfterSeconds = 300;
    // When the session locks or the computer goes to sleep.
    bool lockWithScreen = true;
    // After a secret was copied; 0 for never.
    int clearClipboardSeconds = 30;

    // The open database's hardware key: offered only when keys can be used
    // and the database is unlocked. Its name as shown; empty for none.
    bool hardwareKeysAvailable = false;
    bool databaseUnlocked = false;
    std::string hardwareKey;

    // How saves put the file on disk: a new file replacing the old one,
    // or writing over it.
    bool writeInPlace = false;
    // Keep previous versions, and how many.
    bool backupsEnabled = true;
    int backupsToKeep = 3;
    // Where previous versions go; empty: none can be kept.
    std::string backupDirectory;
    // The folder lies inside the database's folder, which a sync client
    // may carry to every device.
    bool backupsBesideDatabase = false;
    // The desktop can show a folder in its file manager.
    bool canRevealBackups = false;

    struct Browser
    {
        bool operator==(const Browser&) const = default;

        std::string id;
        std::string name;
        // Our manifest is there, so the browser can reach the application.
        bool connected = false;
        // Another program's manifest is there, under the same name.
        bool ownedByAnother = false;
    };

    // Without it, no Browsers section.
    bool browsersAvailable = false;
    bool browserIntegration = false;
    // The browsers found on this computer.
    std::vector<Browser> browsers;
    // The extension the user installs, by its name in the stores.
    std::string extensionName;
    // Why the integration cannot listen, while switched on.
    std::string browserError;
    // Sites are matched exactly without the system's list of public suffixes.
    bool missingSuffixList = false;

    // Without it, no Keyring section.
    bool keyringAvailable = false;
    KeyringData keyring;
};

// The choices the dialog offers, in seconds, 0 for never.
const std::vector<int>& lockAfterChoices();
const std::vector<int>& clearClipboardChoices();
// How many backups the dialog offers to keep.
const std::vector<int>& backupCountChoices();
// The choice nearest the value; never only for 0, or a value below zero.
size_t choiceIndex(const std::vector<int>& choices, int seconds);

} // namespace passwords::ui
