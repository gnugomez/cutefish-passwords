// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace passwords::ui {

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
    bool showInMenuBar = true;

    // Where copies of the database go before it is replaced; empty: none.
    std::string backupDirectory;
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
};

// The choices the dialog offers, in seconds, 0 for never.
const std::vector<int>& lockAfterChoices();
const std::vector<int>& clearClipboardChoices();
// The choice nearest the value; never only for 0, or a value below zero.
size_t choiceIndex(const std::vector<int>& choices, int seconds);

} // namespace passwords::ui
