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
};

// The choices the dialog offers, in seconds, 0 for never.
const std::vector<int>& lockAfterChoices();
const std::vector<int>& clearClipboardChoices();
// The choice nearest the value; never only for 0, or a value below zero.
size_t choiceIndex(const std::vector<int>& choices, int seconds);

} // namespace passwords::ui
