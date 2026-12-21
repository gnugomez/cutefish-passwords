// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/preferencesdata.h"

#include <cstdlib>
#include <iterator>

namespace passwords::ui {

const std::vector<int>& lockAfterChoices()
{
    static const std::vector<int> choices = {0, 60, 5 * 60, 15 * 60, 30 * 60, 60 * 60};
    return choices;
}

const std::vector<int>& clearClipboardChoices()
{
    static const std::vector<int> choices = {0, 10, 30, 60, 120};
    return choices;
}

const std::vector<int>& backupCountChoices()
{
    static const std::vector<int> choices = {1, 3, 5, 10, 20};
    return choices;
}

const std::vector<int>& syncTimeoutChoices()
{
    static const std::vector<int> choices = {10, 30, 60, 2 * 60, 5 * 60};
    return choices;
}

const std::vector<int>& quickUnlockChoices()
{
    static const std::vector<int> choices = {60, 4 * 60, 24 * 60, 7 * 24 * 60, 0};
    return choices;
}

static constexpr const char* kPageIds[] = {"general",       "files",
                                           "browsers",      "keyring",
                                           "database",      "database-security",
                                           "database-sync", "database-browsers",
                                           "import"};

SettingsKind settingsKindOf(SettingsSection section)
{
    return section >= SettingsSection::DatabaseGeneral ? SettingsKind::Database : SettingsKind::Application;
}

SettingsSection firstSettingsSection(SettingsKind kind)
{
    return kind == SettingsKind::Database ? SettingsSection::DatabaseGeneral : SettingsSection::General;
}

std::string settingsSectionId(SettingsSection section)
{
    const size_t index = size_t(section);
    return index < std::size(kPageIds) ? kPageIds[index] : "";
}

SettingsSection settingsSectionFromId(const std::string& id, SettingsKind kind)
{
    for (size_t i = 0; i < std::size(kPageIds); ++i) {
        if (id == kPageIds[i] && settingsKindOf(SettingsSection(i)) == kind)
            return SettingsSection(i);
    }
    return firstSettingsSection(kind);
}

size_t choiceIndex(const std::vector<int>& choices, int seconds)
{
    size_t best = 0;
    for (size_t i = 0; i < choices.size(); ++i) {
        if (choices[i] == seconds)
            return i;
        if (seconds <= 0 || choices[i] <= 0)
            continue;
        if (choices[best] <= 0 || std::abs(choices[i] - seconds) < std::abs(choices[best] - seconds))
            best = i;
    }
    return seconds <= 0 ? 0 : best;
}

} // namespace passwords::ui
