// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/settingsrows.h"

#include <string>
#include <vector>

namespace cutefish::ui {
class Button;
class Label;
class RowComboBox;
class Switch;
}

namespace passwords::ui {

class Card;
class DatabaseCard;
class Footnote;
class LinkLabel;
class SectionLabel;
class SettingRow;

// The database: its file, where it is, how big, when it last changed, how
// it is encrypted and what it holds; opening another one and making a new
// one. Names: "preferences:database" (its card),
// "preferences:databaseName", "preferences:path",
// "preferences:databaseSummary", "preferences:revealDatabase",
// "preferences:format", "preferences:cipher", "preferences:kdf",
// "preferences:contents", "preferences:lockedNote", "preferences:change",
// "preferences:newDatabase", "preferences:syncNote".
class GeneralPage : public SettingsPage
{
public:
    explicit GeneralPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    DatabaseCard* m_database;
    SectionLabel* m_detailsLabel;
    Card* m_details;
    cutefish::ui::Label* m_format;
    cutefish::ui::Label* m_cipher;
    cutefish::ui::Label* m_kdf;
    cutefish::ui::Label* m_contents;
    Footnote* m_lockedNote;
    SectionLabel* m_otherLabel;
    DetailRow* m_change;
    DetailRow* m_create;
    Footnote* m_syncNote;
};

// Locking, the clipboard and the hardware key. Names:
// "preferences:lockAfter", "preferences:lockWithScreen",
// "preferences:clearClipboard", "preferences:hardwareKey" (its name, or
// None), "preferences:changeHardwareKey", "preferences:hardwareKeyNote",
// "preferences:hardwareKeyWarning".
class SecurityPage : public SettingsPage
{
public:
    explicit SecurityPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    SectionLabel* m_lockLabel;
    SettingRow* m_lockAfterRow;
    cutefish::ui::RowComboBox* m_lockAfter;
    SettingRow* m_lockWithScreenRow;
    cutefish::ui::Switch* m_lockWithScreen;
    SectionLabel* m_clipboardLabel;
    SettingRow* m_clearClipboardRow;
    cutefish::ui::RowComboBox* m_clearClipboard;
    SectionLabel* m_keyLabel;
    Card* m_keyCard;
    DetailRow* m_hardwareKey;
    Footnote* m_keyNote;
    Footnote* m_keyWarning;
};

// How the file is written, its backups, and how a synced folder is
// handled. Names: "preferences:saveMethod", "preferences:filesNote",
// "preferences:keepBackups", "preferences:backupCount",
// "preferences:backups" (the folder), "preferences:changeBackupFolder",
// "preferences:backupWarning", "preferences:revealBackups",
// "preferences:noBackups", "preferences:syncCard".
class FilesPage : public SettingsPage
{
public:
    explicit FilesPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    SectionLabel* m_savingLabel;
    SettingRow* m_saveMethodRow;
    cutefish::ui::RowComboBox* m_saveMethod;
    Footnote* m_filesNote;
    SectionLabel* m_backupsLabel;
    Card* m_backupsCard;
    SettingRow* m_keepBackupsRow;
    cutefish::ui::Switch* m_keepBackups;
    SettingRow* m_backupCountRow;
    cutefish::ui::RowComboBox* m_backupCount;
    DetailRow* m_backups;
    Footnote* m_noBackups;
    Footnote* m_backupWarning;
    LinkLabel* m_revealBackups;
    SectionLabel* m_syncLabel;
    DetailRow* m_reload;
    DetailRow* m_conflicts;
    DetailRow* m_unmerged;
};

// The browser extension: the switch, whether it listens, each browser
// found, and the browsers paired with the database. Names:
// "preferences:browserIntro", "preferences:browserNote",
// "preferences:browserIntegration", "preferences:browserState",
// "preferences:browserStatus", "preferences:browserRow:<id>",
// "preferences:browser:<id>", "preferences:pairing:<name>" (its Remove
// button), "preferences:pairingsNote".
class BrowsersPage : public SettingsPage
{
public:
    explicit BrowsersPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    void rebuildBrowsers();
    void rebuildPairings();

    PageIntro* m_intro;
    SettingRow* m_switchRow;
    cutefish::ui::Switch* m_switch;
    StatusRow* m_state;
    Footnote* m_status;
    SectionLabel* m_browsersLabel;
    Card* m_browsersCard;
    std::vector<PreferencesData::Browser> m_shownBrowsers;
    std::vector<SettingRow*> m_browserRows;
    std::vector<cutefish::ui::Switch*> m_browserSwitches;
    SectionLabel* m_pairingsLabel;
    Card* m_pairingsCard;
    std::vector<std::string> m_shownPairings;
    std::vector<DetailRow*> m_pairingRows;
    Footnote* m_pairingsNote;
};

// Bringing passwords in from another app's export or another database,
// and saving a copy. Names: "preferences:import", "preferences:importNote",
// "preferences:saveCopy", "preferences:exportNote",
// "preferences:importLockedNote".
class ImportExportPage : public SettingsPage
{
public:
    explicit ImportExportPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    SectionLabel* m_importLabel;
    DetailRow* m_import;
    Footnote* m_importNote;
    SectionLabel* m_exportLabel;
    DetailRow* m_saveCopy;
    Footnote* m_exportNote;
    Footnote* m_lockedNote;
};

} // namespace passwords::ui
