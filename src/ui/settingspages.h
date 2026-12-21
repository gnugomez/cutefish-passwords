// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/settingsrows.h"

#include <memory>
#include <string>
#include <vector>

namespace cutefish::ui {
class Button;
class Label;
class Menu;
class RowComboBox;
class Switch;
}

namespace passwords::ui {

class Card;
class DatabaseCard;
class Footnote;
class FormCard;
class LinkLabel;
class SectionLabel;
class SettingRow;
class TextFormRow;

// The application's first page: the database it opens, with the way to
// its own settings; locking, the clipboard and the list's look; then
// opening another database or making a new one. Names: "preferences:database" (its card),
// "preferences:databaseName", "preferences:path",
// "preferences:databaseSummary", "preferences:revealDatabase",
// "preferences:databaseSettings" (its button), "preferences:change",
// "preferences:newDatabase", "preferences:syncNote",
// "preferences:lockAfter", "preferences:lockWithScreen",
// "preferences:quickUnlock" (its switch), "preferences:quickUnlockRow",
// "preferences:quickUnlockAfter", "preferences:clearClipboard",
// "preferences:compactList" (its switch), "preferences:compactListRow".
class GeneralPage : public SettingsPage
{
public:
    explicit GeneralPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    DatabaseCard* m_database;
    DetailRow* m_databaseSettings;
    SectionLabel* m_otherLabel;
    DetailRow* m_change;
    DetailRow* m_create;
    Footnote* m_syncNote;
    SectionLabel* m_lockLabel;
    SettingRow* m_lockAfterRow;
    cutefish::ui::RowComboBox* m_lockAfter;
    SettingRow* m_lockWithScreenRow;
    cutefish::ui::Switch* m_lockWithScreen;
    SettingRow* m_quickUnlockRow;
    cutefish::ui::Switch* m_quickUnlock;
    SettingRow* m_quickUnlockAfterRow;
    Footnote* m_memoryNote;
    cutefish::ui::RowComboBox* m_quickUnlockAfter;
    SectionLabel* m_clipboardLabel;
    SettingRow* m_clearClipboardRow;
    cutefish::ui::RowComboBox* m_clearClipboard;
    SectionLabel* m_appearanceLabel;
    SettingRow* m_compactListRow;
    cutefish::ui::Switch* m_compactList;
};

// The database's first page: its name, saved in the file, and what the
// file is: where, how big, when it was saved, how it is encrypted and what
// it holds. Names: "preferences:databaseNameField", "preferences:file",
// "preferences:revealFile" (its button), "preferences:size",
// "preferences:saved",
// "preferences:format", "preferences:cipher", "preferences:kdf",
// "preferences:contents".
class DatabaseGeneralPage : public SettingsPage
{
public:
    explicit DatabaseGeneralPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    void rename();

    SectionLabel* m_nameLabel;
    FormCard* m_nameCard;
    TextFormRow* m_name;
    Footnote* m_nameNote;
    SectionLabel* m_fileLabel;
    cutefish::ui::Label* m_file;
    cutefish::ui::Label* m_size;
    cutefish::ui::Label* m_saved;
    SectionLabel* m_detailsLabel;
    cutefish::ui::Label* m_format;
    cutefish::ui::Label* m_cipher;
    cutefish::ui::Label* m_kdf;
    cutefish::ui::Label* m_contents;
};

// What opens the database: its password, a key file and a hardware key.
// Names: "preferences:password" (its state), "preferences:changePassword",
// "preferences:keyFile" (its path, or None), "preferences:changeKeyFile",
// "preferences:keyFileNote", "preferences:hardwareKey" (its name, or
// None), "preferences:changeHardwareKey", "preferences:hardwareKeyNote",
// "preferences:hardwareKeyWarning", "preferences:kdfAdvice" (shown for a
// weak or heavy key derivation), "preferences:strengthenKdf".
class DatabaseSecurityPage : public SettingsPage
{
public:
    explicit DatabaseSecurityPage(SettingsContext& context);
    ~DatabaseSecurityPage() override;

    std::string title() const override;
    void update() override;
    void retranslate() override;

    // Add… or Change… beside the key file: what it can do, at the button.
    void openKeyFileMenu();
    cutefish::ui::Menu* keyFileMenu() const { return m_keyFileMenu.get(); }

private:
    SectionLabel* m_passwordLabel;
    DetailRow* m_password;
    Footnote* m_passwordNote;
    SectionLabel* m_keyFileLabel;
    DetailRow* m_keyFile;
    Footnote* m_keyFileNote;
    SectionLabel* m_keyLabel;
    Card* m_keyCard;
    DetailRow* m_hardwareKey;
    Footnote* m_keyNote;
    Footnote* m_keyWarning;
    Card* m_kdfCard;
    DetailRow* m_kdf;
    std::unique_ptr<cutefish::ui::Menu> m_keyFileMenu;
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

// The browser extension: the switch, whether it listens, and each browser
// found. Names: "preferences:browserIntro", "preferences:browserNote",
// "preferences:browserIntegration", "preferences:browserState",
// "preferences:browserStatus", "preferences:browserRow:<id>",
// "preferences:browser:<id>".
class BrowsersPage : public SettingsPage
{
public:
    explicit BrowsersPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    void rebuildBrowsers();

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
};

// Syncing the database with its other copy through two commands: whether
// it runs on its own, how long a command may take, the commands, how the
// last sync went, and Sync Now and Upload This Database. Names:
// "preferences:syncIntro", "preferences:syncAutomatic",
// "preferences:syncTimeout", "preferences:downloadCommand",
// "preferences:uploadCommand", "preferences:commandsNote",
// "preferences:commandProblem", "preferences:syncStatus",
// "preferences:syncError", "preferences:syncOutput", "preferences:syncNow",
// "preferences:uploadDatabase" (their buttons, each with its "Detail").
class SyncPage : public SettingsPage
{
public:
    explicit SyncPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    class FailureRow;

    void commandEdited(SyncCommand command);
    void commandTyped(SyncCommand command);

    PageIntro* m_intro;
    SettingRow* m_automaticRow;
    cutefish::ui::Switch* m_automatic;
    SettingRow* m_timeoutRow;
    cutefish::ui::RowComboBox* m_timeout;
    SectionLabel* m_commandsLabel;
    FormCard* m_commandsCard;
    TextFormRow* m_download;
    TextFormRow* m_upload;
    Footnote* m_commandsNote;
    Footnote* m_problem;
    SectionLabel* m_statusLabel;
    StatusRow* m_status;
    FailureRow* m_failure;
    DetailRow* m_syncNow;
    SectionLabel* m_firstLabel;
    DetailRow* m_uploadDatabase;
};

// The browsers paired with the database, which keeps their pairings, each
// with Remove. Names: "preferences:pairing:<name>" (its Remove button),
// "preferences:noPairings", "preferences:pairingsNote".
class PairingsPage : public SettingsPage
{
public:
    explicit PairingsPage(SettingsContext& context);

    std::string title() const override;
    void update() override;
    void retranslate() override;

private:
    void rebuild();

    SectionLabel* m_label;
    Card* m_card;
    std::vector<std::string> m_shown;
    std::vector<DetailRow*> m_rows;
    Card* m_empty;
    Footnote* m_note;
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
