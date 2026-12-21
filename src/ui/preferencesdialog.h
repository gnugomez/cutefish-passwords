// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/keyringview.h"
#include "ui/preferencesdata.h"

#include "base/signal.h"
#include "ui/view.h"

#include <memory>
#include <string>
#include <vector>

namespace cutefish::ui {
class Button;
class DialogWindow;
class Label;
class RowComboBox;
class Switch;
class Window;
}

namespace passwords::ui {

class Card;
class Footnote;
class LinkLabel;
class NavigationRow;
class SettingRow;

// The preferences' content in Settings' cards: the database file with
// Change…, when to lock, when to clear the clipboard, the open database's
// hardware key, how the file is saved and its backups kept, and the
// browsers, when the integration is available.
// Names: "preferences:path", "preferences:change", "preferences:lockAfter",
// "preferences:lockWithScreen", "preferences:clearClipboard",
// "preferences:hardwareKey", "preferences:changeHardwareKey",
// "preferences:hardwareKeyNote", "preferences:saveMethod",
// "preferences:keepBackups", "preferences:backupCount",
// "preferences:backups" (the folder), "preferences:changeBackupFolder",
// "preferences:filesNote", "preferences:backupWarning",
// "preferences:revealBackups",
// "preferences:browserIntegration", "preferences:browser:<id>",
// "preferences:browserNote", "preferences:browserStatus",
// "preferences:keyring" (the row that opens the Keyring page).
class PreferencesView : public cutefish::ui::View
{
public:
    PreferencesView();
    ~PreferencesView() override;

    // Without telling changed.
    void setData(const PreferencesData& data);
    const PreferencesData& data() const { return m_data; }

    void retranslate();

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

    cutefish::base::Signal<PreferencesData> changed;
    cutefish::base::Signal<> changeDatabaseRequested;
    cutefish::base::Signal<> revealBackupsRequested;
    // Change… beside the backup folder.
    cutefish::base::Signal<> changeBackupFolderRequested;
    // A browser's switch: whether it may start the application's host.
    cutefish::base::Signal<std::string, bool> browserToggled;
    // Add… or Change… beside the hardware key.
    cutefish::base::Signal<> hardwareKeyRequested;
    // The Keyring row.
    cutefish::base::Signal<> keyringRequested;

protected:
    void layout() override;

private:
    class DatabaseRow;

    void change();
    void updateControls();
    void rebuildBrowsers();
    std::vector<cutefish::ui::View*> blocks() const;

    PreferencesData m_data;
    Card* m_fileCard;
    Card* m_lockCard;
    Card* m_keyCard;
    DatabaseRow* m_hardwareKey;
    Footnote* m_keyNote;
    Card* m_filesCard;
    SettingRow* m_saveMethodRow;
    cutefish::ui::RowComboBox* m_saveMethod;
    SettingRow* m_keepBackupsRow;
    cutefish::ui::Switch* m_keepBackups;
    SettingRow* m_backupCountRow;
    cutefish::ui::RowComboBox* m_backupCount;
    DatabaseRow* m_backups;
    Footnote* m_filesNote;
    Footnote* m_backupWarning;
    LinkLabel* m_revealBackups;
    Card* m_browserCard;
    Footnote* m_browserNote;
    Footnote* m_browserStatus;
    SettingRow* m_browserSwitchRow;
    cutefish::ui::Switch* m_browserSwitch;
    std::vector<PreferencesData::Browser> m_shownBrowsers;
    std::vector<SettingRow*> m_browserRows;
    std::vector<cutefish::ui::Switch*> m_browserSwitches;
    Card* m_keyringCard;
    NavigationRow* m_keyringRow;
    DatabaseRow* m_database;
    SettingRow* m_lockAfterRow;
    cutefish::ui::RowComboBox* m_lockAfter;
    SettingRow* m_lockWithScreenRow;
    cutefish::ui::Switch* m_lockWithScreen;
    SettingRow* m_clearClipboardRow;
    cutefish::ui::RowComboBox* m_clearClipboard;
};

// The preferences in their dialog over the window, titled Settings as the
// other applications' are. Each change is told at once; Escape or the
// close button puts it away. The Keyring row replaces the content with
// the Keyring pages in the same window, with the back button; Escape
// there goes back a page.
class PreferencesDialog
{
public:
    explicit PreferencesDialog(cutefish::ui::Window* parent);
    ~PreferencesDialog();

    PreferencesDialog(const PreferencesDialog&) = delete;
    PreferencesDialog& operator=(const PreferencesDialog&) = delete;

    // Also while shown.
    void setData(const PreferencesData& data);
    const PreferencesData& data() const { return m_data; }

    // Brought to the front when already shown.
    void show();
    void close();
    bool isOpen() const;
    // The dialog's window and content while shown.
    cutefish::ui::Window* window() const;
    PreferencesView* view() const { return m_view; }
    // While a Keyring page shows.
    KeyringView* keyringView() const;
    void showKeyring(KeyringView::Page page = KeyringView::Page::Overview);
    // One page back: from the keyring's report or steps to its overview,
    // from there to the preferences.
    void back();

    cutefish::base::Signal<PreferencesData> changed;
    cutefish::base::Signal<> changeDatabaseRequested;
    cutefish::base::Signal<> revealBackupsRequested;
    cutefish::base::Signal<> changeBackupFolderRequested;
    cutefish::base::Signal<std::string, bool> browserToggled;
    cutefish::base::Signal<> hardwareKeyRequested;
    cutefish::base::Signal<KeyringAction, std::string> keyringAction;

private:
    class Pages;

    void updateHeader();

    cutefish::ui::Window* m_parent;
    Pages* m_pages = nullptr;
    KeyringView* m_keyring = nullptr;
    cutefish::base::Subscription m_keyringRequested;
    cutefish::base::Subscription m_keyringToggled;
    cutefish::base::Subscription m_keyringAskToggled;
    cutefish::base::Subscription m_keyringAction;
    cutefish::base::Subscription m_keyringPage;
    PreferencesData m_data;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    PreferencesView* m_view = nullptr;
    cutefish::base::Subscription m_changed;
    cutefish::base::Subscription m_changeDatabase;
    cutefish::base::Subscription m_revealBackups;
    cutefish::base::Subscription m_browserToggled;
    cutefish::base::Subscription m_hardwareKeyRequested;
    cutefish::base::Subscription m_changeBackupFolder;
};

} // namespace passwords::ui
