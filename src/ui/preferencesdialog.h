// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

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

// The preferences' content: the database file with Change…, when to lock,
// when to clear the clipboard and the menu bar item, in Settings' cards;
// where backups go; and the browsers, when the integration is available.
// Names: "preferences:path", "preferences:change", "preferences:lockAfter",
// "preferences:lockWithScreen", "preferences:clearClipboard",
// "preferences:menuBar", "preferences:backups", "preferences:revealBackups",
// "preferences:browserIntegration", "preferences:browser:<id>",
// "preferences:browserNote", "preferences:browserStatus".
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
    // A browser's switch: whether it may start the application's host.
    cutefish::base::Signal<std::string, bool> browserToggled;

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
    Card* m_menuCard;
    Card* m_backupCard;
    DatabaseRow* m_backups;
    Card* m_browserCard;
    Footnote* m_browserNote;
    Footnote* m_browserStatus;
    cutefish::ui::Switch* m_browserSwitch;
    std::vector<PreferencesData::Browser> m_shownBrowsers;
    std::vector<cutefish::ui::Switch*> m_browserSwitches;
    DatabaseRow* m_database;
    cutefish::ui::RowComboBox* m_lockAfter;
    cutefish::ui::Switch* m_lockWithScreen;
    cutefish::ui::RowComboBox* m_clearClipboard;
    cutefish::ui::Switch* m_menuBar;
};

// The preferences in their dialog over the window, titled Settings as the
// other applications' are. Each change is told at once; Escape or the
// close button puts it away.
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

    cutefish::base::Signal<PreferencesData> changed;
    cutefish::base::Signal<> changeDatabaseRequested;
    cutefish::base::Signal<> revealBackupsRequested;
    cutefish::base::Signal<std::string, bool> browserToggled;

private:
    cutefish::ui::Window* m_parent;
    PreferencesData m_data;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    PreferencesView* m_view = nullptr;
    cutefish::base::Subscription m_changed;
    cutefish::base::Subscription m_changeDatabase;
    cutefish::base::Subscription m_revealBackups;
    cutefish::base::Subscription m_browserToggled;
};

} // namespace passwords::ui
