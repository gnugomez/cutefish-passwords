// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/preferencesdata.h"

#include "base/signal.h"
#include "ui/view.h"

#include <memory>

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

// The preferences' content: the database file with Change…, when to lock,
// when to clear the clipboard and the menu bar item, in Settings' cards.
// Names: "preferences:path", "preferences:change", "preferences:lockAfter",
// "preferences:lockWithScreen", "preferences:clearClipboard",
// "preferences:menuBar".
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

protected:
    void layout() override;

private:
    class DatabaseRow;

    void change();
    void updateControls();

    PreferencesData m_data;
    Card* m_fileCard;
    Card* m_lockCard;
    Card* m_menuCard;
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

private:
    cutefish::ui::Window* m_parent;
    PreferencesData m_data;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    PreferencesView* m_view = nullptr;
    cutefish::base::Subscription m_changed;
    cutefish::base::Subscription m_changeDatabase;
};

} // namespace passwords::ui
