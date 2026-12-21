// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/entryrows.h"

#include "base/signal.h"
#include "ui/view.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::ui {
class DialogButton;
class Label;
class SearchField;
}

namespace passwords::ui {

class GlyphButton;
class QuickAccessRow;
class UnlockForm;

// What the quick access window (cutefish-passwords --quick) shows: while
// unlocked its name with New Password and Open Passwords, a search field
// over the matching entries (under a section title while they are not a
// search's results), while locked a small unlock form, and without a
// database a line that leads to the application. The search field has the
// keyboard: Up and Down move the selection, Return copies the selected
// entry's password, Control+B its user name, Control+T its code and
// Control+Return shows it in the window, as the window's own shortcuts
// are; the hints under the list say so and act when clicked. Escape asks
// to close. After each action closeRequested follows.
//
// Names: "quick:title", "quick:add", "quick:window", "quick:section",
// "quick:search", "quick:row:<n>", "quick:empty", "quick:hint:password",
// "quick:hint:userName", "quick:hint:code", "quick:hint:open", "quick:name",
// the unlock form's "quick:password", "quick:error", "quick:busy",
// "quick:submit", and "quick:noDatabase" with "quick:openApp".
class QuickAccessView : public cutefish::ui::View
{
public:
    enum class State {
        NoDatabase,
        Locked,
        Unlocked,
    };

    static constexpr double width = 400;
    // Results beyond these are left out; the search narrows them.
    static constexpr size_t maximumRows = 8;

    QuickAccessView();
    ~QuickAccessView() override;

    void setState(State state);
    State state() const { return m_state; }
    // In the order to show; the first is selected.
    void setRows(std::vector<EntryRow> rows);
    const std::vector<EntryRow>& rows() const { return m_rows; }
    std::optional<size_t> selectedIndex() const { return m_selected; }
    void setSelectedIndex(size_t index);
    // Over the rows, such as "Recently Created"; empty for none.
    void setSectionTitle(std::string title);
    const std::string& sectionTitle() const;
    // Shown over the unlock form.
    void setDatabaseName(std::string name);
    // How the hints write Control: as the Command key's symbol under that
    // convention (ui::commandKeys()), else "Ctrl+".
    void setCommandKeys(bool commandKeys);

    const std::string& searchText() const;
    // A fresh opening: the search emptied without telling searchTextChanged,
    // the unlock form reset, and the keyboard in the right field.
    void prepare();
    void focus();

    // As UnlockView's.
    void setBusy(bool busy);
    bool isBusy() const;
    void showError(std::string message);
    // What the hardware key needs: the password stays. Empty clears it.
    void showNotice(std::string message);

    void retranslate();

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;
    bool acceptsFocus() const override { return true; }

    cutefish::base::Signal<std::string> searchTextChanged;
    cutefish::base::Signal<model::Uuid> copyPasswordRequested;
    cutefish::base::Signal<model::Uuid> copyUserNameRequested;
    cutefish::base::Signal<model::Uuid> copyVerificationCodeRequested;
    cutefish::base::Signal<model::Uuid> showEntryRequested;
    cutefish::base::Signal<std::string> unlockRequested;
    cutefish::base::Signal<> openApplicationRequested;
    // The title's New Password; the caller starts a new entry in the window.
    cutefish::base::Signal<> newEntryRequested;
    cutefish::base::Signal<> closeRequested;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;
    bool keyPress(const cutefish::ui::KeyEvent& event) override;

private:
    class Hint;
    class SearchBox;
    friend class QuickAccessRow;
    friend class SearchBox;

    // The search field's keys, before the field acts on them.
    bool searchKey(const cutefish::ui::KeyEvent& event);
    void act(cutefish::base::Signal<model::Uuid>& signal);
    void rebuildRows();
    void rowClicked(size_t index);
    void updateState();
    void updateHints();
    double listTop() const;
    double listHeight() const;

    State m_state = State::NoDatabase;
    std::vector<EntryRow> m_rows;
    std::optional<size_t> m_selected;
    bool m_commandKeys = false;
    bool m_settingSearch = false;
    cutefish::ui::Label* m_title;
    GlyphButton* m_add;
    GlyphButton* m_window;
    cutefish::ui::Label* m_section;
    SearchBox* m_search;
    std::vector<QuickAccessRow*> m_rowViews;
    cutefish::ui::Label* m_empty;
    Hint* m_hintPassword;
    Hint* m_hintUserName;
    Hint* m_hintCode;
    Hint* m_hintOpen;
    cutefish::ui::Label* m_name;
    std::unique_ptr<UnlockForm> m_form;
    cutefish::ui::Label* m_noDatabase;
    cutefish::ui::DialogButton* m_openApp;
};

} // namespace passwords::ui
