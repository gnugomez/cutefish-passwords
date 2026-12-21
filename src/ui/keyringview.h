// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/detailrows.h"
#include "ui/preferencesdata.h"

#include "base/signal.h"
#include "ui/view.h"

#include <functional>
#include <string>
#include <vector>

namespace cutefish::ui {
class Button;
class Icon;
class Label;
class Switch;
}

namespace passwords::ui {

class Card;
class Footnote;
class LinkLabel;
class SectionLabel;

// A row that opens a page: its name at the start, a value and a chevron at
// the end, as Settings' rows that lead somewhere.
class NavigationRow : public CardRow
{
public:
    explicit NavigationRow(std::string label = {});

    cutefish::ui::Label* label() const { return m_label; }
    cutefish::ui::Label* value() const { return m_value; }

    std::function<void()> onClicked;

    cutefish::ui::SizeF sizeHint() const override;
    bool acceptsPointer() const override { return true; }
    cutefish::ui::CursorShape cursorShape() const override { return cutefish::ui::CursorShape::Pointer; }

protected:
    void layout() override;
    void pointerPress(const cutefish::ui::PointerEvent& event) override;
    void pointerRelease(const cutefish::ui::PointerEvent& event) override;

private:
    cutefish::ui::Label* m_label;
    cutefish::ui::Label* m_value;
    cutefish::ui::Icon* m_chevron;
    bool m_pressed = false;
};

enum class KeyringAction {
    Import,
    CancelImport,
    // The text given is put on the clipboard.
    Copy,
};

// The Keyring pages of Settings. The overview: the switch that serves
// other programs' secrets from the database, the group served, what
// serves them now, and the move from the program that served them before:
// import, check, hand over. The import's report, and the hand-over steps
// with the commands to copy and those that go back.
// Names: "keyring:enabled", "keyring:group", "keyring:status",
// "keyring:about", "keyring:ask", "keyring:askNote", "keyring:import", "keyring:importDetail",
// "keyring:report", "keyring:reportDetail", "keyring:handOver",
// "keyring:handOverDetail", "keyring:moveNote"; "keyring:imported",
// "keyring:updated", "keyring:unchanged", "keyring:failed",
// "keyring:reportError", "keyring:failures", "keyring:showHandOver";
// "keyring:handOverText", "keyring:commands", "keyring:copyCommands",
// "keyring:loginText", "keyring:loginLines", "keyring:backText",
// "keyring:backCommands", "keyring:copyBack", "keyring:backNote".
class KeyringView : public cutefish::ui::View
{
public:
    enum class Page {
        Overview,
        Report,
        HandOver,
    };

    KeyringView();
    ~KeyringView() override;

    // Without telling toggled.
    void setData(const KeyringData& data);
    const KeyringData& data() const { return m_data; }
    void setPage(Page page);
    Page page() const { return m_page; }
    // The page's title, for the dialog's header.
    std::string title() const;

    void retranslate();

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;

    cutefish::base::Signal<bool> toggled;
    // Ask Before an App Uses Another App's Secret.
    cutefish::base::Signal<bool> askToggled;
    cutefish::base::Signal<KeyringAction, std::string> action;
    // A button leads to another page; the dialog shows it.
    cutefish::base::Signal<Page> pageRequested;

protected:
    void layout() override;

private:
    class StepRow;
    class CodeCard;
    class TextBlock;

    void updateControls();
    std::vector<cutefish::ui::View*> blocks() const;

    KeyringData m_data;
    Page m_page = Page::Overview;

    Card* m_serveCard;
    cutefish::ui::Switch* m_switch;
    cutefish::ui::Label* m_group;
    Footnote* m_status;
    Footnote* m_about;
    Card* m_askCard;
    cutefish::ui::Switch* m_ask;
    Footnote* m_askNote;
    SectionLabel* m_moveLabel;
    Card* m_moveCard;
    StepRow* m_import;
    StepRow* m_report;
    StepRow* m_handOver;
    Footnote* m_moveNote;

    Card* m_countsCard;
    cutefish::ui::Label* m_imported;
    cutefish::ui::Label* m_updated;
    cutefish::ui::Label* m_unchanged;
    cutefish::ui::Label* m_failed;
    Footnote* m_reportError;
    SectionLabel* m_failuresLabel;
    CodeCard* m_failures;
    Footnote* m_reportNote;
    LinkLabel* m_showHandOver;

    TextBlock* m_handOverText;
    CodeCard* m_commands;
    TextBlock* m_loginText;
    CodeCard* m_loginLines;
    SectionLabel* m_backLabel;
    TextBlock* m_backText;
    CodeCard* m_backCommands;
    Footnote* m_backNote;
};

} // namespace passwords::ui
