// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/settingsrows.h"

#include <string>

namespace cutefish::ui {
class Button;
class Label;
class Switch;
}

namespace passwords::ui {

class Card;
class Footnote;
class LinkLabel;
class SectionLabel;
class SettingRow;

// The Keyring page of Settings. The overview: what the keyring is, the
// switch that serves other programs' secrets from the database, its
// state, the group served, and the move from the program that served
// them before: import, check, hand over. Its own pages: the import's
// report, and the hand-over steps with the commands to copy and those
// that go back.
// Names: "keyring:intro", "keyring:enabled", "keyring:group",
// "keyring:state", "keyring:status", "keyring:about" (the intro's text),
// "keyring:ask", "keyring:askNote", "keyring:import", "keyring:importDetail",
// "keyring:report", "keyring:reportDetail", "keyring:handOver",
// "keyring:handOverDetail", "keyring:moveNote"; "keyring:imported",
// "keyring:updated", "keyring:unchanged", "keyring:failed",
// "keyring:reportError", "keyring:failures", "keyring:showHandOver";
// "keyring:handOverText", "keyring:commands", "keyring:copyCommands",
// "keyring:loginText", "keyring:loginLines", "keyring:backText",
// "keyring:backCommands", "keyring:copyBack", "keyring:backNote".
class KeyringView : public SettingsPage
{
public:
    enum class Page {
        Overview,
        Report,
        HandOver,
    };

    explicit KeyringView(SettingsContext& context);
    ~KeyringView() override;

    void setPage(Page page);
    Page page() const { return m_page; }

    std::string title() const override;
    void update() override;
    void retranslate() override;
    bool back() override;
    bool canGoBack() const override { return m_page != Page::Overview; }

private:
    class CodeCard;
    class TextBlock;

    const KeyringData& keyring() const { return m_context.data.keyring; }

    Page m_page = Page::Overview;

    PageIntro* m_intro;
    Card* m_serveCard;
    SettingRow* m_switchRow;
    cutefish::ui::Switch* m_switch;
    StatusRow* m_state;
    SettingRow* m_groupRow;
    cutefish::ui::Label* m_group;
    Footnote* m_status;
    Card* m_askCard;
    SettingRow* m_askRow;
    cutefish::ui::Switch* m_ask;
    Footnote* m_askNote;
    SectionLabel* m_moveLabel;
    Card* m_moveCard;
    DetailRow* m_import;
    DetailRow* m_report;
    DetailRow* m_handOver;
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
