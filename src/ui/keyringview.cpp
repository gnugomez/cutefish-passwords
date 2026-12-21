// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/keyringview.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/color_provider.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/switch.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr size_t kFailuresShown = 50;

static std::string joinedLines(const std::vector<std::string>& lines)
{
    std::string text;
    for (const std::string& line : lines) {
        if (!text.empty())
            text += '\n';
        text += line;
    }
    return text;
}

// Lines to read exactly, as commands, in a card of their own, with Copy
// under them when there is something to copy.
class KeyringView::CodeCard : public View
{
public:
    CodeCard(const std::string& name, bool copies)
    {
        setName(name + "Card");
        setLayoutHints(fillingWidth());
        text = addChild<Label>();
        text->setName(name);
        text->setWrap(true);
        text->setWrapAnywhere(true);
        text->setFontFamily(monospaceFamily());
        copy = addChild<Button>();
        copy->setVisible(copies);
    }

    Label* text;
    Button* copy;

    SizeF sizeHint() const override { return {0, heightForWidth(0)}; }

    double heightForWidth(double width) const override
    {
        const double inner = std::max(1.0, width - 2 * metrics::cardHorizontalPadding);
        double height = 2 * metrics::cardVerticalPadding + std::ceil(text->heightForWidth(inner));
        if (copy->isVisible())
            height += metrics::buttonSpacing + std::ceil(copy->sizeHint().height);
        return height;
    }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        const double inner = std::max(0.0, width - 2 * metrics::cardHorizontalPadding);
        const double textHeight = std::ceil(text->heightForWidth(inner));
        text->setColor(ColorId::Text);
        text->setGeometry({metrics::cardHorizontalPadding, metrics::cardVerticalPadding, inner, textHeight});
        const SizeF size = copy->sizeHint();
        const double buttonWidth = std::ceil(size.width);
        copy->setGeometry({snap(width - metrics::cardHorizontalPadding - buttonWidth, scale),
                           metrics::cardVerticalPadding + textHeight + metrics::buttonSpacing, buttonWidth,
                           size.height});
    }

    void paint(Painter& painter) override
    {
        const Theme& theme = Theme::current();
        painter.drawRoundedRect(localRect(), {theme.bigRadius, 0, themeCorners()}, theme.secondBackground);
    }
};

// A paragraph on the page, lined up with the cards' text.
class KeyringView::TextBlock : public View
{
public:
    explicit TextBlock(const std::string& name)
    {
        setName(name + "Block");
        setLayoutHints(fillingWidth());
        text = addChild<Label>();
        text->setName(name);
        text->setWrap(true);
    }

    Label* text;

    SizeF sizeHint() const override { return {0, heightForWidth(0)}; }

    double heightForWidth(double width) const override
    {
        return std::ceil(text->heightForWidth(std::max(1.0, width - 2 * metrics::cardHorizontalPadding)));
    }

protected:
    void layout() override
    {
        const double inner = std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding);
        text->setColor(ColorId::Text);
        text->setGeometry({metrics::cardHorizontalPadding, 0, inner, std::ceil(text->heightForWidth(inner))});
    }
};

KeyringView::KeyringView(SettingsContext& context)
    : SettingsPage(context, "page:keyring")
{
    m_intro = add<PageIntro>("keyring:intro", "settings-keyring", PasswordsColor::SettingsKeyring);
    m_intro->text()->setName("keyring:about");
    m_serveCard = add<Card>();
    m_switchRow = m_serveCard->addChild<SettingRow>(std::string());
    m_switch = m_switchRow->setControl<Switch>();
    m_switch->setName("keyring:enabled");
    m_switch->onToggled = [this](bool on) {
        data().keyring.enabled = on;
        m_context.commit();
    };
    m_state = m_serveCard->addChild<StatusRow>("keyring:state");
    m_groupRow = m_serveCard->addChild<SettingRow>(std::string());
    m_groupRow->setSeparatorVisible(false);
    m_group = valueLabel(m_groupRow, "keyring:group");
    m_status = add<Footnote>();
    m_status->setName("keyring:status");
    m_askCard = add<Card>();
    m_askRow = m_askCard->addChild<SettingRow>(std::string());
    m_askRow->setSeparatorVisible(false);
    m_ask = m_askRow->setControl<Switch>();
    m_ask->setName("keyring:ask");
    m_ask->onToggled = [this](bool on) {
        data().keyring.askBeforeAccess = on;
        update();
        m_context.commit();
    };
    m_askNote = add<Footnote>();
    m_askNote->setName("keyring:askNote");

    m_moveLabel = add<SectionLabel>();
    m_moveCard = add<Card>();
    m_import = m_moveCard->addChild<DetailRow>("keyring:import");
    m_import->button()->onClicked = [this] {
        m_context.keyringAction.emit(keyring().importing ? KeyringAction::CancelImport : KeyringAction::Import,
                                     std::string());
    };
    m_report = m_moveCard->addChild<DetailRow>("keyring:report");
    m_report->button()->onClicked = [this] { setPage(Page::Report); };
    m_handOver = m_moveCard->addChild<DetailRow>("keyring:handOver");
    m_handOver->setSeparatorVisible(false);
    m_handOver->button()->onClicked = [this] { setPage(Page::HandOver); };
    m_moveNote = add<Footnote>();
    m_moveNote->setName("keyring:moveNote");

    m_countsCard = add<Card>();
    m_imported = valueLabel(m_countsCard->addChild<SettingRow>(std::string()), "keyring:imported");
    m_updated = valueLabel(m_countsCard->addChild<SettingRow>(std::string()), "keyring:updated");
    m_unchanged = valueLabel(m_countsCard->addChild<SettingRow>(std::string()), "keyring:unchanged");
    auto* failed = m_countsCard->addChild<SettingRow>(std::string());
    failed->setSeparatorVisible(false);
    m_failed = valueLabel(failed, "keyring:failed");
    m_reportError = add<Footnote>();
    m_reportError->setName("keyring:reportError");
    m_reportError->setProblem(true);
    m_failuresLabel = add<SectionLabel>();
    m_failures = add<CodeCard>("keyring:failures", false);
    m_failures->text->setFontFamily(std::string());
    m_failures->text->setWrapAnywhere(false);
    m_reportNote = add<Footnote>();
    m_showHandOver = add<LinkLabel>();
    m_showHandOver->setName("keyring:showHandOver");
    m_showHandOver->onClicked = [this] { setPage(Page::HandOver); };

    m_handOverText = add<TextBlock>("keyring:handOverText");
    m_commands = add<CodeCard>("keyring:commands", true);
    m_commands->copy->setName("keyring:copyCommands");
    m_commands->copy->onClicked = [this] {
        m_context.keyringAction.emit(KeyringAction::Copy, joinedLines(keyring().handOverCommands));
    };
    m_loginText = add<TextBlock>("keyring:loginText");
    m_loginLines = add<CodeCard>("keyring:loginLines", false);
    m_backLabel = add<SectionLabel>();
    m_backText = add<TextBlock>("keyring:backText");
    m_backCommands = add<CodeCard>("keyring:backCommands", true);
    m_backCommands->copy->setName("keyring:copyBack");
    m_backCommands->copy->onClicked = [this] {
        m_context.keyringAction.emit(KeyringAction::Copy, joinedLines(keyring().backCommands));
    };
    m_backNote = add<Footnote>();
    m_backNote->setName("keyring:backNote");

    retranslate();
}

KeyringView::~KeyringView() = default;

void KeyringView::setPage(Page page)
{
    if (page == m_page)
        return;
    m_page = page;
    setScrollPosition({0, 0});
    update();
    m_context.subPageChanged.emit();
}

bool KeyringView::back()
{
    if (m_page == Page::Overview)
        return false;
    setPage(Page::Overview);
    return true;
}

std::string KeyringView::title() const
{
    switch (m_page) {
    case Page::Overview:
        return tr("Keyring");
    case Page::Report:
        return tr("Last Import");
    case Page::HandOver:
        return tr("Hand Over");
    }
    return {};
}

static std::string ownerName(const KeyringData& data)
{
    return data.owner.empty() ? std::string(tr("Another program")) : "“" + data.owner + "”";
}

void KeyringView::update()
{
    const KeyringData& data = keyring();
    const bool serving = data.status == KeyringData::Status::Serving;
    m_switch->setChecked(data.enabled);
    m_group->setText(data.group);
    m_ask->setChecked(data.askBeforeAccess);
    m_askNote->setText(data.askBeforeAccess
                           ? std::string(tr("Apps ask before using what another app stored. Harmful software "
                                            "running as you can still get around this."))
                           : std::string(tr("Any app you run can use every secret in the group while the database "
                                            "is unlocked.")));

    std::string status;
    bool problem = false;
    switch (data.status) {
    case KeyringData::Status::Off:
        m_state->setState(StatusState::Off, data.enabled ? tr("Starting") : tr("Off"));
        break;
    case KeyringData::Status::Serving:
        m_state->setState(StatusState::On, tr("Answering Apps"));
        status = tr("Apps keep their secrets here now.");
        break;
    case KeyringData::Status::Taken:
        m_state->setState(StatusState::Waiting, data.owner.empty()
                                                    ? std::string(tr("Another Program Answers"))
                                                    : format(tr("“{owner}” Answers"), {{"owner", data.owner}}));
        status = format(tr("{owner} is the keyring now. Passwords takes over as soon as it stops: see Hand Over "
                           "below."),
                        {{"owner", ownerName(data)}});
        break;
    case KeyringData::Status::Failed:
        m_state->setState(StatusState::Problem, tr("Not Working"));
        status = format(tr("The keyring can’t start: {reason}"), {{"reason", data.error}});
        problem = true;
        break;
    }
    if (data.enabled && data.activationFileTaken) {
        if (!status.empty())
            status += " ";
        status += tr("Another app is set up to be started for the keyring, so Passwords isn’t started for it "
                     "after you log in.");
        problem = true;
    }
    m_status->setText(status);
    m_status->setProblem(problem);

    m_import->title()->setText(tr("Import from the Current Keyring"));
    if (data.importing) {
        m_import->detail()->setText(data.importItems == 0
                                        ? std::string(tr("Reading the keyring…"))
                                        : format(tr("Copying “{collection}”: {item} of {count}…"),
                                                 {{"collection", data.importCollection},
                                                  {"item", std::to_string(data.importItem)},
                                                  {"count", std::to_string(data.importItems)}}));
        m_import->button()->setText(tr("Cancel"));
    } else if (serving) {
        m_import->detail()->setText(tr("Passwords is the keyring now: there is no other to import from."));
        m_import->button()->setText(tr("Import…"));
    } else {
        m_import->detail()->setText(data.databaseUnlocked
                                        ? format(tr("Copies every item into the group “{group}”. The current "
                                                    "keyring keeps its own."),
                                                 {{"group", data.group}})
                                        : std::string(tr("Unlock the database to import.")));
        m_import->button()->setText(tr("Import…"));
    }
    m_import->button()->setEnabled(data.importing || (data.databaseUnlocked && !serving));

    const bool reported = data.hasReport && !data.importing;
    m_report->setVisible(reported);
    m_report->title()->setText(tr("Last Import"));
    std::string summary;
    if (!data.report.error.empty()) {
        summary = data.report.error;
    } else {
        summary = format(tr("{imported} imported, {updated} updated, {unchanged} unchanged, {failed} not imported"),
                         {{"imported", std::to_string(data.report.imported)},
                          {"updated", std::to_string(data.report.updated)},
                          {"unchanged", std::to_string(data.report.unchanged)},
                          {"failed", std::to_string(data.report.failed)}});
    }
    m_report->detail()->setText(summary);
    m_report->button()->setText(tr("Details…"));

    const bool taken = data.status == KeyringData::Status::Taken;
    m_handOver->setVisible(taken);
    m_handOver->title()->setText(tr("Hand Over"));
    m_handOver->detail()->setText(format(tr("Let Passwords answer apps in place of {owner}."),
                                         {{"owner", ownerName(data)}}));
    m_handOver->button()->setText(tr("Steps…"));
    m_import->setSeparatorVisible(reported || taken);
    m_report->setSeparatorVisible(taken);
    m_moveNote->setText(format(tr("Import first, then look through the items in the group “{group}”. When "
                                  "everything is there, turn on the switch above and hand over."),
                               {{"group", data.group}}));

    m_imported->setText(std::to_string(data.report.imported));
    m_updated->setText(std::to_string(data.report.updated));
    m_unchanged->setText(std::to_string(data.report.unchanged));
    m_failed->setText(std::to_string(data.report.failed));
    m_reportError->setText(data.report.error);
    std::vector<std::string> failures;
    for (size_t i = 0; i < data.report.failures.size() && i < kFailuresShown; ++i) {
        const KeyringData::Failure& failure = data.report.failures[i];
        const std::string label = failure.label.empty() ? std::string(tr("A collection")) : failure.label;
        failures.push_back(format(tr("{label} ({collection}): {reason}"),
                                  {{"label", label}, {"collection", failure.collection}, {"reason", failure.reason}}));
    }
    if (data.report.failures.size() > kFailuresShown)
        failures.push_back(format(tr("and {count} more"),
                                  {{"count", std::to_string(data.report.failures.size() - kFailuresShown)}}));
    m_failures->text->setText(joinedLines(failures));
    m_reportNote->setText(format(tr("Look through the items in the group “{group}” in the main window. Running "
                                    "the import again copies only what changed."),
                                 {{"group", data.group}}));

    const bool commands = !data.handOverCommands.empty();
    if (commands) {
        m_handOverText->text->setText(
            format(tr("{owner} is the keyring now. To stop it for good, run this in a terminal; Passwords takes "
                      "over as soon as it stops, and the bus starts Passwords for the keyring from then on."),
                   {{"owner", ownerName(data)}}));
    } else {
        m_handOverText->text->setText(
            format(tr("{owner} is the keyring now. Quit it, or log out and back in: with the switch on, the bus "
                      "starts Passwords for the keyring instead, and Passwords takes over as soon as the other "
                      "program stops."),
                   {{"owner", ownerName(data)}}));
    }
    m_commands->text->setText(joinedLines(data.handOverCommands));
    m_loginText->text->setText(tr("If it still comes back after you log in again, it may be started by these lines "
                                  "of the login configuration. Only an administrator can change them: putting a # "
                                  "before a line turns it off."));
    m_loginLines->text->setText(joinedLines(data.loginLines));
    const bool back = !data.backCommands.empty();
    m_backText->text->setText(back ? std::string(tr("Turn off the switch, then run this in a terminal:"))
                                   : std::string(tr("Turn off the switch, then log out and back in.")));
    m_backCommands->text->setText(joinedLines(data.backCommands));
    m_backNote->setText(format(tr("The imported items stay in the group “{group}”, and the other keyring still "
                                  "has its own."),
                               {{"group", data.group}}));

    // A page whose subject went away goes back to the overview.
    if ((m_page == Page::Report && !reported) || (m_page == Page::HandOver && !taken))
        m_page = Page::Overview;
    const bool overview = m_page == Page::Overview;
    const bool report = m_page == Page::Report;
    const bool handOver = m_page == Page::HandOver;
    m_intro->setVisible(overview);
    m_serveCard->setVisible(overview);
    m_status->setVisible(overview && !status.empty());
    m_askCard->setVisible(overview && data.enabled);
    m_askNote->setVisible(overview && data.enabled);
    m_moveLabel->setVisible(overview);
    m_moveCard->setVisible(overview);
    m_moveNote->setVisible(overview && !serving);
    m_countsCard->setVisible(report && data.report.error.empty());
    m_reportError->setVisible(report && !data.report.error.empty());
    m_failuresLabel->setVisible(report && !failures.empty());
    m_failures->setVisible(report && !failures.empty());
    m_reportNote->setVisible(report && data.report.error.empty());
    m_showHandOver->setVisible(report && taken);
    m_handOverText->setVisible(handOver);
    m_commands->setVisible(handOver && commands);
    m_loginText->setVisible(handOver && !data.loginLines.empty());
    m_loginLines->setVisible(handOver && !data.loginLines.empty());
    m_backLabel->setVisible(handOver);
    m_backText->setVisible(handOver);
    m_backCommands->setVisible(handOver && back);
    m_backNote->setVisible(handOver);
    relayout();
}

void KeyringView::retranslate()
{
    m_intro->title()->setText(tr("Keyring"));
    m_intro->text()->setText(tr("Apps that keep passwords and keys in the desktop’s keyring keep them in this "
                                "database instead, and the database is unlocked for them when they ask. While this "
                                "is on, Passwords keeps running after its window closes."));
    m_switchRow->label()->setText(tr("Store Secrets for Other Apps"));
    m_state->label()->setText(tr("Status"));
    m_groupRow->label()->setText(tr("Group"));
    m_askRow->label()->setText(tr("Ask Before an App Uses Another App’s Secret"));
    m_moveLabel->label()->setText(tr("Moving from Another Keyring"));
    static_cast<SettingRow*>(m_imported->parent())->label()->setText(tr("Imported"));
    static_cast<SettingRow*>(m_updated->parent())->label()->setText(tr("Updated"));
    static_cast<SettingRow*>(m_unchanged->parent())->label()->setText(tr("Already Here"));
    static_cast<SettingRow*>(m_failed->parent())->label()->setText(tr("Not Imported"));
    m_failuresLabel->label()->setText(tr("Not Imported"));
    m_showHandOver->setText(tr("Hand Over…"));
    m_commands->copy->setText(tr("Copy"));
    m_backLabel->label()->setText(tr("To Go Back"));
    m_backCommands->copy->setText(tr("Copy"));
    update();
}

} // namespace passwords::ui
