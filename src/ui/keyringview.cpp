// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/keyringview.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/color_provider.h"
#include "ui/icon.h"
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

static constexpr double kNoteSpacing = 6;
static constexpr double kChevron = 16;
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

NavigationRow::NavigationRow(std::string label)
{
    setLayoutHints(fillingWidth());
    m_label = addChild<Label>(std::move(label));
    m_label->setElide(Label::Elide::Right);
    m_value = addChild<Label>();
    m_chevron = addChild<Icon>("chevron-right-small", kChevron);
}

SizeF NavigationRow::sizeHint() const
{
    return {0, metrics::rowHeight};
}

void NavigationRow::layout()
{
    const double scale = scaleOf(this);
    const double width = geometry().width;
    const double height = geometry().height;
    const double chevronX = snap(width - metrics::cardHorizontalPadding - kChevron, scale);
    m_chevron->setColor(ColorId::DisabledText);
    m_chevron->setGeometry({chevronX, snap((height - kChevron) / 2, scale), kChevron, kChevron});
    const double valueWidth = std::ceil(m_value->sizeHint().width);
    const double valueX = snap(chevronX - metrics::buttonSpacing / 2 - valueWidth, scale);
    m_label->setColor(ColorId::Text);
    m_value->setColor(ColorId::DisabledText);
    const double baseline = rowBaseline(m_label, height, scale);
    m_value->setGeometry({valueX, baseline - m_value->baselineOffset(), valueWidth, m_value->sizeHint().height});
    m_label->setGeometry({metrics::cardHorizontalPadding, baseline - m_label->baselineOffset(),
                          std::max(0.0, valueX - metrics::rowSpacing - metrics::cardHorizontalPadding),
                          m_label->sizeHint().height});
}

void NavigationRow::pointerPress(const PointerEvent& event)
{
    m_pressed = event.button == MouseButton::Left;
}

void NavigationRow::pointerRelease(const PointerEvent& event)
{
    const bool clicked = m_pressed && event.button == MouseButton::Left && localRect().contains(event.position);
    m_pressed = false;
    if (clicked && onClicked)
        onClicked();
}

// A step: its title over a sentence, and a button at the end.
class KeyringView::StepRow : public CardRow
{
public:
    explicit StepRow(const std::string& name)
    {
        setName(name + "Row");
        setLayoutHints(fillingWidth());
        title = addChild<Label>();
        title->setElide(Label::Elide::Right);
        detail = addChild<Label>();
        detail->setName(name + "Detail");
        detail->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        detail->setWrap(true);
        button = addChild<Button>();
        button->setName(name);
    }

    Label* title;
    Label* detail;
    Button* button;

    SizeF sizeHint() const override { return {0, metrics::twoLineRowHeight}; }

    double heightForWidth(double width) const override
    {
        const double text = std::ceil(title->sizeHint().height) + std::ceil(detail->heightForWidth(textWidth(width)));
        return std::max(metrics::twoLineRowHeight, text + 2 * metrics::cardVerticalPadding);
    }

protected:
    double textWidth(double width) const
    {
        const double buttonWidth = button->isVisible() ? std::ceil(button->sizeHint().width) + metrics::rowSpacing : 0;
        return std::max(1.0, width - 2 * metrics::cardHorizontalPadding - buttonWidth);
    }

    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        const double height = geometry().height;
        const SizeF size = button->sizeHint();
        const double buttonWidth = std::ceil(size.width);
        button->setGeometry({snap(width - metrics::cardHorizontalPadding - buttonWidth, scale),
                             snap((height - size.height) / 2, scale), buttonWidth, size.height});
        const double inner = textWidth(width);
        const double titleHeight = std::ceil(title->sizeHint().height);
        const double detailHeight = std::ceil(detail->heightForWidth(inner));
        const double top = snap((height - titleHeight - detailHeight) / 2, scale);
        title->setColor(ColorId::Text);
        detail->setColor(ColorId::DisabledText);
        title->setGeometry({metrics::cardHorizontalPadding, top, inner, titleHeight});
        detail->setGeometry({metrics::cardHorizontalPadding, top + titleHeight, inner, detailHeight});
    }
};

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

static Label* valueLabel(SettingRow* row, const std::string& name)
{
    auto* label = row->setControl<Label>();
    label->setName(name);
    label->setColor(ColorId::DisabledText);
    return label;
}

KeyringView::KeyringView()
{
    setName("keyring");
    m_serveCard = addChild<Card>();
    auto* serve = m_serveCard->addChild<SettingRow>(std::string());
    m_switch = serve->setControl<Switch>();
    m_switch->setName("keyring:enabled");
    m_switch->onToggled = [this](bool on) {
        m_data.enabled = on;
        toggled.emit(on);
    };
    auto* group = m_serveCard->addChild<SettingRow>(std::string());
    group->setSeparatorVisible(false);
    m_group = valueLabel(group, "keyring:group");
    m_status = addChild<Footnote>();
    m_status->setName("keyring:status");
    m_about = addChild<Footnote>();
    m_about->setName("keyring:about");
    m_askCard = addChild<Card>();
    auto* ask = m_askCard->addChild<SettingRow>(std::string());
    ask->setSeparatorVisible(false);
    m_ask = ask->setControl<Switch>();
    m_ask->setName("keyring:ask");
    m_ask->onToggled = [this](bool on) {
        m_data.askBeforeAccess = on;
        updateControls();
        askToggled.emit(on);
    };
    m_askNote = addChild<Footnote>();
    m_askNote->setName("keyring:askNote");

    m_moveLabel = addChild<SectionLabel>();
    m_moveCard = addChild<Card>();
    m_import = m_moveCard->addChild<StepRow>("keyring:import");
    m_import->button->onClicked = [this] {
        action.emit(m_data.importing ? KeyringAction::CancelImport : KeyringAction::Import, std::string());
    };
    m_report = m_moveCard->addChild<StepRow>("keyring:report");
    m_report->button->onClicked = [this] { pageRequested.emit(Page::Report); };
    m_handOver = m_moveCard->addChild<StepRow>("keyring:handOver");
    m_handOver->setSeparatorVisible(false);
    m_handOver->button->onClicked = [this] { pageRequested.emit(Page::HandOver); };
    m_moveNote = addChild<Footnote>();
    m_moveNote->setName("keyring:moveNote");

    m_countsCard = addChild<Card>();
    m_imported = valueLabel(m_countsCard->addChild<SettingRow>(std::string()), "keyring:imported");
    m_updated = valueLabel(m_countsCard->addChild<SettingRow>(std::string()), "keyring:updated");
    m_unchanged = valueLabel(m_countsCard->addChild<SettingRow>(std::string()), "keyring:unchanged");
    auto* failed = m_countsCard->addChild<SettingRow>(std::string());
    failed->setSeparatorVisible(false);
    m_failed = valueLabel(failed, "keyring:failed");
    m_reportError = addChild<Footnote>();
    m_reportError->setName("keyring:reportError");
    m_reportError->setProblem(true);
    m_failuresLabel = addChild<SectionLabel>();
    m_failures = addChild<CodeCard>("keyring:failures", false);
    m_failures->text->setFontFamily(std::string());
    m_failures->text->setWrapAnywhere(false);
    m_reportNote = addChild<Footnote>();
    m_showHandOver = addChild<LinkLabel>();
    m_showHandOver->setName("keyring:showHandOver");
    m_showHandOver->onClicked = [this] { pageRequested.emit(Page::HandOver); };

    m_handOverText = addChild<TextBlock>("keyring:handOverText");
    m_commands = addChild<CodeCard>("keyring:commands", true);
    m_commands->copy->setName("keyring:copyCommands");
    m_commands->copy->onClicked = [this] { action.emit(KeyringAction::Copy, joinedLines(m_data.handOverCommands)); };
    m_loginText = addChild<TextBlock>("keyring:loginText");
    m_loginLines = addChild<CodeCard>("keyring:loginLines", false);
    m_backLabel = addChild<SectionLabel>();
    m_backText = addChild<TextBlock>("keyring:backText");
    m_backCommands = addChild<CodeCard>("keyring:backCommands", true);
    m_backCommands->copy->setName("keyring:copyBack");
    m_backCommands->copy->onClicked = [this] { action.emit(KeyringAction::Copy, joinedLines(m_data.backCommands)); };
    m_backNote = addChild<Footnote>();
    m_backNote->setName("keyring:backNote");

    retranslate();
}

KeyringView::~KeyringView() = default;

void KeyringView::setData(const KeyringData& data)
{
    m_data = data;
    updateControls();
}

void KeyringView::setPage(Page page)
{
    m_page = page;
    updateControls();
}

std::string KeyringView::title() const
{
    switch (m_page) {
    case Page::Overview:
        return tr("Keyring");
    case Page::Report:
        return tr("Import");
    case Page::HandOver:
        return tr("Hand Over");
    }
    return {};
}

static std::string ownerName(const KeyringData& data)
{
    return data.owner.empty() ? std::string(tr("Another program")) : "“" + data.owner + "”";
}

void KeyringView::updateControls()
{
    const KeyringData& data = m_data;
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
        break;
    case KeyringData::Status::Serving:
        status = tr("Apps keep their secrets here now.");
        break;
    case KeyringData::Status::Taken:
        status = format(tr("{owner} is the keyring now. Passwords takes over as soon as it stops: see Hand Over "
                           "below."),
                        {{"owner", ownerName(data)}});
        break;
    case KeyringData::Status::Failed:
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

    m_import->title->setText(tr("Import from the Current Keyring"));
    if (data.importing) {
        m_import->detail->setText(data.importItems == 0
                                      ? std::string(tr("Reading the keyring…"))
                                      : format(tr("Copying “{collection}”: {item} of {count}…"),
                                               {{"collection", data.importCollection},
                                                {"item", std::to_string(data.importItem)},
                                                {"count", std::to_string(data.importItems)}}));
        m_import->button->setText(tr("Cancel"));
    } else if (serving) {
        m_import->detail->setText(tr("Passwords is the keyring now: there is no other to import from."));
        m_import->button->setText(tr("Import…"));
    } else {
        m_import->detail->setText(data.databaseUnlocked
                                      ? format(tr("Copies every item into the group “{group}”. The current keyring "
                                                  "keeps its own."),
                                               {{"group", data.group}})
                                      : std::string(tr("Unlock the database to import.")));
        m_import->button->setText(tr("Import…"));
    }
    m_import->button->setEnabled(data.importing || (data.databaseUnlocked && !serving));

    const bool reported = data.hasReport && !data.importing;
    m_report->setVisible(reported);
    m_report->title->setText(tr("Last Import"));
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
    m_report->detail->setText(summary);
    m_report->button->setText(tr("Details…"));

    const bool taken = data.status == KeyringData::Status::Taken;
    m_handOver->setVisible(taken);
    m_handOver->title->setText(tr("Hand Over"));
    m_handOver->detail->setText(format(tr("Let Passwords answer apps in place of {owner}."),
                                       {{"owner", ownerName(data)}}));
    m_handOver->button->setText(tr("Steps…"));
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

    const bool overview = m_page == Page::Overview;
    const bool report = m_page == Page::Report;
    const bool handOver = m_page == Page::HandOver;
    m_serveCard->setVisible(overview);
    m_status->setVisible(overview && !status.empty());
    m_about->setVisible(overview);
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
    requestLayout();
    for (View* block : blocks())
        block->requestLayout();
}

void KeyringView::retranslate()
{
    static_cast<SettingRow*>(m_switch->parent())->label()->setText(tr("Store Secrets for Other Apps"));
    static_cast<SettingRow*>(m_group->parent())->label()->setText(tr("Group"));
    m_about->setText(tr("Apps that keep passwords and keys in the desktop’s keyring keep them in this database "
                        "instead, and the database is unlocked for them when they ask. While this is on, Passwords "
                        "keeps running after its window closes."));
    static_cast<SettingRow*>(m_ask->parent())->label()->setText(tr("Ask Before an App Uses Another App’s Secret"));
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
    updateControls();
}

std::vector<View*> KeyringView::blocks() const
{
    return {m_serveCard,     m_status,         m_about,       m_askCard,       m_askNote,      m_moveLabel,
            m_moveCard,      m_moveNote,
            m_countsCard,    m_reportError,    m_failuresLabel, m_failures,    m_reportNote,   m_showHandOver,
            m_handOverText,  m_commands,       m_loginText,   m_loginLines,    m_backLabel,    m_backText,
            m_backCommands,  m_backNote};
}

// A note sits close under the card it is about; a section's label close
// over its card.
static double gapBefore(const View* previous, const View* view)
{
    if (dynamic_cast<const SectionLabel*>(previous))
        return metrics::sectionLabelSpacing;
    if (dynamic_cast<const Footnote*>(view) || dynamic_cast<const LinkLabel*>(view))
        return kNoteSpacing;
    if (dynamic_cast<const SectionLabel*>(view))
        return metrics::sectionSpacing;
    return metrics::cardSpacing;
}

SizeF KeyringView::sizeHint() const
{
    return {0, heightForWidth(408)};
}

double KeyringView::heightForWidth(double width) const
{
    double height = 0;
    const View* previous = nullptr;
    for (const View* block : blocks()) {
        if (!block->isVisible())
            continue;
        height += (previous ? gapBefore(previous, block) : 0) + std::ceil(block->heightForWidth(width));
        previous = block;
    }
    return height;
}

void KeyringView::layout()
{
    const double width = geometry().width;
    double y = 0;
    const View* previous = nullptr;
    for (View* block : blocks()) {
        if (!block->isVisible())
            continue;
        y += previous ? gapBefore(previous, block) : 0;
        previous = block;
        const double height = std::ceil(block->heightForWidth(width));
        if (block == m_showHandOver)
            block->setGeometry({metrics::cardHorizontalPadding, y, std::ceil(block->sizeHint().width), height});
        else
            block->setGeometry({0, y, width, height});
        y += height;
    }
}

} // namespace passwords::ui
