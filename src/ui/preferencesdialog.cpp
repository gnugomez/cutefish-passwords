// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/preferencesdialog.h"

#include "ui/detailrows.h"
#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/color_provider.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/label.h"
#include "ui/row_combo_box.h"
#include "ui/switch.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kDialogWidth = 440;

static std::string durationText(int seconds)
{
    switch (seconds) {
    case 0:
        return tr("Never");
    case 10:
        return tr("10 seconds");
    case 30:
        return tr("30 seconds");
    case 60:
        return tr("1 minute");
    case 120:
        return tr("2 minutes");
    case 5 * 60:
        return tr("5 minutes");
    case 15 * 60:
        return tr("15 minutes");
    case 30 * 60:
        return tr("30 minutes");
    case 60 * 60:
        return tr("1 hour");
    default:
        return format(tr("{count} seconds"), {{"count", std::to_string(seconds)}});
    }
}

static std::vector<std::string> durationTexts(const std::vector<int>& choices)
{
    std::vector<std::string> texts;
    for (const int seconds : choices)
        texts.push_back(durationText(seconds));
    return texts;
}

// The database file: its name over its path, and Change… at the end.
class PreferencesView::DatabaseRow : public CardRow
{
public:
    DatabaseRow()
    {
        setName("preferences:database");
        setLayoutHints(fillingWidth());
        setSeparatorVisible(false);
        label = addChild<Label>();
        label->setElide(Label::Elide::Right);
        path = addChild<Label>();
        path->setName("preferences:path");
        path->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        path->setElide(Label::Elide::Middle);
        change = addChild<Button>();
        change->setName("preferences:change");
    }

    Label* label;
    Label* path;
    Button* change;

    SizeF sizeHint() const override { return {0, metrics::twoLineRowHeight}; }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double width = geometry().width;
        const double height = geometry().height;
        const SizeF button = change->sizeHint();
        const double buttonWidth = std::ceil(button.width);
        const double buttonX = snap(width - metrics::cardHorizontalPadding - buttonWidth, scale);
        change->setGeometry({buttonX, snap((height - button.height) / 2, scale), buttonWidth, button.height});
        const double x = metrics::cardHorizontalPadding;
        const double textWidth = std::max(0.0, buttonX - metrics::rowSpacing - x);
        const double labelHeight = std::ceil(label->sizeHint().height);
        const double pathHeight = std::ceil(path->sizeHint().height);
        const double top = snap((height - labelHeight - pathHeight) / 2, scale);
        label->setColor(ColorId::Text);
        path->setColor(ColorId::DisabledText);
        label->setGeometry({x, top, textWidth, labelHeight});
        path->setGeometry({x, top + labelHeight, textWidth, pathHeight});
    }
};

PreferencesView::PreferencesView()
{
    setName("preferences");
    m_fileCard = addChild<Card>();
    m_database = m_fileCard->addChild<DatabaseRow>();
    m_database->change->onClicked = [this] { changeDatabaseRequested.emit(); };

    m_lockCard = addChild<Card>();
    auto* lockAfter = m_lockCard->addChild<SettingRow>(std::string());
    m_lockAfter = lockAfter->setControl<RowComboBox>();
    m_lockAfter->setName("preferences:lockAfter");
    m_lockAfter->onActivated = [this](int index) {
        m_data.lockAfterSeconds = lockAfterChoices()[size_t(index)];
        change();
    };
    auto* lockWithScreen = m_lockCard->addChild<SettingRow>(std::string());
    m_lockWithScreen = lockWithScreen->setControl<Switch>();
    m_lockWithScreen->setName("preferences:lockWithScreen");
    m_lockWithScreen->onToggled = [this](bool on) {
        m_data.lockWithScreen = on;
        change();
    };
    auto* clearClipboard = m_lockCard->addChild<SettingRow>(std::string());
    clearClipboard->setSeparatorVisible(false);
    m_clearClipboard = clearClipboard->setControl<RowComboBox>();
    m_clearClipboard->setName("preferences:clearClipboard");
    m_clearClipboard->onActivated = [this](int index) {
        m_data.clearClipboardSeconds = clearClipboardChoices()[size_t(index)];
        change();
    };

    m_menuCard = addChild<Card>();
    auto* menuBar = m_menuCard->addChild<SettingRow>(std::string());
    menuBar->setSeparatorVisible(false);
    m_menuBar = menuBar->setControl<Switch>();
    m_menuBar->setName("preferences:menuBar");
    m_menuBar->onToggled = [this](bool on) {
        m_data.showInMenuBar = on;
        change();
    };

    retranslate();
}

PreferencesView::~PreferencesView() = default;

void PreferencesView::setData(const PreferencesData& data)
{
    m_data = data;
    updateControls();
}

void PreferencesView::change()
{
    changed.emit(m_data);
}

void PreferencesView::updateControls()
{
    m_database->path->setText(m_data.databasePath.empty() ? std::string(tr("None")) : m_data.databasePath);
    m_lockAfter->setCurrentIndex(int(choiceIndex(lockAfterChoices(), m_data.lockAfterSeconds)));
    m_lockWithScreen->setChecked(m_data.lockWithScreen);
    m_clearClipboard->setCurrentIndex(int(choiceIndex(clearClipboardChoices(), m_data.clearClipboardSeconds)));
    m_menuBar->setChecked(m_data.showInMenuBar);
    requestLayout();
    m_database->requestLayout();
}

void PreferencesView::retranslate()
{
    m_database->label->setText(tr("Database"));
    m_database->change->setText(tr("Change…"));
    static_cast<SettingRow*>(m_lockAfter->parent())->label()->setText(tr("Lock After Inactivity"));
    static_cast<SettingRow*>(m_lockWithScreen->parent())->label()->setText(tr("Lock When the Screen Locks"));
    static_cast<SettingRow*>(m_clearClipboard->parent())->label()->setText(tr("Clear Copied Passwords"));
    static_cast<SettingRow*>(m_menuBar->parent())->label()->setText(tr("Show in Menu Bar"));
    m_lockAfter->setItems(durationTexts(lockAfterChoices()));
    m_clearClipboard->setItems(durationTexts(clearClipboardChoices()));
    m_lockWithScreen->setToolTip(tr("Also when the computer goes to sleep."));
    updateControls();
}

SizeF PreferencesView::sizeHint() const
{
    const double width = kDialogWidth - 32;
    return {width, heightForWidth(width)};
}

double PreferencesView::heightForWidth(double width) const
{
    double height = 0;
    for (const Card* card : {m_fileCard, m_lockCard, m_menuCard})
        height += std::ceil(card->heightForWidth(width));
    return height + 2 * metrics::cardSpacing;
}

void PreferencesView::layout()
{
    const double width = geometry().width;
    double y = 0;
    for (Card* card : {m_fileCard, m_lockCard, m_menuCard}) {
        const double height = std::ceil(card->heightForWidth(width));
        card->setGeometry({0, y, width, height});
        y += height + metrics::cardSpacing;
    }
}

PreferencesDialog::PreferencesDialog(Window* parent)
    : m_parent(parent)
{
}

PreferencesDialog::~PreferencesDialog()
{
    m_changed.reset();
    m_changeDatabase.reset();
    m_dialog.reset();
}

void PreferencesDialog::setData(const PreferencesData& data)
{
    m_data = data;
    if (m_view)
        m_view->setData(data);
}

void PreferencesDialog::show()
{
    if (m_dialog && m_dialog->window()) {
        m_dialog->window()->activate();
        return;
    }
    m_dialog = std::make_unique<DialogWindow>(m_parent, tr("Settings"), kDialogWidth);
    m_view = m_dialog->setContent<PreferencesView>();
    m_view->setData(m_data);
    m_changed = m_view->changed.connect([this](PreferencesData data) {
        m_data = data;
        changed.emit(std::move(data));
    });
    m_changeDatabase = m_view->changeDatabaseRequested.connect([this] { changeDatabaseRequested.emit(); });
    m_dialog->window()->setBackgroundColor(ColorId::Background);
    m_dialog->window()->addShortcut(NoModifier, key::Escape, [this] { close(); });
    m_dialog->onClosed = [this] {
        m_changed.reset();
        m_changeDatabase.reset();
        m_view = nullptr;
    };
    m_dialog->show();
}

void PreferencesDialog::close()
{
    if (m_dialog && m_dialog->window())
        m_dialog->close();
}

bool PreferencesDialog::isOpen() const
{
    return m_dialog && m_dialog->window();
}

Window* PreferencesDialog::window() const
{
    return m_dialog ? m_dialog->window() : nullptr;
}

} // namespace passwords::ui
