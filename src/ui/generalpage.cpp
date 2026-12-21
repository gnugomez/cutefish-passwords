// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingspages.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/color_provider.h"
#include "ui/label.h"
#include "ui/painter.h"
#include "ui/row_combo_box.h"
#include "ui/switch.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr double kDatabaseBadge = 48;

// The database at the top of the page: its badge, its name large, the
// path under it and a line of what the file is, and Show in Files at the
// end.
class DatabaseCard : public View
{
public:
    DatabaseCard()
    {
        setName("preferences:database");
        setLayoutHints(fillingWidth());
        badge = addChild<Badge>("settings-general", PasswordsColor::SettingsGeneral, kDatabaseBadge, 28);
        name = addChild<Label>();
        name->setName("preferences:databaseName");
        name->setWeight(600);
        name->setFontSize(metrics::points(11));
        name->setElide(Label::Elide::Right);
        path = addChild<Label>();
        path->setName("preferences:path");
        path->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        path->setElide(Label::Elide::Middle);
        summary = addChild<Label>();
        summary->setName("preferences:databaseSummary");
        summary->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
        summary->setElide(Label::Elide::Right);
        reveal = addChild<Button>();
        reveal->setName("preferences:revealDatabase");
    }

    Badge* badge;
    Label* name;
    Label* path;
    Label* summary;
    Button* reveal;

    SizeF sizeHint() const override { return {0, heightForWidth(0)}; }

    double heightForWidth(double) const override
    {
        const double text = std::ceil(name->sizeHint().height) + 2 + std::ceil(path->sizeHint().height)
                            + (summary->text().empty() ? 0 : std::ceil(summary->sizeHint().height));
        return snapUp(std::max(kDatabaseBadge, text) + 2 * metrics::cardHorizontalPadding, scaleOf(this));
    }

protected:
    void layout() override
    {
        const double scale = scaleOf(this);
        const double padding = metrics::cardHorizontalPadding;
        const double width = geometry().width;
        const double height = geometry().height;
        badge->setGeometry({padding, snap((height - kDatabaseBadge) / 2, scale), kDatabaseBadge, kDatabaseBadge});
        double end = width - padding;
        if (reveal->isVisible()) {
            const SizeF size = reveal->sizeHint();
            const double buttonWidth = std::ceil(size.width);
            reveal->setGeometry({snap(end - buttonWidth, scale), snap((height - size.height) / 2, scale), buttonWidth,
                                 size.height});
            end -= buttonWidth + metrics::rowSpacing;
        }
        const double x = padding + kDatabaseBadge + metrics::rowSpacing;
        const double inner = std::max(0.0, end - x);
        const double nameHeight = std::ceil(name->sizeHint().height);
        const double pathHeight = std::ceil(path->sizeHint().height);
        const double summaryHeight = summary->text().empty() ? 0 : std::ceil(summary->sizeHint().height);
        double y = snap((height - nameHeight - 2 - pathHeight - summaryHeight) / 2, scale);
        name->setColor(ColorId::Text);
        path->setColor(ColorId::DisabledText);
        summary->setColor(ColorId::DisabledText);
        name->setGeometry({x, y, inner, nameHeight});
        y += nameHeight + 2;
        path->setGeometry({x, y, inner, pathHeight});
        summary->setGeometry({x, y + pathHeight, inner, summaryHeight});
    }

    void paint(Painter& painter) override
    {
        const Theme& theme = Theme::current();
        painter.drawRoundedRect(localRect(), {theme.bigRadius, 0, themeCorners()}, theme.secondBackground);
    }
};

static std::vector<std::string> durationTexts(const std::vector<int>& choices)
{
    std::vector<std::string> texts;
    for (const int seconds : choices)
        texts.push_back(durationText(seconds));
    return texts;
}

// Exact: "until the application quits" is 0 but no shorter time.
static size_t quickUnlockIndex(int minutes)
{
    const std::vector<int>& choices = quickUnlockChoices();
    const auto found = std::ranges::find(choices, minutes);
    return found != choices.end() ? size_t(found - choices.begin()) : 2;
}

GeneralPage::GeneralPage(SettingsContext& context)
    : SettingsPage(context, "page:general")
{
    m_database = add<DatabaseCard>();
    m_database->reveal->onClicked = [this] { m_context.revealDatabaseRequested.emit(); };
    auto* settingsCard = add<Card>();
    m_databaseSettings = settingsCard->addChild<DetailRow>("preferences:databaseSettings");
    m_databaseSettings->setSeparatorVisible(false);
    m_databaseSettings->button()->onClicked = [this] { m_context.databaseSettingsRequested.emit(); };

    m_lockLabel = add<SectionLabel>();
    auto* lockCard = add<Card>();
    m_lockAfterRow = lockCard->addChild<SettingRow>(std::string());
    m_lockAfterRow->setName("preferences:lockAfterRow");
    m_lockAfter = m_lockAfterRow->setControl<RowComboBox>();
    m_lockAfter->setName("preferences:lockAfter");
    m_lockAfter->onActivated = [this](int index) {
        data().lockAfterSeconds = lockAfterChoices()[size_t(index)];
        m_context.commit();
    };
    m_lockWithScreenRow = lockCard->addChild<SettingRow>(std::string());
    m_lockWithScreenRow->setName("preferences:lockWithScreenRow");
    m_lockWithScreen = m_lockWithScreenRow->setControl<Switch>();
    m_lockWithScreen->setName("preferences:lockWithScreen");
    m_lockWithScreen->onToggled = [this](bool on) {
        data().lockWithScreen = on;
        m_context.commit();
    };
    m_quickUnlockRow = lockCard->addChild<SettingRow>(std::string());
    m_quickUnlockRow->setName("preferences:quickUnlockRow");
    m_quickUnlock = m_quickUnlockRow->setControl<Switch>();
    m_quickUnlock->setName("preferences:quickUnlock");
    m_quickUnlock->onToggled = [this](bool on) {
        data().quickUnlock = on;
        m_quickUnlockAfter->setEnabled(on);
        m_context.commit();
    };
    m_quickUnlockAfterRow = lockCard->addChild<SettingRow>(std::string());
    m_quickUnlockAfterRow->setName("preferences:quickUnlockAfterRow");
    m_quickUnlockAfterRow->setSeparatorVisible(false);
    m_quickUnlockAfter = m_quickUnlockAfterRow->setControl<RowComboBox>();
    m_quickUnlockAfter->setName("preferences:quickUnlockAfter");
    m_quickUnlockAfter->onActivated = [this](int index) {
        data().quickUnlockMinutes = quickUnlockChoices()[size_t(index)];
        m_context.commit();
    };
    m_memoryNote = add<Footnote>();
    m_memoryNote->setName("preferences:memoryNote");
    m_memoryNote->setVisible(false);

    m_clipboardLabel = add<SectionLabel>();
    auto* clipboardCard = add<Card>();
    m_clearClipboardRow = clipboardCard->addChild<SettingRow>(std::string());
    m_clearClipboardRow->setName("preferences:clearClipboardRow");
    m_clearClipboardRow->setSeparatorVisible(false);
    m_clearClipboard = m_clearClipboardRow->setControl<RowComboBox>();
    m_clearClipboard->setName("preferences:clearClipboard");
    m_clearClipboard->onActivated = [this](int index) {
        data().clearClipboardSeconds = clearClipboardChoices()[size_t(index)];
        m_context.commit();
    };

    m_appearanceLabel = add<SectionLabel>();
    auto* appearanceCard = add<Card>();
    m_compactListRow = appearanceCard->addChild<SettingRow>(std::string());
    m_compactListRow->setName("preferences:compactListRow");
    m_compactListRow->setSeparatorVisible(false);
    m_compactList = m_compactListRow->setControl<Switch>();
    m_compactList->setName("preferences:compactList");
    m_compactList->onToggled = [this](bool on) {
        data().compactList = on;
        m_context.commit();
    };

    m_otherLabel = add<SectionLabel>();
    auto* actions = add<Card>();
    m_change = actions->addChild<DetailRow>("preferences:change");
    m_change->button()->onClicked = [this] { m_context.changeDatabaseRequested.emit(); };
    m_create = actions->addChild<DetailRow>("preferences:newDatabase");
    m_create->setSeparatorVisible(false);
    m_create->button()->onClicked = [this] { m_context.newDatabaseRequested.emit(); };
    m_syncNote = add<Footnote>();
    m_syncNote->setName("preferences:syncNote");
    retranslate();
}

std::string GeneralPage::title() const
{
    return tr("General");
}

void GeneralPage::update()
{
    const PreferencesData& data = m_context.data;
    const DatabaseInfo& info = data.database;
    const bool database = !data.databasePath.empty();
    m_database->name->setText(database ? (info.name.empty() ? data.databasePath : info.name)
                                       : std::string(tr("No Database")));
    m_database->path->setText(database ? data.databasePath : std::string(tr("None")));
    std::string summary;
    if (database && info.sizeBytes) {
        summary = byteSizeText(*info.sizeBytes);
        if (info.modified)
            summary = format(tr("{size}, saved {date}"), {{"size", summary}, {"date", savedDateText(*info.modified)}});
    } else if (database) {
        summary = tr("The file can’t be read now.");
    }
    m_database->summary->setText(summary);
    m_database->reveal->setVisible(database && data.canRevealDatabase);
    m_database->requestLayout();

    static_cast<View*>(m_databaseSettings->parent())->setVisible(database);
    m_databaseSettings->detail()->setText(
        data.databaseUnlocked ? tr("Its name, password, key file and hardware key, and the browsers paired with it.")
                              : tr("Unlock the database to change its name, password and key file."));
    m_databaseSettings->button()->setEnabled(data.databaseUnlocked);
    m_databaseSettings->requestLayout();

    m_change->title()->setText(database ? tr("Open Another Database") : tr("Open a Database"));
    m_change->button()->setText(database ? tr("Change…") : tr("Open…"));
    m_syncNote->setVisible(true);

    m_lockAfter->setCurrentIndex(int(choiceIndex(lockAfterChoices(), data.lockAfterSeconds)));
    m_lockWithScreen->setChecked(data.lockWithScreen);
    const bool quickUnlockAvailable = data.quickUnlockProblem == QuickUnlockProblem::None;
    m_quickUnlock->setChecked(quickUnlockAvailable && data.quickUnlock);
    m_quickUnlock->setEnabled(quickUnlockAvailable);
    switch (data.quickUnlockProblem) {
    case QuickUnlockProblem::None:
        m_quickUnlockRow->setDetail(tr("A locked database then opens with the password you log in with, until the "
                                       "time below passes. While it is locked, its key stays in memory, protected "
                                       "by the system: weaker than a lock without it."));
        break;
    case QuickUnlockProblem::NoKeyring:
        m_quickUnlockRow->setDetail(tr("Not available: this system has no safe place to keep the key while the "
                                       "database is locked."));
        break;
    case QuickUnlockProblem::NoAuthorization:
        m_quickUnlockRow->setDetail(tr("Not available: the system’s authentication service isn’t running."));
        break;
    case QuickUnlockProblem::AsksNobody:
        m_quickUnlockRow->setDetail(tr("This system’s rules would unlock without asking for your password."));
        break;
    }
    m_memoryNote->setVisible(data.memoryReadableByOthers);
    m_quickUnlockAfter->setCurrentIndex(int(quickUnlockIndex(data.quickUnlockMinutes)));
    m_quickUnlockAfter->setEnabled(quickUnlockAvailable && data.quickUnlock);
    m_clearClipboard->setCurrentIndex(int(choiceIndex(clearClipboardChoices(), data.clearClipboardSeconds)));
    m_compactList->setChecked(data.compactList);
    relayout();
}

void GeneralPage::retranslate()
{
    m_database->reveal->setText(tr("Show in Files"));
    m_databaseSettings->title()->setText(tr("Database Settings"));
    m_databaseSettings->button()->setText(tr("Open…"));
    m_otherLabel->label()->setText(tr("Other Databases"));
    m_change->detail()->setText(tr("Passwords works with one database at a time. The one open now stays as it is."));
    m_create->title()->setText(tr("New Database"));
    m_create->detail()->setText(tr("Make an empty database file, with a password of its own, and switch to it."));
    m_create->button()->setText(tr("New…"));
    m_syncNote->setText(tr("The database is a single file. To use it on other devices, keep it in a folder that a "
                           "sync service carries, and open the same file there with any app that reads KDBX."));
    m_lockLabel->label()->setText(tr("Locking"));
    m_lockAfterRow->label()->setText(tr("Lock After Inactivity"));
    m_lockAfter->setItems(durationTexts(lockAfterChoices()));
    m_lockWithScreenRow->label()->setText(tr("Lock When the Screen Locks"));
    m_lockWithScreenRow->setDetail(tr("Also when the computer goes to sleep."));
    m_quickUnlockRow->label()->setText(tr("Unlock with System Password"));
    m_memoryNote->setText(tr("On this system, other programs you run can read this app’s memory, and with it an "
                             "unlocked database."));
    m_quickUnlockAfterRow->label()->setText(tr("Ask for the Database Password Again After"));
    std::vector<std::string> lifetimes;
    for (const int minutes : quickUnlockChoices())
        lifetimes.push_back(quickUnlockLifetimeText(minutes));
    m_quickUnlockAfter->setItems(std::move(lifetimes));
    m_clipboardLabel->label()->setText(tr("Clipboard"));
    m_clearClipboardRow->label()->setText(tr("Clear Copied Passwords"));
    m_clearClipboardRow->setDetail(tr("A copied password or code leaves the clipboard after this time, if it is "
                                      "still there."));
    m_clearClipboard->setItems(durationTexts(clearClipboardChoices()));
    m_appearanceLabel->label()->setText(tr("Appearance"));
    m_compactListRow->label()->setText(tr("Compact List"));
    m_compactListRow->setDetail(tr("Show the list as a table of smaller rows, with columns to sort by."));
    update();
}

} // namespace passwords::ui
