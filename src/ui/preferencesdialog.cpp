// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/preferencesdialog.h"

#include "ui/detailrows.h"
#include "ui/formrows.h"
#include "ui/keyringview.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/event_loop.h"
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
static constexpr double kNoteSpacing = 6;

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

    m_keyCard = addChild<Card>();
    m_keyCard->setName("preferences:security");
    m_hardwareKey = m_keyCard->addChild<DatabaseRow>();
    m_hardwareKey->setName("preferences:hardwareKeyRow");
    m_hardwareKey->path->setName("preferences:hardwareKey");
    m_hardwareKey->change->setName("preferences:changeHardwareKey");
    m_hardwareKey->change->onClicked = [this] { hardwareKeyRequested.emit(); };
    m_keyNote = addChild<Footnote>();
    m_keyNote->setName("preferences:hardwareKeyNote");

    m_filesCard = addChild<Card>();
    m_filesCard->setName("preferences:files");
    auto* saveMethod = m_filesCard->addChild<SettingRow>(std::string());
    m_saveMethod = saveMethod->setControl<RowComboBox>();
    m_saveMethod->setName("preferences:saveMethod");
    m_saveMethod->onActivated = [this](int index) {
        m_data.writeInPlace = index == 1;
        change();
    };
    auto* keepBackups = m_filesCard->addChild<SettingRow>(std::string());
    m_keepBackups = keepBackups->setControl<Switch>();
    m_keepBackups->setName("preferences:keepBackups");
    m_keepBackups->onToggled = [this](bool on) {
        m_data.backupsEnabled = on;
        updateControls();
        change();
    };
    auto* backupCount = m_filesCard->addChild<SettingRow>(std::string());
    m_backupCount = backupCount->setControl<RowComboBox>();
    m_backupCount->setName("preferences:backupCount");
    m_backupCount->onActivated = [this](int index) {
        m_data.backupsToKeep = backupCountChoices()[size_t(index)];
        change();
    };
    m_backups = m_filesCard->addChild<DatabaseRow>();
    m_backups->setName("preferences:backupRow");
    m_backups->path->setName("preferences:backups");
    m_backups->change->setName("preferences:changeBackupFolder");
    m_backups->change->onClicked = [this] { changeBackupFolderRequested.emit(); };
    m_filesNote = addChild<Footnote>();
    m_filesNote->setName("preferences:filesNote");
    m_backupWarning = addChild<Footnote>();
    m_backupWarning->setName("preferences:backupWarning");
    m_revealBackups = addChild<LinkLabel>();
    m_revealBackups->setName("preferences:revealBackups");
    m_revealBackups->onClicked = [this] { revealBackupsRequested.emit(); };

    m_browserCard = addChild<Card>();
    m_browserCard->setName("preferences:browsers");
    auto* integration = m_browserCard->addChild<SettingRow>(std::string());
    integration->setSeparatorVisible(false);
    m_browserSwitch = integration->setControl<Switch>();
    m_browserSwitch->setName("preferences:browserIntegration");
    m_browserSwitch->onToggled = [this](bool on) {
        m_data.browserIntegration = on;
        change();
    };
    m_browserNote = addChild<Footnote>();
    m_browserNote->setName("preferences:browserNote");
    m_browserStatus = addChild<Footnote>();
    m_browserStatus->setName("preferences:browserStatus");

    m_keyringCard = addChild<Card>();
    m_keyringCard->setName("preferences:keyringCard");
    m_keyringRow = m_keyringCard->addChild<NavigationRow>();
    m_keyringRow->setName("preferences:keyring");
    m_keyringRow->setSeparatorVisible(false);
    m_keyringRow->onClicked = [this] { keyringRequested.emit(); };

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

    const bool keys = m_data.hardwareKeysAvailable && m_data.databaseUnlocked;
    m_keyCard->setVisible(keys);
    m_keyNote->setVisible(keys);
    m_hardwareKey->path->setText(m_data.hardwareKey.empty() ? std::string(tr("None")) : m_data.hardwareKey);
    m_hardwareKey->change->setText(m_data.hardwareKey.empty() ? tr("Add…") : tr("Change…"));
    m_keyNote->setText(m_data.hardwareKey.empty()
                           ? tr("A hardware key with HMAC-SHA1 challenge-response can protect the database "
                                "together with the password, as other apps that open it do.")
                           : tr("Each save asks the key for a new answer: a key set up to need a touch asks for "
                                "one every time changes are saved."));

    m_saveMethod->setCurrentIndex(m_data.writeInPlace ? 1 : 0);
    const bool canBackUp = !m_data.backupDirectory.empty();
    m_keepBackups->setChecked(m_data.backupsEnabled);
    m_keepBackups->parent()->setVisible(canBackUp);
    const bool backups = canBackUp && m_data.backupsEnabled;
    m_backupCount->setCurrentIndex(int(choiceIndex(backupCountChoices(), m_data.backupsToKeep)));
    m_backupCount->parent()->setVisible(backups);
    m_backups->setVisible(backups);
    m_backups->path->setText(m_data.backupDirectory);
    static_cast<CardRow*>(m_saveMethod->parent())->setSeparatorVisible(canBackUp);
    static_cast<CardRow*>(m_keepBackups->parent())->setSeparatorVisible(backups);
    static_cast<CardRow*>(m_backupCount->parent())->setSeparatorVisible(backups);
    const std::string note = m_data.writeInPlace
                           ? std::string(tr("Writing directly suits folders that don’t let a new file replace the old "
                                            "one; a copy is taken first and put back if the write fails."))
                           : std::string(tr("A new file is written and checked before it takes the old one’s place. "
                                            "Where the folder doesn’t allow that, the file is written directly."));
    m_filesNote->setText(note);
    m_backupWarning->setText(tr("This backup folder is inside the database’s folder: if that folder is synced, the "
                                "backups go to every device too."));
    m_backupWarning->setProblem(true);
    m_backupWarning->setVisible(backups && m_data.backupsBesideDatabase);
    m_revealBackups->setVisible(backups && m_data.canRevealBackups);

    const bool browsers = m_data.browsersAvailable;
    m_browserCard->setVisible(browsers);
    m_browserSwitch->setChecked(m_data.browserIntegration);
    if (m_data.browsers != m_shownBrowsers || m_browserSwitches.size() != m_data.browsers.size())
        rebuildBrowsers();
    for (size_t i = 0; i < m_browserSwitches.size(); ++i) {
        m_browserSwitches[i]->setChecked(m_data.browsers[i].connected);
        m_browserSwitches[i]->parent()->setVisible(m_data.browserIntegration);
    }
    m_browserNote->setVisible(browsers);
    m_browserNote->setText(format(tr("Install the “{extension}” extension in your browser, then connect it here. "
                                     "Each site asks you before it gets a login. While this is on, Passwords keeps running "
                                     "after its window closes, to answer the browser."),
                                  {{"extension", m_data.extensionName}}));
    std::string status;
    if (m_data.browserIntegration && !m_data.browserError.empty())
        status = format(tr("Browsers can’t connect: {reason}"), {{"reason", m_data.browserError}});
    else if (m_data.browserIntegration && m_data.missingSuffixList)
        status = tr("Install the package “publicsuffix-list” so that logins also match the other addresses of the "
                    "same site.");
    else if (m_data.browserIntegration && m_data.browsers.empty())
        status = tr("No supported browser was found.");
    m_browserStatus->setText(status);
    m_browserStatus->setProblem(!m_data.browserError.empty());
    m_browserStatus->setVisible(browsers && !status.empty());

    m_keyringCard->setVisible(m_data.keyringAvailable);
    std::string keyring = tr("Off");
    if (m_data.keyring.enabled) {
        switch (m_data.keyring.status) {
        case KeyringData::Status::Taken:
            keyring = tr("Waiting");
            break;
        case KeyringData::Status::Failed:
            keyring = tr("Not Working");
            break;
        case KeyringData::Status::Off:
        case KeyringData::Status::Serving:
            keyring = tr("On");
            break;
        }
    }
    m_keyringRow->value()->setText(keyring);
    m_keyringRow->requestLayout();
    requestLayout();
    m_database->requestLayout();
    m_backups->requestLayout();
    m_hardwareKey->requestLayout();
    m_browserCard->requestLayout();
}

void PreferencesView::rebuildBrowsers()
{
    // A switch may be telling of its own toggle: the rows go after.
    auto old = std::make_shared<std::vector<std::unique_ptr<View>>>();
    for (Switch* control : m_browserSwitches)
        old->push_back(m_browserCard->takeChild(control->parent()));
    if (!old->empty()) {
        if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
            loop->post([old] {});
    }
    m_browserSwitches.clear();
    m_shownBrowsers = m_data.browsers;
    static_cast<CardRow*>(m_browserSwitch->parent())->setSeparatorVisible(!m_shownBrowsers.empty());
    for (size_t i = 0; i < m_shownBrowsers.size(); ++i) {
        const PreferencesData::Browser& browser = m_shownBrowsers[i];
        const std::string label = browser.ownedByAnother && !browser.connected
                                      ? format(tr("{browser} (used by another app)"), {{"browser", browser.name}})
                                      : browser.name;
        auto* row = m_browserCard->addChild<SettingRow>(label);
        row->setName("preferences:browserRow:" + browser.id);
        row->setSeparatorVisible(i + 1 < m_shownBrowsers.size());
        Switch* control = row->setControl<Switch>();
        control->setName("preferences:browser:" + browser.id);
        const std::string id = browser.id;
        control->onToggled = [this, id](bool on) { browserToggled.emit(id, on); };
        m_browserSwitches.push_back(control);
    }
}

std::vector<View*> PreferencesView::blocks() const
{
    return {m_fileCard,  m_lockCard,      m_keyCard,     m_keyNote,     m_filesCard,
            m_filesNote, m_backupWarning, m_revealBackups, m_browserCard, m_browserNote, m_browserStatus,
            m_keyringCard};
}

void PreferencesView::retranslate()
{
    m_database->label->setText(tr("Database"));
    m_database->change->setText(tr("Change…"));
    static_cast<SettingRow*>(m_lockAfter->parent())->label()->setText(tr("Lock After Inactivity"));
    static_cast<SettingRow*>(m_lockWithScreen->parent())->label()->setText(tr("Lock When the Screen Locks"));
    static_cast<SettingRow*>(m_clearClipboard->parent())->label()->setText(tr("Clear Copied Passwords"));
    static_cast<SettingRow*>(m_browserSwitch->parent())->label()->setText(tr("Browser Integration"));
    m_keyringRow->label()->setText(tr("Keyring"));
    m_hardwareKey->label->setText(tr("Hardware Key"));
    static_cast<SettingRow*>(m_saveMethod->parent())->label()->setText(tr("Saving"));
    m_saveMethod->setItems(std::vector<std::string>{tr("Replace the File Safely"), tr("Write Directly to the File")});
    static_cast<SettingRow*>(m_keepBackups->parent())->label()->setText(tr("Keep Backups"));
    static_cast<SettingRow*>(m_backupCount->parent())->label()->setText(tr("Backups to Keep"));
    {
        std::vector<std::string> counts;
        for (const int count : backupCountChoices())
            counts.push_back(std::to_string(count));
        m_backupCount->setItems(counts);
    }
    m_backups->label->setText(tr("Backup Folder"));
    m_backups->change->setText(tr("Change…"));
    m_revealBackups->setText(tr("Show Backups in Files"));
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

// A note sits close under the card it is about.
static double gapBefore(const View* view)
{
    return dynamic_cast<const Footnote*>(view) || dynamic_cast<const LinkLabel*>(view) ? kNoteSpacing
                                                                                      : metrics::cardSpacing;
}

double PreferencesView::heightForWidth(double width) const
{
    double height = 0;
    bool first = true;
    for (const View* block : blocks()) {
        if (!block->isVisible())
            continue;
        height += (first ? 0 : gapBefore(block)) + std::ceil(block->heightForWidth(width));
        first = false;
    }
    return height;
}

void PreferencesView::layout()
{
    const double width = geometry().width;
    double y = 0;
    bool first = true;
    for (View* block : blocks()) {
        if (!block->isVisible())
            continue;
        y += first ? 0 : gapBefore(block);
        first = false;
        const double height = std::ceil(block->heightForWidth(width));
        if (block == m_revealBackups) {
            // Lined up with the notes' text, and only as wide as its own.
            block->setGeometry({metrics::cardHorizontalPadding, y, std::ceil(block->sizeHint().width), height});
        } else {
            block->setGeometry({0, y, width, height});
        }
        y += height;
    }
}

// The dialog's content: the preferences, or the Keyring pages in their
// place, the dialog as tall as the one shown.
class PreferencesDialog::Pages : public View
{
public:
    SizeF sizeHint() const override
    {
        const View* shown = current();
        return shown ? shown->sizeHint() : SizeF{};
    }

    double heightForWidth(double width) const override
    {
        const View* shown = current();
        return shown ? shown->heightForWidth(width) : 0;
    }

protected:
    void layout() override
    {
        for (const auto& child : children()) {
            if (child->isVisible())
                child->setGeometry(localRect());
        }
    }

private:
    const View* current() const
    {
        for (const auto& child : children()) {
            if (child->isVisible())
                return child.get();
        }
        return nullptr;
    }
};

PreferencesDialog::PreferencesDialog(Window* parent)
    : m_parent(parent)
{
}

PreferencesDialog::~PreferencesDialog()
{
    m_changed.reset();
    m_changeDatabase.reset();
    m_revealBackups.reset();
    m_changeBackupFolder.reset();
    m_browserToggled.reset();
    m_hardwareKeyRequested.reset();
    m_keyringRequested.reset();
    m_keyringToggled.reset();
    m_keyringAction.reset();
    m_keyringPage.reset();
    m_dialog.reset();
}

void PreferencesDialog::setData(const PreferencesData& data)
{
    m_data = data;
    if (m_view)
        m_view->setData(data);
    if (m_keyring)
        m_keyring->setData(data.keyring);
}

KeyringView* PreferencesDialog::keyringView() const
{
    return m_keyring && m_keyring->isVisible() ? m_keyring : nullptr;
}

void PreferencesDialog::showKeyring(KeyringView::Page page)
{
    if (!m_keyring)
        return;
    m_view->setVisible(false);
    m_keyring->setVisible(true);
    m_keyring->setPage(page);
    updateHeader();
}

void PreferencesDialog::back()
{
    if (!m_keyring || !m_keyring->isVisible())
        return;
    if (m_keyring->page() != KeyringView::Page::Overview) {
        m_keyring->setPage(KeyringView::Page::Overview);
    } else {
        m_keyring->setVisible(false);
        m_view->setVisible(true);
    }
    updateHeader();
}

void PreferencesDialog::updateHeader()
{
    if (!m_dialog)
        return;
    const bool keyring = m_keyring && m_keyring->isVisible();
    m_dialog->setBackVisible(keyring);
    m_dialog->setTitle(keyring ? m_keyring->title() : std::string(tr("Settings")));
    m_pages->requestLayout();
    if (m_dialog->window())
        m_dialog->window()->contentView()->requestLayout();
}

void PreferencesDialog::show()
{
    if (m_dialog && m_dialog->window()) {
        m_dialog->window()->activate();
        return;
    }
    m_dialog = std::make_unique<DialogWindow>(m_parent, tr("Settings"), kDialogWidth);
    m_pages = m_dialog->setContent<Pages>();
    m_view = m_pages->addChild<PreferencesView>();
    m_view->setData(m_data);
    m_keyring = m_pages->addChild<KeyringView>();
    m_keyring->setVisible(false);
    m_keyring->setData(m_data.keyring);
    m_keyringRequested = m_view->keyringRequested.connect([this] { showKeyring(); });
    m_keyringToggled = m_keyring->toggled.connect([this](bool on) {
        m_data.keyring.enabled = on;
        changed.emit(m_data);
    });
    m_keyringAskToggled = m_keyring->askToggled.connect([this](bool on) {
        m_data.keyring.askBeforeAccess = on;
        changed.emit(m_data);
    });
    m_keyringAction = m_keyring->action.connect([this](KeyringAction action, std::string text) {
        keyringAction.emit(action, std::move(text));
    });
    m_keyringPage = m_keyring->pageRequested.connect([this](KeyringView::Page page) { showKeyring(page); });
    m_dialog->onBack = [this] { back(); };
    m_changed = m_view->changed.connect([this](PreferencesData data) {
        m_data = data;
        changed.emit(std::move(data));
    });
    m_changeDatabase = m_view->changeDatabaseRequested.connect([this] { changeDatabaseRequested.emit(); });
    m_revealBackups = m_view->revealBackupsRequested.connect([this] { revealBackupsRequested.emit(); });
    m_changeBackupFolder = m_view->changeBackupFolderRequested.connect([this] { changeBackupFolderRequested.emit(); });
    m_browserToggled = m_view->browserToggled.connect([this](std::string id, bool on) {
        browserToggled.emit(std::move(id), on);
    });
    m_hardwareKeyRequested = m_view->hardwareKeyRequested.connect([this] { hardwareKeyRequested.emit(); });
    m_dialog->window()->setBackgroundColor(ColorId::Background);
    m_dialog->window()->addShortcut(NoModifier, key::Escape, [this] {
        if (m_keyring && m_keyring->isVisible())
            back();
        else
            close();
    });
    m_dialog->onClosed = [this] {
        m_changed.reset();
        m_changeDatabase.reset();
        m_revealBackups.reset();
        m_changeBackupFolder.reset();
        m_browserToggled.reset();
        m_hardwareKeyRequested.reset();
        m_keyringRequested.reset();
        m_keyringToggled.reset();
        m_keyringAskToggled.reset();
        m_keyringAction.reset();
        m_keyringPage.reset();
        m_view = nullptr;
        m_keyring = nullptr;
        m_pages = nullptr;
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
