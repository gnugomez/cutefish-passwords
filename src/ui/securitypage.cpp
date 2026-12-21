// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingspages.h"

#include "ui/formrows.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/label.h"
#include "ui/row_combo_box.h"
#include "ui/switch.h"

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

static std::vector<std::string> durationTexts(const std::vector<int>& choices)
{
    std::vector<std::string> texts;
    for (const int seconds : choices)
        texts.push_back(durationText(seconds));
    return texts;
}

SecurityPage::SecurityPage(SettingsContext& context)
    : SettingsPage(context, "page:security")
{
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
    m_lockWithScreenRow->setSeparatorVisible(false);
    m_lockWithScreen = m_lockWithScreenRow->setControl<Switch>();
    m_lockWithScreen->setName("preferences:lockWithScreen");
    m_lockWithScreen->onToggled = [this](bool on) {
        data().lockWithScreen = on;
        m_context.commit();
    };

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

    m_keyLabel = add<SectionLabel>();
    m_keyCard = add<Card>();
    m_keyCard->setName("preferences:security");
    m_hardwareKey = m_keyCard->addChild<DetailRow>("preferences:changeHardwareKey");
    m_hardwareKey->setName("preferences:hardwareKeyRow");
    m_hardwareKey->detail()->setName("preferences:hardwareKey");
    m_hardwareKey->setSeparatorVisible(false);
    m_hardwareKey->button()->onClicked = [this] { m_context.hardwareKeyRequested.emit(); };
    m_keyNote = add<Footnote>();
    m_keyNote->setName("preferences:hardwareKeyNote");
    m_keyWarning = add<Footnote>();
    m_keyWarning->setName("preferences:hardwareKeyWarning");
    retranslate();
}

std::string SecurityPage::title() const
{
    return tr("Security");
}

void SecurityPage::update()
{
    const PreferencesData& data = m_context.data;
    m_lockAfter->setCurrentIndex(int(choiceIndex(lockAfterChoices(), data.lockAfterSeconds)));
    m_lockWithScreen->setChecked(data.lockWithScreen);
    m_clearClipboard->setCurrentIndex(int(choiceIndex(clearClipboardChoices(), data.clearClipboardSeconds)));

    const bool keys = data.hardwareKeysAvailable;
    const bool hasKey = !data.hardwareKey.empty();
    m_keyLabel->setVisible(keys);
    m_keyCard->setVisible(keys);
    m_keyNote->setVisible(keys);
    m_hardwareKey->detail()->setText(hasKey ? data.hardwareKey : std::string(tr("None")));
    m_hardwareKey->button()->setText(hasKey ? tr("Change…") : tr("Add…"));
    m_hardwareKey->button()->setEnabled(data.databaseUnlocked);
    std::string note;
    if (!data.databaseUnlocked)
        note = tr("Unlock the database to add or change its hardware key.");
    else if (hasKey)
        note = tr("Each save asks the key for a new answer: a key set up to need a touch asks for one every time "
                  "changes are saved.");
    else
        note = tr("A hardware key with HMAC-SHA1 challenge-response can protect the database together with the "
                  "password, as other apps that open it do. The key is then needed to open the database and to "
                  "save changes to it.");
    m_keyNote->setText(note);
    m_keyWarning->setVisible(keys && hasKey && data.databaseUnlocked);
    m_hardwareKey->requestLayout();
    relayout();
}

void SecurityPage::retranslate()
{
    m_lockLabel->label()->setText(tr("Locking"));
    m_lockAfterRow->label()->setText(tr("Lock After Inactivity"));
    m_lockAfter->setItems(durationTexts(lockAfterChoices()));
    m_lockWithScreenRow->label()->setText(tr("Lock When the Screen Locks"));
    m_lockWithScreenRow->setDetail(tr("Also when the computer goes to sleep."));
    m_clipboardLabel->label()->setText(tr("Clipboard"));
    m_clearClipboardRow->label()->setText(tr("Clear Copied Passwords"));
    m_clearClipboardRow->setDetail(tr("A copied password or code leaves the clipboard after this time, if it is "
                                      "still there."));
    m_clearClipboard->setItems(durationTexts(clearClipboardChoices()));
    m_keyLabel->label()->setText(tr("Hardware Key"));
    m_hardwareKey->title()->setText(tr("Key in Use"));
    m_keyWarning->setText(tr("Keep a second key with the same secret as a backup: without a key the database can’t "
                             "be opened."));
    update();
}

} // namespace passwords::ui
