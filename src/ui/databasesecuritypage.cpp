// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingspages.h"

#include "ui/formrows.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/label.h"
#include "ui/menu.h"

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

DatabaseSecurityPage::DatabaseSecurityPage(SettingsContext& context)
    : SettingsPage(context, "page:database-security")
{
    m_passwordLabel = add<SectionLabel>();
    auto* passwordCard = add<Card>();
    m_password = passwordCard->addChild<DetailRow>("preferences:changePassword");
    m_password->detail()->setName("preferences:password");
    m_password->setSeparatorVisible(false);
    m_password->button()->onClicked = [this] { m_context.changePasswordRequested.emit(); };
    m_passwordNote = add<Footnote>();
    m_passwordNote->setName("preferences:passwordNote");

    m_keyFileLabel = add<SectionLabel>();
    auto* keyFileCard = add<Card>();
    m_keyFile = keyFileCard->addChild<DetailRow>("preferences:changeKeyFile");
    m_keyFile->detail()->setName("preferences:keyFile");
    m_keyFile->setDetailIsPath(true);
    m_keyFile->setSeparatorVisible(false);
    m_keyFile->button()->onClicked = [this] { openKeyFileMenu(); };
    m_keyFileNote = add<Footnote>();
    m_keyFileNote->setName("preferences:keyFileNote");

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

    m_kdfCard = add<Card>();
    m_kdf = m_kdfCard->addChild<DetailRow>("preferences:strengthenKdf");
    m_kdf->detail()->setName("preferences:kdfAdvice");
    m_kdf->setSeparatorVisible(false);
    m_kdf->button()->onClicked = [this] { m_context.strengthenKdfRequested.emit(); };
    retranslate();
}

DatabaseSecurityPage::~DatabaseSecurityPage() = default;

std::string DatabaseSecurityPage::title() const
{
    return tr("Security");
}

void DatabaseSecurityPage::openKeyFileMenu()
{
    const PreferencesData& data = m_context.data;
    if (!m_keyFile->button()->isEnabled())
        return;
    m_keyFileMenu = std::make_unique<Menu>();
    const bool hasKeyFile = data.hasKeyFile;
    m_keyFileMenu->addItem(hasKeyFile ? tr("Choose Another Key File…") : tr("Choose a Key File…"),
                           [this] { m_context.keyFileRequested.emit(KeyFileAction::Choose); });
    m_keyFileMenu->addItem(tr("Create a New Key File…"),
                           [this] { m_context.keyFileRequested.emit(KeyFileAction::Create); });
    if (hasKeyFile) {
        m_keyFileMenu->addSeparator();
        const size_t remove = m_keyFileMenu->addItem(
            tr("Remove the Key File…"), [this] { m_context.keyFileRequested.emit(KeyFileAction::Remove); });
        // Without the file, the database opens with its password (an empty
        // one too) and nothing less.
        m_keyFileMenu->setItemEnabled(remove, data.hasPassword);
    }
    m_keyFileMenu->popupFor(m_keyFile->button());
}

void DatabaseSecurityPage::update()
{
    const PreferencesData& data = m_context.data;
    const bool unlocked = data.databaseUnlocked;
    m_password->detail()->setText(data.hasPassword ? tr("In use") : tr("None"));
    m_password->button()->setText(data.hasPassword ? tr("Change…") : tr("Add…"));
    m_password->button()->setEnabled(unlocked && !data.changingKey);
    m_password->requestLayout();

    std::string keyFile = tr("None");
    if (data.hasKeyFile)
        keyFile = data.keyFilePath.empty() ? std::string(tr("In use")) : data.keyFilePath;
    m_keyFile->detail()->setText(keyFile);
    m_keyFile->button()->setText(data.hasKeyFile ? tr("Change…") : tr("Add…"));
    m_keyFile->button()->setEnabled(unlocked && !data.changingKey);
    m_keyFile->requestLayout();
    m_keyFileNote->setText(data.hasKeyFile
                               ? tr("The database opens only with this file. If the file is lost, the database can’t "
                                    "be opened ever again: keep a copy somewhere safe, apart from the database.")
                               : tr("A key file is a file that opens the database together with the password. If the "
                                    "file is lost, the database can’t be opened ever again."));

    const bool keys = data.hardwareKeysAvailable;
    const bool hasKey = !data.hardwareKey.empty();
    m_keyLabel->setVisible(keys);
    m_keyCard->setVisible(keys);
    m_keyNote->setVisible(keys);
    m_hardwareKey->detail()->setText(hasKey ? data.hardwareKey : std::string(tr("None")));
    m_hardwareKey->button()->setText(hasKey ? tr("Change…") : tr("Add…"));
    m_hardwareKey->button()->setEnabled(unlocked && !data.changingKey);
    std::string note;
    if (!unlocked)
        note = tr("Unlock the database to add or change its hardware key.");
    else if (hasKey)
        note = tr("Each save asks the key for a new answer: a key set up to need a touch asks for one every time "
                  "changes are saved.");
    else
        note = tr("A hardware key with HMAC-SHA1 challenge-response can protect the database together with the "
                  "password, as other apps that open it do. The key is then needed to open the database and to "
                  "save changes to it.");
    m_keyNote->setText(note);
    m_keyWarning->setVisible(keys && hasKey && unlocked);
    m_hardwareKey->requestLayout();

    // One line, only when the key derivation is off the recommended figures.
    const bool weak = data.kdfAdvice == PreferencesData::KdfAdvice::Weak;
    m_kdfCard->setVisible(unlocked && data.kdfAdvice != PreferencesData::KdfAdvice::Fine);
    m_kdf->detail()->setText(weak ? tr("Weak: each guess at the password costs an attacker little.")
                                  : tr("Heavy: some devices may lack the memory to open the database."));
    m_kdf->button()->setVisible(weak);
    m_kdf->button()->setEnabled(unlocked && !data.changingKey);
    m_kdf->requestLayout();
    relayout();
}

void DatabaseSecurityPage::retranslate()
{
    m_passwordLabel->label()->setText(tr("Password"));
    m_password->title()->setText(tr("Password"));
    m_passwordNote->setText(tr("Backups saved before a change still open with what opened the database then."));
    m_keyFileLabel->label()->setText(tr("Key File"));
    m_keyFile->title()->setText(tr("Key File"));
    m_keyLabel->label()->setText(tr("Hardware Key"));
    m_hardwareKey->title()->setText(tr("Key in Use"));
    m_keyWarning->setText(tr("Keep a second key with the same secret as a backup: without a key the database can’t "
                             "be opened."));
    m_kdf->title()->setText(tr("Key Derivation"));
    m_kdf->button()->setText(tr("Strengthen"));
    update();
}

} // namespace passwords::ui
