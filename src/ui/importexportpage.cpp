// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingspages.h"

#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/label.h"

using namespace cutefish::ui;
using cutefish::i18n::tr;

namespace passwords::ui {

ImportExportPage::ImportExportPage(SettingsContext& context)
    : SettingsPage(context, "page:import")
{
    m_importLabel = add<SectionLabel>();
    auto* importCard = add<Card>();
    m_import = importCard->addChild<DetailRow>("preferences:import");
    m_import->setSeparatorVisible(false);
    m_import->button()->onClicked = [this] { m_context.importRequested.emit(); };
    m_importNote = add<Footnote>();
    m_importNote->setName("preferences:importNote");

    m_exportLabel = add<SectionLabel>();
    auto* exportCard = add<Card>();
    m_saveCopy = exportCard->addChild<DetailRow>("preferences:saveCopy");
    m_saveCopy->setSeparatorVisible(false);
    m_saveCopy->button()->onClicked = [this] { m_context.saveCopyRequested.emit(); };
    m_exportNote = add<Footnote>();
    m_exportNote->setName("preferences:exportNote");
    m_lockedNote = add<Footnote>();
    m_lockedNote->setName("preferences:importLockedNote");
    retranslate();
}

std::string ImportExportPage::title() const
{
    return tr("Import & Export");
}

void ImportExportPage::update()
{
    const bool unlocked = m_context.data.databaseUnlocked;
    m_import->button()->setEnabled(unlocked);
    m_saveCopy->button()->setEnabled(unlocked);
    m_lockedNote->setVisible(!unlocked);
    relayout();
}

void ImportExportPage::retranslate()
{
    m_importLabel->label()->setText(tr("Import"));
    m_import->title()->setText(tr("Import Passwords"));
    m_import->detail()->setText(tr("From the CSV file another password app exported, or from another KDBX "
                                   "database. You see what will be added before anything changes."));
    m_import->button()->setText(tr("Import…"));
    m_importNote->setText(tr("Passkeys can’t travel in a CSV file: sign in to those sites with a password and add "
                             "a passkey again."));
    m_exportLabel->label()->setText(tr("Export"));
    m_saveCopy->title()->setText(tr("Save a Copy"));
    m_saveCopy->detail()->setText(tr("A KDBX copy of the database, which opens with the same password and key."));
    m_saveCopy->button()->setText(tr("Save a Copy…"));
    m_exportNote->setText(tr("Passwords doesn’t export to a plain-text file such as CSV: it would hold every password "
                             "unprotected."));
    m_lockedNote->setText(tr("Unlock the database to import into it or save a copy."));
    update();
}

} // namespace passwords::ui
