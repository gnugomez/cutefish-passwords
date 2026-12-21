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

FilesPage::FilesPage(SettingsContext& context)
    : SettingsPage(context, "page:files")
{
    m_savingLabel = add<SectionLabel>();
    auto* savingCard = add<Card>();
    savingCard->setName("preferences:files");
    m_saveMethodRow = savingCard->addChild<SettingRow>(std::string());
    m_saveMethodRow->setSeparatorVisible(false);
    m_saveMethod = m_saveMethodRow->setControl<RowComboBox>();
    m_saveMethod->setName("preferences:saveMethod");
    m_saveMethod->onActivated = [this](int index) {
        data().writeInPlace = index == 1;
        m_context.commit();
    };
    m_filesNote = add<Footnote>();
    m_filesNote->setName("preferences:filesNote");

    m_backupsLabel = add<SectionLabel>();
    m_backupsCard = add<Card>();
    m_keepBackupsRow = m_backupsCard->addChild<SettingRow>(std::string());
    m_keepBackups = m_keepBackupsRow->setControl<Switch>();
    m_keepBackups->setName("preferences:keepBackups");
    m_keepBackups->onToggled = [this](bool on) {
        data().backupsEnabled = on;
        update();
        m_context.commit();
    };
    m_backupCountRow = m_backupsCard->addChild<SettingRow>(std::string());
    m_backupCount = m_backupCountRow->setControl<RowComboBox>();
    m_backupCount->setName("preferences:backupCount");
    m_backupCount->onActivated = [this](int index) {
        data().backupsToKeep = backupCountChoices()[size_t(index)];
        m_context.commit();
    };
    m_backups = m_backupsCard->addChild<DetailRow>("preferences:changeBackupFolder");
    m_backups->setName("preferences:backupRow");
    m_backups->detail()->setName("preferences:backups");
    m_backups->setDetailIsPath(true);
    m_backups->setSeparatorVisible(false);
    m_backups->button()->onClicked = [this] { m_context.changeBackupFolderRequested.emit(); };
    m_noBackups = add<Footnote>();
    m_noBackups->setName("preferences:noBackups");
    m_backupWarning = add<Footnote>();
    m_backupWarning->setName("preferences:backupWarning");
    m_backupWarning->setProblem(true);
    m_revealBackups = add<LinkLabel>();
    m_revealBackups->setName("preferences:revealBackups");
    m_revealBackups->onClicked = [this] { m_context.revealBackupsRequested.emit(); };

    m_syncLabel = add<SectionLabel>();
    auto* syncCard = add<Card>();
    syncCard->setName("preferences:syncCard");
    m_reload = syncCard->addChild<DetailRow>("preferences:syncReload");
    m_conflicts = syncCard->addChild<DetailRow>("preferences:syncConflicts");
    m_unmerged = syncCard->addChild<DetailRow>("preferences:syncUnmerged");
    m_unmerged->setSeparatorVisible(false);
    for (DetailRow* row : {m_reload, m_conflicts, m_unmerged})
        row->button()->setVisible(false);
    retranslate();
}

std::string FilesPage::title() const
{
    return tr("Files");
}

void FilesPage::update()
{
    const PreferencesData& data = m_context.data;
    m_saveMethod->setCurrentIndex(data.writeInPlace ? 1 : 0);
    m_filesNote->setText(data.writeInPlace
                             ? std::string(tr("Writing directly suits folders that don’t let a new file replace the "
                                              "old one; a copy is taken first and put back if the write fails."))
                             : std::string(tr("A new file is written and checked before it takes the old one’s "
                                              "place. Where the folder doesn’t allow that, the file is written "
                                              "directly.")));
    const bool canBackUp = !data.backupDirectory.empty();
    const bool backups = canBackUp && data.backupsEnabled;
    m_backupsCard->setVisible(canBackUp);
    m_noBackups->setVisible(!canBackUp);
    m_keepBackups->setChecked(data.backupsEnabled);
    m_keepBackupsRow->setSeparatorVisible(backups);
    m_backupCount->setCurrentIndex(int(choiceIndex(backupCountChoices(), data.backupsToKeep)));
    m_backupCountRow->setVisible(backups);
    m_backups->setVisible(backups);
    m_backups->detail()->setText(data.backupDirectory);
    m_backupWarning->setVisible(backups && data.backupsBesideDatabase);
    m_revealBackups->setVisible(backups && data.canRevealBackups);
    m_backups->requestLayout();
    m_backupsCard->requestLayout();
    relayout();
}

void FilesPage::retranslate()
{
    m_savingLabel->label()->setText(tr("Saving"));
    m_saveMethodRow->label()->setText(tr("Method"));
    m_saveMethod->setItems(std::vector<std::string>{tr("Replace the File Safely"), tr("Write Directly to the File")});
    m_backupsLabel->label()->setText(tr("Backups"));
    m_keepBackupsRow->label()->setText(tr("Keep Backups"));
    m_backupCountRow->label()->setText(tr("Backups to Keep"));
    {
        std::vector<std::string> counts;
        for (const int count : backupCountChoices())
            counts.push_back(std::to_string(count));
        m_backupCount->setItems(counts);
    }
    m_backups->title()->setText(tr("Backup Folder"));
    m_backups->button()->setText(tr("Change…"));
    m_noBackups->setText(tr("No backup folder is known, so no previous versions are kept."));
    m_backupWarning->setText(tr("This backup folder is inside the database’s folder: if that folder is synced, the "
                                "backups go to every device too."));
    m_revealBackups->setText(tr("Show Backups in Files"));
    m_syncLabel->label()->setText(tr("Synced Folders"));
    m_reload->title()->setText(tr("Changes from Other Devices"));
    m_reload->detail()->setText(tr("When the file changes on disk, Passwords reads it again and merges what changed "
                                   "with what you have. Nothing made on either side is lost."));
    m_conflicts->title()->setText(tr("Conflict Copies"));
    m_conflicts->detail()->setText(tr("When a sync service leaves a second copy beside the database, Passwords offers "
                                      "to merge it, then moves the copy to the backup folder."));
    m_unmerged->title()->setText(tr("Saving Every Change"));
    m_unmerged->detail()->setText(tr("Each change is saved at once. A change the file can’t take goes to a copy "
                                     "beside it, to be merged the next time the database opens."));
    update();
}

} // namespace passwords::ui
