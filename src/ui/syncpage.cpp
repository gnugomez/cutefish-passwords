// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/settingspages.h"

#include "ui/formrows.h"
#include "ui/style.h"
#include "ui/widgets.h"

#include "base/i18n.h"
#include "ui/button.h"
#include "ui/label.h"
#include "ui/row_combo_box.h"
#include "ui/switch.h"
#include "ui/text_field.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::ui {

static constexpr const char* kDownloadExample = "transfer-tool copy remote:Passwords.kdbx {file}";
static constexpr const char* kUploadExample = "transfer-tool copy {file} remote:Passwords.kdbx";
// Between the failure's sentence and the lines the command wrote.
static constexpr double kOutputSpacing = 6;

static std::string trimmed(const std::string& text)
{
    const size_t first = text.find_first_not_of(" \t");
    if (first == std::string::npos)
        return {};
    const size_t last = text.find_last_not_of(" \t");
    return text.substr(first, last - first + 1);
}

// Why the last sync failed, and under it the last lines its command wrote,
// in full and in the fixed-width family.
class SyncPage::FailureRow : public CardRow
{
public:
    FailureRow()
    {
        setName("preferences:syncFailure");
        setLayoutHints(fillingWidth());
        error = addChild<Label>();
        error->setName("preferences:syncError");
        error->setWrap(true);
        output = addChild<Label>();
        output->setName("preferences:syncOutput");
        output->setWrap(true);
        output->setWrapAnywhere(true);
        output->setFontFamily(monospaceFamily());
        output->setFontSize(std::max(1.0, Theme::current().fontSize() - 1));
    }

    Label* error;
    Label* output;

    SizeF sizeHint() const override { return {0, heightForWidth(400)}; }

    double heightForWidth(double width) const override
    {
        const double inner = std::max(1.0, width - 2 * metrics::cardHorizontalPadding);
        double height = 2 * metrics::cardVerticalPadding + std::ceil(error->heightForWidth(inner));
        if (!output->text().empty())
            height += kOutputSpacing + std::ceil(output->heightForWidth(inner));
        return snapUp(std::max(metrics::rowHeight, height), scaleOf(this));
    }

protected:
    void layout() override
    {
        const double inner = std::max(0.0, geometry().width - 2 * metrics::cardHorizontalPadding);
        const double errorHeight = std::ceil(error->heightForWidth(inner));
        error->setColor(ColorId::Text);
        error->setGeometry({metrics::cardHorizontalPadding, metrics::cardVerticalPadding, inner, errorHeight});
        output->setColor(ColorId::DisabledText);
        if (output->text().empty()) {
            output->setGeometry({});
            return;
        }
        output->setGeometry({metrics::cardHorizontalPadding, metrics::cardVerticalPadding + errorHeight + kOutputSpacing,
                             inner, std::ceil(output->heightForWidth(inner))});
    }
};

SyncPage::SyncPage(SettingsContext& context)
    : SettingsPage(context, "page:database-sync")
{
    m_intro = add<PageIntro>("preferences:syncIntro", "settings-sync", PasswordsColor::SettingsSync);

    m_statusLabel = add<SectionLabel>();
    auto* statusCard = add<Card>();
    m_status = statusCard->addChild<StatusRow>("preferences:syncStatus");
    m_failure = statusCard->addChild<FailureRow>();
    m_syncNow = statusCard->addChild<DetailRow>("preferences:syncNow");
    m_syncNow->setSeparatorVisible(false);
    m_syncNow->button()->onClicked = [this] { m_context.syncNowRequested.emit(); };

    m_commandsLabel = add<SectionLabel>();
    m_commandsCard = add<FormCard>();
    m_download = m_commandsCard->addChild<TextFormRow>(std::string());
    m_download->field()->setName("preferences:downloadCommand");
    m_download->field()->setFontFamily(monospaceFamily());
    m_download->field()->onEditingFinished = [this] { commandEdited(SyncCommand::Download); };
    m_download->field()->onTextEdited = [this] { commandTyped(SyncCommand::Download); };
    m_upload = m_commandsCard->addChild<TextFormRow>(std::string());
    m_upload->setSeparatorVisible(false);
    m_upload->field()->setName("preferences:uploadCommand");
    m_upload->field()->setFontFamily(monospaceFamily());
    m_upload->field()->onEditingFinished = [this] { commandEdited(SyncCommand::Upload); };
    m_upload->field()->onTextEdited = [this] { commandTyped(SyncCommand::Upload); };
    m_problem = add<Footnote>();
    m_problem->setName("preferences:commandProblem");
    m_problem->setProblem(true);
    m_commandsNote = add<Footnote>();
    m_commandsNote->setName("preferences:commandsNote");

    auto* card = add<Card>();
    m_automaticRow = card->addChild<SettingRow>(std::string());
    m_automaticRow->setName("preferences:syncAutomaticRow");
    m_automatic = m_automaticRow->setControl<Switch>();
    m_automatic->setName("preferences:syncAutomatic");
    m_automatic->onToggled = [this](bool on) { m_context.syncAutomaticToggled.emit(on); };
    m_timeoutRow = card->addChild<SettingRow>(std::string());
    m_timeoutRow->setName("preferences:syncTimeoutRow");
    m_timeoutRow->setSeparatorVisible(false);
    m_timeout = m_timeoutRow->setControl<RowComboBox>();
    m_timeout->setName("preferences:syncTimeout");
    m_timeout->onActivated = [this](int index) {
        m_context.syncTimeoutChosen.emit(syncTimeoutChoices()[size_t(index)]);
    };

    m_firstLabel = add<SectionLabel>();
    auto* firstCard = add<Card>();
    m_uploadDatabase = firstCard->addChild<DetailRow>("preferences:uploadDatabase");
    m_uploadDatabase->setSeparatorVisible(false);
    m_uploadDatabase->button()->onClicked = [this] { m_context.uploadDatabaseRequested.emit(); };
    retranslate();
}

std::string SyncPage::title() const
{
    return tr("Sync");
}

void SyncPage::commandEdited(SyncCommand command)
{
    const SyncData& sync = m_context.data.sync;
    TextFormRow* row = command == SyncCommand::Download ? m_download : m_upload;
    const std::string& shown = command == SyncCommand::Download ? sync.downloadCommand : sync.uploadCommand;
    const std::string text = trimmed(row->field()->text());
    if (text != shown)
        m_context.syncCommandEdited.emit(command, text);
}

void SyncPage::commandTyped(SyncCommand command)
{
    TextFormRow* row = command == SyncCommand::Download ? m_download : m_upload;
    m_context.syncCommandTyped.emit(command, trimmed(row->field()->text()));
}

void SyncPage::update()
{
    const SyncData& sync = m_context.data.sync;
    m_automatic->setChecked(sync.automatic);
    m_timeout->setCurrentIndex(int(choiceIndex(syncTimeoutChoices(), sync.timeoutSeconds)));

    for (const auto& [row, text, problem] : {std::tuple{m_download, &sync.downloadCommand, &sync.downloadProblem},
                                             std::tuple{m_upload, &sync.uploadCommand, &sync.uploadProblem}}) {
        if (!row->field()->hasFocus() && row->field()->text() != *text)
            row->field()->setText(*text);
        row->setProblem(!problem->empty());
    }
    std::string problem = sync.downloadProblem;
    if (!sync.uploadProblem.empty())
        problem += (problem.empty() ? "" : " ") + sync.uploadProblem;
    m_problem->setText(problem);
    m_problem->setVisible(!problem.empty());

    const bool running = sync.status == SyncData::Status::Syncing || sync.status == SyncData::Status::Uploading;
    switch (sync.status) {
    case SyncData::Status::Never:
        m_status->setState(StatusState::Off, tr("Never"));
        break;
    case SyncData::Status::Synced:
        m_status->setState(StatusState::On, sync.lastSynced ? savedDateText(*sync.lastSynced) : std::string());
        break;
    case SyncData::Status::Syncing:
        m_status->setState(StatusState::Waiting, tr("Syncing…"));
        break;
    case SyncData::Status::Uploading:
        m_status->setState(StatusState::Waiting, tr("Uploading…"));
        break;
    case SyncData::Status::Failed:
        m_status->setState(StatusState::Problem, tr("Failed"));
        break;
    }
    const bool failed = sync.status == SyncData::Status::Failed;
    m_failure->setVisible(failed);
    std::string error = sync.error;
    if (failed && sync.lastSynced)
        error += (error.empty() ? "" : " ")
                 + format(tr("The last sync that got through was on {date}."),
                          {{"date", savedDateText(*sync.lastSynced)}});
    m_failure->error->setText(error);
    m_failure->output->setText(failed ? sync.output : std::string());
    m_failure->requestLayout();

    std::string reason;
    if (!sync.canSync)
        reason = tr("Enter both commands to sync.");
    else if (running)
        reason = tr("A sync is running. Locking the database stops it.");
    else
        reason = tr("Download the other copy and merge it in, then upload the result if this computer has "
                    "changes the other copy lacks.");
    m_syncNow->detail()->setText(reason);
    m_syncNow->button()->setEnabled(sync.canSync && !running);
    m_syncNow->requestLayout();

    m_uploadDatabase->detail()->setText(
        sync.canUpload ? tr("For the first sync, when there is no other copy yet. Replaces the other copy if there "
                            "is one.")
                       : tr("Enter the upload command first."));
    m_uploadDatabase->button()->setEnabled(sync.canUpload && !running);
    m_uploadDatabase->requestLayout();
    m_commandsCard->requestLayout();
    relayout();
}

void SyncPage::retranslate()
{
    m_intro->title()->setText(tr("Sync"));
    m_intro->text()->setText(tr("The database stays a file on this computer. A sync downloads its other copy with "
                                "your download command, merges it into this one, and uploads the result with your "
                                "upload command. Nothing is uploaded when the download fails."));
    m_automaticRow->label()->setText(tr("Sync Automatically"));
    m_automaticRow->setDetail(tr("After unlocking, and a few seconds after changes are saved."));
    m_timeoutRow->label()->setText(tr("Time Limit"));
    m_timeoutRow->setDetail(tr("How long each command may run before it is stopped."));
    std::vector<std::string> timeouts;
    for (const int seconds : syncTimeoutChoices())
        timeouts.push_back(durationText(seconds));
    m_timeout->setItems(timeouts);
    m_commandsLabel->label()->setText(tr("Commands"));
    m_download->label()->setText(tr("Download"));
    m_download->field()->setPlaceholder(kDownloadExample);
    m_upload->label()->setText(tr("Upload"));
    m_upload->field()->setPlaceholder(kUploadExample);
    m_commandsNote->setText(tr("{file} stands for a file on this computer: the download command writes the other "
                               "copy to it, and the upload command reads this database from it. Each command runs "
                               "as a program, without a shell: quote words that hold spaces. The commands are kept "
                               "in this computer’s settings, never in the database."));
    m_statusLabel->label()->setText(tr("Status"));
    m_status->label()->setText(tr("Last Sync"));
    m_syncNow->title()->setText(tr("Sync Now"));
    m_syncNow->button()->setText(tr("Sync"));
    m_firstLabel->label()->setText(tr("First Sync"));
    m_uploadDatabase->title()->setText(tr("Upload This Database"));
    m_uploadDatabase->button()->setText(tr("Upload…"));
    update();
}

} // namespace passwords::ui
