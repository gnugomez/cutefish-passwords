// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The Sync section's part of the SettingsController: the commands and
// choices kept in the preferences for the open database, and the syncs it
// starts.

#include "shell/settingscontroller.h"

#include "shell/services.h"
#include "shell/texts.h"

#include "app/commands.h"
#include "app/preferences.h"
#include "app/session.h"
#include "app/sync.h"
#include "ui/dialog_window.h"
#include "ui/dialogs.h"
#include "ui/passwordswindow.h"
#include "ui/settingswindow.h"

#include "base/i18n.h"
#include "ui/toast.h"

using cutefish::i18n::tr;

namespace passwords::shell {

void SettingsController::connectSync()
{
    app::Syncer* sync = m_sources.sync;
    if (!sync)
        return;
    ui::SettingsContext& context = m_databaseSettings->context();
    m_subscriptions.push_back(context.syncCommandEdited.connect(
        [this](ui::SyncCommand command, std::string text) { syncCommandEdited(command, text); }));
    m_subscriptions.push_back(context.syncCommandTyped.connect(
        [this](ui::SyncCommand command, std::string text) { syncCommandTyped(command, text); }));
    m_subscriptions.push_back(context.syncAutomaticToggled.connect([this](bool on) { syncAutomaticToggled(on); }));
    m_subscriptions.push_back(context.syncTimeoutChosen.connect([this](int seconds) { syncTimeoutChosen(seconds); }));
    m_subscriptions.push_back(context.syncNowRequested.connect([this] { syncNow(); }));
    m_subscriptions.push_back(context.uploadDatabaseRequested.connect([this] { uploadDatabase(); }));
    m_subscriptions.push_back(sync->changed.connect([this] {
        if (m_databaseSettings->isOpen())
            refresh();
    }));
}

void SettingsController::showSyncSettings()
{
    if (!m_sources.sync || m_services.session.state() != app::State::Unlocked)
        return;
    openDatabaseSettings();
    m_databaseSettings->setSection(ui::SettingsSection::DatabaseSync);
}

void SettingsController::syncCommandEdited(ui::SyncCommand command, const std::string& text)
{
    app::Syncer* sync = m_sources.sync;
    if (!sync || m_services.session.state() != app::State::Unlocked)
        return;
    const std::string path = m_services.session.databasePath();
    m_typed[size_t(command)].reset();
    std::optional<RejectedCommand>& rejected = m_rejected[size_t(command)];
    const app::CommandProblem problem = app::checkCommand(text);
    if (problem != app::CommandProblem::None && problem != app::CommandProblem::Empty) {
        rejected = RejectedCommand{path, text, commandProblemText(problem)};
        refresh();
        return;
    }
    rejected.reset();
    app::SyncSettings settings = sync->settings();
    (command == ui::SyncCommand::Download ? settings.downloadCommand : settings.uploadCommand) = text;
    // Without a command nothing can run on its own.
    if (settings.downloadCommand.empty() || settings.uploadCommand.empty())
        settings.automatic = false;
    m_services.preferences.setSyncSettings(path, settings);
    refresh();
}

void SettingsController::syncCommandTyped(ui::SyncCommand command, const std::string& text)
{
    if (!m_sources.sync || m_services.session.state() != app::State::Unlocked)
        return;
    m_typed[size_t(command)] = TypedCommand{m_services.session.databasePath(), text};
    refresh();
}

void SettingsController::commitTypedCommands()
{
    for (const ui::SyncCommand command : {ui::SyncCommand::Download, ui::SyncCommand::Upload}) {
        const std::optional<TypedCommand> typed = m_typed[size_t(command)];
        if (typed && typed->path == m_services.session.databasePath())
            syncCommandEdited(command, typed->text);
    }
}

bool SettingsController::commandIsReady(ui::SyncCommand command) const
{
    const std::optional<TypedCommand>& typed = m_typed[size_t(command)];
    if (typed && typed->path == m_services.session.databasePath())
        return app::checkCommand(typed->text) == app::CommandProblem::None;
    const app::SyncSettings settings = m_sources.sync->settings();
    const std::string& stored = command == ui::SyncCommand::Download ? settings.downloadCommand
                                                                     : settings.uploadCommand;
    return app::checkCommand(stored) == app::CommandProblem::None;
}

void SettingsController::syncAutomaticToggled(bool on)
{
    app::Syncer* sync = m_sources.sync;
    if (!sync || m_services.session.state() != app::State::Unlocked)
        return;
    app::SyncSettings settings = sync->settings();
    settings.automatic = on && sync->isSetUp();
    m_services.preferences.setSyncSettings(m_services.session.databasePath(), settings);
    refresh();
}

void SettingsController::syncTimeoutChosen(int seconds)
{
    app::Syncer* sync = m_sources.sync;
    if (!sync || m_services.session.state() != app::State::Unlocked)
        return;
    app::SyncSettings settings = sync->settings();
    settings.timeoutSeconds = seconds;
    m_services.preferences.setSyncSettings(m_services.session.databasePath(), settings);
}

void SettingsController::syncNow()
{
    commitTypedCommands();
    if (m_sources.sync && !m_sources.sync->syncNow())
        m_window.toast().show(tr("A sync can’t start now."));
    refresh();
}

void SettingsController::uploadDatabase()
{
    commitTypedCommands();
    if (!m_sources.sync || !m_sources.sync->canUpload())
        return;
    auto confirmation = ui::replaceRemoteCopyConfirmation(databaseDialogParent());
    confirmation->onAccepted = [this] {
        if (m_sources.sync && !m_sources.sync->uploadNow())
            m_window.toast().show(tr("The upload can’t start now."));
        refresh();
    };
    showConfirmation(std::move(confirmation));
}

ui::SyncData SettingsController::syncData() const
{
    ui::SyncData data;
    const app::Syncer* sync = m_sources.sync;
    if (!sync)
        return data;
    data.available = true;
    const app::SyncSettings settings = sync->settings();
    const std::string path = m_services.session.databasePath();
    data.downloadCommand = settings.downloadCommand;
    data.uploadCommand = settings.uploadCommand;
    for (const ui::SyncCommand command : {ui::SyncCommand::Download, ui::SyncCommand::Upload}) {
        const std::optional<RejectedCommand>& rejected = m_rejected[size_t(command)];
        if (!rejected || rejected->path != path)
            continue;
        const bool download = command == ui::SyncCommand::Download;
        (download ? data.downloadCommand : data.uploadCommand) = rejected->text;
        (download ? data.downloadProblem : data.uploadProblem) = rejected->problem;
    }
    data.automatic = settings.automatic;
    data.timeoutSeconds = settings.timeoutSeconds;
    data.canSync = commandIsReady(ui::SyncCommand::Download) && commandIsReady(ui::SyncCommand::Upload);
    data.canUpload = commandIsReady(ui::SyncCommand::Upload);
    if (const std::optional<app::SyncRecord> last = sync->lastSync())
        data.lastSynced = last->time;
    if (sync->isRunning()) {
        data.status = sync->isUploadOnly() ? ui::SyncData::Status::Uploading : ui::SyncData::Status::Syncing;
    } else if (const std::optional<app::SyncError> error = sync->lastError()) {
        data.status = ui::SyncData::Status::Failed;
        data.error = syncErrorText(*error);
        if (error->kind == app::SyncError::Kind::Command)
            data.output = error->command.output;
    } else if (data.lastSynced) {
        data.status = ui::SyncData::Status::Synced;
    }
    return data;
}

} // namespace passwords::shell
