// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/settingscontroller.h"

#include "shell/browserintegration.h"
#include "shell/keyring.h"
#include "shell/services.h"
#include "shell/texts.h"

#include "app/clipboard_guard.h"
#include "app/preferences.h"
#include "app/session.h"
#include "ui/dialog_window.h"
#include "ui/dialogs.h"
#include "ui/hardwarekeydialog.h"
#include "ui/passwordswindow.h"
#include "ui/preferencesdialog.h"
#include "vault/storage.h"

#include "base/i18n.h"
#include "ui/toast.h"

#include <algorithm>
#include <filesystem>

using cutefish::i18n::tr;

namespace passwords::shell {

ui::PreferencesData preferencesData(const app::Preferences& preferences)
{
    ui::PreferencesData data;
    data.databasePath = preferences.databasePath();
    data.lockAfterSeconds = preferences.autoLockMinutes() * 60;
    data.lockWithScreen = preferences.lockOnScreenLock();
    data.clearClipboardSeconds = preferences.clipboardClearSeconds();
    data.writeInPlace = preferences.writeInPlace();
    data.backupsEnabled = preferences.backupsEnabled();
    data.backupsToKeep = preferences.backupsToKeep();
    return data;
}

void applyPreferencesData(const ui::PreferencesData& data, app::Preferences& preferences)
{
    const int minutes = data.lockAfterSeconds <= 0 ? 0 : (data.lockAfterSeconds + 59) / 60;
    if (minutes != preferences.autoLockMinutes())
        preferences.setAutoLockMinutes(minutes);
    if (data.lockWithScreen != preferences.lockOnScreenLock())
        preferences.setLockOnScreenLock(data.lockWithScreen);
    const int seconds = std::max(0, data.clearClipboardSeconds);
    if (seconds != preferences.clipboardClearSeconds())
        preferences.setClipboardClearSeconds(seconds);
    if (data.writeInPlace != preferences.writeInPlace())
        preferences.setWriteInPlace(data.writeInPlace);
    if (data.backupsEnabled != preferences.backupsEnabled())
        preferences.setBackupsEnabled(data.backupsEnabled);
    if (data.backupsToKeep != preferences.backupsToKeep())
        preferences.setBackupsToKeep(data.backupsToKeep);
    if (data.browsersAvailable && data.browserIntegration != preferences.browserIntegration())
        preferences.setBrowserIntegration(data.browserIntegration);
    if (data.keyringAvailable && data.keyring.enabled != preferences.keyring())
        preferences.setKeyring(data.keyring.enabled);
    if (data.keyringAvailable && data.keyring.askBeforeAccess != preferences.keyringAsksBeforeAccess())
        preferences.setKeyringAsksBeforeAccess(data.keyring.askBeforeAccess);
}

// The folder lies in the database's folder or below it: whatever syncs
// the database would carry it too.
static bool isInside(const std::string& folder, const std::string& databasePath)
{
    if (folder.empty() || databasePath.empty())
        return false;
    std::error_code error;
    const std::filesystem::path base =
        std::filesystem::weakly_canonical(std::filesystem::path(databasePath).parent_path(), error);
    const std::filesystem::path inner = std::filesystem::weakly_canonical(folder, error);
    const auto [end, ignored] = std::ranges::mismatch(base, inner);
    return end == base.end();
}

SettingsController::SettingsController(ui::PasswordsWindow& window, Services& services, SettingsContext context)
    : m_window(window)
    , m_services(services)
    , m_context(std::move(context))
    , m_dialog(std::make_unique<ui::PreferencesDialog>(&window.window()))
{
    m_subscriptions.push_back(m_window.preferencesRequested.connect([this] { open(); }));
    m_subscriptions.push_back(m_dialog->changed.connect([this](ui::PreferencesData data) { changed(data); }));
    m_subscriptions.push_back(m_dialog->changeDatabaseRequested.connect([this] { changeDatabase(); }));
    m_subscriptions.push_back(m_dialog->revealBackupsRequested.connect(
        [this] { m_services.urls.revealFolder(currentData().backupDirectory); }));
    m_subscriptions.push_back(m_dialog->changeBackupFolderRequested.connect([this] { changeBackupFolder(); }));
    m_subscriptions.push_back(m_dialog->browserToggled.connect(
        [this](std::string id, bool on) { toggleBrowser(id, on); }));
    m_subscriptions.push_back(m_dialog->hardwareKeyRequested.connect([this] { chooseHardwareKey(); }));
    m_subscriptions.push_back(m_services.preferences.changed.connect([this] { refresh(); }));
    app::Session& session = m_services.session;
    // Only while shown: on the way out the browser integration may be gone.
    m_subscriptions.push_back(session.stateChanged.connect([this](app::State) {
        if (m_dialog->window())
            refresh();
    }));
    m_subscriptions.push_back(session.hardwareKeysChanged.connect([this] {
        if (m_keyDialog && m_keyDialog->isOpen())
            listKeys();
    }));
    m_subscriptions.push_back(session.credentialsChanged.connect([this](bool changed) {
        if (!m_changingTo)
            return;
        const std::optional<hardware::KeySlot> key = *m_changingTo;
        m_changingTo.reset();
        app::Session& session = m_services.session;
        if (changed) {
            m_offerBackupCleanup = true;
            m_services.preferences.setHardwareKey(session.databasePath(), session.hardwareKey());
            m_window.toast().show(key ? tr("The database is now protected with the hardware key.")
                                      : tr("The hardware key no longer protects the database."));
        } else {
            const app::UnlockError error = session.credentialFailure().value_or(app::UnlockError::HardwareKeyFailed);
            m_window.toast().show(unlockErrorText(error, true), cutefish::ui::Toast::Long);
        }
        refresh();
    }));
    m_subscriptions.push_back(session.saveStateChanged.connect([this](app::SaveState state) {
        if (state == app::SaveState::Idle)
            offerBackupCleanup();
    }));
    m_subscriptions.push_back(session.stateChanged.connect([this](app::State state) {
        if (state != app::State::Unlocked)
            m_offerBackupCleanup = false;
    }));
    if (m_context.browsers)
        m_subscriptions.push_back(m_context.browsers->changed.connect([this] { refresh(); }));
    if (m_context.keyring)
        m_subscriptions.push_back(m_context.keyring->changed.connect([this] {
            if (m_dialog->window())
                refresh();
        }));
    m_subscriptions.push_back(m_dialog->keyringAction.connect(
        [this](ui::KeyringAction action, std::string text) { keyringRequested(action, text); }));
}

void SettingsController::keyringRequested(ui::KeyringAction action, const std::string& text)
{
    Keyring* keyring = m_context.keyring;
    if (!keyring)
        return;
    switch (action) {
    case ui::KeyringAction::Import:
        if (!keyring->startImport())
            m_window.toast().show(tr("The import can’t start now."));
        break;
    case ui::KeyringAction::CancelImport:
        keyring->cancelImport();
        break;
    case ui::KeyringAction::Copy:
        m_services.clipboard.copyPlain(text);
        m_window.toast().show(tr("Copied"));
        break;
    }
    refresh();
}

ui::KeyringData keyringData(const Keyring& keyring, const app::Preferences& preferences, bool unlocked)
{
    ui::KeyringData data;
    data.enabled = preferences.keyring();
    data.askBeforeAccess = preferences.keyringAsksBeforeAccess();
    data.group = keyring.groupName();
    data.databaseUnlocked = unlocked;
    const KeyringStatus& status = keyring.status();
    switch (status.state) {
    case KeyringStatus::State::Off:
        data.status = ui::KeyringData::Status::Off;
        break;
    case KeyringStatus::State::Serving:
        data.status = ui::KeyringData::Status::Serving;
        break;
    case KeyringStatus::State::Taken:
        data.status = ui::KeyringData::Status::Taken;
        data.owner = baseName(status.provider.executable);
        break;
    case KeyringStatus::State::Failed:
        data.status = ui::KeyringData::Status::Failed;
        data.error = status.error;
        break;
    }
    data.activationFileTaken = status.activationFileTaken;
    data.importing = keyring.isImporting();
    if (const std::optional<secrets::ImportProgress>& progress = keyring.importProgress()) {
        data.importCollection = progress->collection;
        data.importItem = progress->itemIndex;
        data.importItems = progress->itemCount;
    }
    if (const std::optional<secrets::ImportReport>& report = keyring.lastImport()) {
        data.hasReport = true;
        data.report.imported = report->imported;
        data.report.updated = report->updated;
        data.report.unchanged = report->unchanged;
        data.report.failed = report->failed;
        data.report.error = report->error;
        for (const secrets::ImportFailure& failure : report->failures)
            data.report.failures.push_back({failure.collection, failure.label, failure.reason});
    }
    if (status.state == KeyringStatus::State::Taken) {
        const HandOverSteps steps = keyring.handOverSteps();
        data.handOverCommands = steps.commands;
        data.backCommands = steps.backCommands;
        data.loginLines = keyring.loginStartLines();
    }
    return data;
}

SettingsController::~SettingsController() = default;

ui::PreferencesData SettingsController::currentData() const
{
    ui::PreferencesData data = preferencesData(m_services.preferences);
    data.backupDirectory = m_services.preferences.backupDirectory().empty() || m_context.backupDirectory.empty()
                               ? m_context.backupDirectory
                               : m_services.preferences.backupDirectory();
    data.backupsBesideDatabase = isInside(data.backupDirectory, data.databasePath);
    data.canRevealBackups = !data.backupDirectory.empty() && m_services.urls.canRevealFolders();
    const app::Session& session = m_services.session;
    data.hardwareKeysAvailable = session.hardwareKeysSupported();
    data.databaseUnlocked = session.state() == app::State::Unlocked;
    if (const std::optional<hardware::KeySlot> key = session.hardwareKey())
        data.hardwareKey = hardwareKeyName(*key);
    if (m_context.keyring && m_context.keyring->isAvailable()) {
        data.keyringAvailable = true;
        data.keyring = keyringData(*m_context.keyring, m_services.preferences, data.databaseUnlocked);
    }
    BrowserIntegration* browsers = m_context.browsers;
    if (!browsers || !browsers->isAvailable())
        return data;
    data.browsersAvailable = true;
    data.browserIntegration = m_services.preferences.browserIntegration();
    data.extensionName = browser::extensionDisplayName();
    data.browserError = browsers->errorText();
    data.missingSuffixList = !browsers->hasSuffixList();
    for (const BrowserState& state : browsers->browsers()) {
        data.browsers.push_back({state.id, state.name, state.manifest == BrowserState::Manifest::Ours,
                                 state.manifest == BrowserState::Manifest::Another});
    }
    return data;
}

void SettingsController::refresh()
{
    const ui::PreferencesData data = currentData();
    if (data != m_dialog->data())
        m_dialog->setData(data);
}

void SettingsController::open()
{
    m_dialog->setData(currentData());
    m_dialog->show();
}

void SettingsController::toggleBrowser(const std::string& id, bool on)
{
    BrowserIntegration* browsers = m_context.browsers;
    if (!browsers)
        return;
    const BrowserIntegration::ManifestResult result = browsers->setManifest(id, on);
    if (result != BrowserIntegration::ManifestResult::OwnedByAnother) {
        refresh();
        return;
    }
    // Another program answers this browser now: replacing it is the user's call.
    std::string name = id;
    for (const BrowserState& state : browsers->browsers()) {
        if (state.id == id)
            name = state.name;
    }
    cutefish::ui::Window* parent = m_dialog->window() ? m_dialog->window() : &m_window.window();
    m_confirmation = ui::replaceBrowserConnectionConfirmation(parent, name);
    m_confirmation->onAccepted = [this, id] {
        if (m_context.browsers)
            m_context.browsers->setManifest(id, true, true);
        refresh();
    };
    m_confirmation->onRejected = [this] { refresh(); };
    m_confirmation->show();
    // The switch stays off until the user decides.
    refresh();
}

void SettingsController::listKeys()
{
    std::weak_ptr<char> alive = m_alive;
    m_services.session.listHardwareKeys([this, alive](std::vector<hardware::KeyInfo> keys) {
        if (alive.lock() && m_keyDialog)
            m_keyDialog->setChoices(hardwareKeyChoices(keys));
    });
}

void SettingsController::chooseHardwareKey()
{
    const bool hasKey = m_services.session.hardwareKey().has_value();
    ui::HardwareKeyDialog::Options options;
    options.title = hasKey ? tr("Change the Hardware Key") : tr("Add a Hardware Key");
    options.message = hasKey ? tr("Choose another key or slot, or take the key off. The key in use now is asked to "
                                  "confirm the change.")
                             : tr("The key will be needed, together with the password, to open the database and to "
                                  "save changes to it.");
    options.confirmText = hasKey ? tr("Use Key") : tr("Add Key");
    options.warning = tr("Set up a second key with the same secret as a backup: without a key the database can’t "
                         "be opened.");
    options.offersRemoval = hasKey;
    m_keyDialog = std::make_unique<ui::HardwareKeyDialog>(m_dialog->window() ? m_dialog->window() : &m_window.window(),
                                                          std::move(options));
    m_subscriptions.push_back(
        m_keyDialog->accepted.connect([this](hardware::KeySlot key) { confirmHardwareKey(key); }));
    m_subscriptions.push_back(m_keyDialog->removeRequested.connect([this] { confirmHardwareKey(std::nullopt); }));
    m_keyDialog->setSearching(true);
    m_keyDialog->show();
    listKeys();
}

void SettingsController::confirmHardwareKey(std::optional<hardware::KeySlot> key)
{
    cutefish::ui::Window* parent = m_dialog->window() ? m_dialog->window() : &m_window.window();
    m_confirmation = key ? ui::addHardwareKeyConfirmation(parent, hardwareKeyName(*key))
                         : ui::removeHardwareKeyConfirmation(parent);
    m_confirmation->onAccepted = [this, key] {
        if (m_services.session.changeHardwareKey(key))
            m_changingTo = key;
        else
            m_window.toast().show(tr("The hardware key can’t be changed now."), cutefish::ui::Toast::Long);
    };
    m_confirmation->show();
}

void SettingsController::offerBackupCleanup()
{
    app::Session& session = m_services.session;
    if (!m_offerBackupCleanup || session.hasUnsavedCredentials() || session.state() != app::State::Unlocked)
        return;
    m_offerBackupCleanup = false;
    const std::vector<std::string> backups = vault::existingBackups(session.databasePath(), session.backupDirectory());
    if (backups.empty())
        return;
    cutefish::ui::Window* parent = m_dialog->window() ? m_dialog->window() : &m_window.window();
    m_confirmation = ui::deleteOlderBackupsConfirmation(parent, backups.size());
    m_confirmation->onAccepted = [this, backups] {
        const std::vector<std::string> left = vault::removeBackups(backups);
        m_window.toast().show(left.empty() ? std::string(tr("The older backups are deleted."))
                                           : std::string(tr("Some older backups could not be deleted.")),
                              left.empty() ? cutefish::ui::Toast::Normal : cutefish::ui::Toast::Long);
    };
    m_confirmation->show();
}

void SettingsController::changed(const ui::PreferencesData& data)
{
    applyPreferencesData(data, m_services.preferences);
}

void SettingsController::changeBackupFolder()
{
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::BackupFolder;
    request.parent = m_dialog->window() ? m_dialog->window() : &m_window.window();
    std::weak_ptr<char> alive = m_alive;
    m_services.files.choose(request, [this, alive](std::optional<std::string> path) {
        if (!alive.lock() || !path || path->empty())
            return;
        // The default again is stored as none, so it follows the state
        // directory.
        m_services.preferences.setBackupDirectory(*path == m_context.backupDirectory ? std::string() : *path);
    });
}

void SettingsController::changeDatabase()
{
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::OpenDatabase;
    request.parent = m_dialog->window() ? m_dialog->window() : &m_window.window();
    std::weak_ptr<char> alive = m_alive;
    m_services.files.choose(request, [this, alive](std::optional<std::string> path) {
        if (!alive.lock() || !path || path->empty())
            return;
        m_services.preferences.setDatabasePath(*path);
    });
}

} // namespace passwords::shell
