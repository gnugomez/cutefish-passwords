// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The Database Settings window's part of the SettingsController: what
// changes the database itself.

#include "shell/settingscontroller.h"

#include "shell/privatefile.h"
#include "shell/services.h"
#include "shell/texts.h"

#include "app/preferences.h"
#include "app/session.h"
#include "app/wipe.h"
#include "browser/client.h"
#include "kdbx/kdbx.h"
#include "ui/changepassworddialog.h"
#include "ui/currentpassworddialog.h"
#include "ui/dialog_window.h"
#include "ui/dialogs.h"
#include "ui/hardwarekeydialog.h"
#include "ui/passwordswindow.h"
#include "ui/settingswindow.h"
#include "vault/generator.h"
#include "vault/storage.h"

#include "base/i18n.h"
#include "ui/toast.h"

#include <filesystem>

using cutefish::i18n::tr;

namespace passwords::shell {

struct SettingsController::HeldPassword
{
    ~HeldPassword()
    {
        if (text)
            app::wipe(*text);
    }

    // The password for the change starting now, wiped here: the dialogs
    // that led to it may stay around until Database Settings closes.
    std::optional<std::string> take()
    {
        std::optional<std::string> taken = text;
        if (text)
            app::wipe(*text);
        text.reset();
        return taken;
    }

    // Nullopt for a database without a password.
    std::optional<std::string> text;
};

void SettingsController::connectDatabaseSettings()
{
    ui::SettingsContext& context = m_databaseSettings->context();
    m_subscriptions.push_back(m_window.databaseSettingsRequested.connect([this] { openDatabaseSettings(); }));
    m_subscriptions.push_back(context.revealDatabaseRequested.connect(
        [this] { m_services.urls.revealFile(m_services.session.databasePath()); }));
    m_subscriptions.push_back(context.renameDatabaseRequested.connect([this](std::string name) {
        if (!m_services.session.renameDatabase(name))
            refresh();
    }));
    m_subscriptions.push_back(context.changePasswordRequested.connect([this] { changePassword(); }));
    m_subscriptions.push_back(context.strengthenKdfRequested.connect([this] { strengthenKdf(); }));
    m_subscriptions.push_back(
        context.keyFileRequested.connect([this](ui::KeyFileAction action) { keyFileRequested(action); }));
    m_subscriptions.push_back(context.hardwareKeyRequested.connect([this] { chooseHardwareKey(); }));
    m_subscriptions.push_back(context.forgetPairingRequested.connect([this](std::string name) { forgetPairing(name); }));
    m_subscriptions.push_back(context.importRequested.connect([this] {
        if (onImport)
            onImport();
    }));
    m_subscriptions.push_back(context.saveCopyRequested.connect([this] {
        if (onSaveCopy)
            onSaveCopy();
    }));
    m_subscriptions.push_back(m_databaseSettings->sectionChanged.connect([this](ui::SettingsSection section) {
        m_services.preferences.setDatabaseSettingsSection(ui::settingsSectionId(section));
    }));
    app::Session& session = m_services.session;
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
        if (state == app::State::Unlocked)
            return;
        m_offerBackupCleanup = false;
        closeDatabaseSettings();
    }));
}

cutefish::ui::Window* SettingsController::databaseDialogParent() const
{
    return m_databaseSettings->window() ? m_databaseSettings->window() : &m_window.window();
}

void SettingsController::openDatabaseSettings()
{
    if (m_services.session.state() != app::State::Unlocked)
        return;
    const bool shown = m_databaseSettings->isOpen();
    m_databaseSettings->setData(currentData());
    if (!shown) {
        m_databaseSettings->setSection(ui::settingsSectionFromId(m_services.preferences.databaseSettingsSection(),
                                                                 ui::SettingsKind::Database));
    }
    m_databaseSettings->show();
}

// What the window and its dialogs showed belongs to the unlocked database:
// none of it stays once it locks.
void SettingsController::closeDatabaseSettings()
{
    if (m_passwordDialog) {
        m_passwordDialog->setBusy(false);
        m_passwordDialog->close();
        m_passwordDialog.reset();
    }
    if (m_currentPasswordDialog) {
        m_currentPasswordDialog->close();
        m_currentPasswordDialog.reset();
    }
    if (m_keyDialog) {
        m_keyDialog->close();
        m_keyDialog.reset();
    }
    if (m_confirmation && m_databaseConfirmation)
        m_confirmation.reset();
    m_databaseConfirmation = false;
    m_databaseSettings->close();
}

void SettingsController::showConfirmation(std::unique_ptr<cutefish::ui::ConfirmDialog> confirmation)
{
    m_confirmation = std::move(confirmation);
    m_databaseConfirmation = true;
    m_confirmation->show();
}

void SettingsController::forgetPairing(const std::string& name)
{
    auto confirmation = ui::forgetPairingConfirmation(databaseDialogParent(), name);
    confirmation->onAccepted = [this, name] {
        app::Session& session = m_services.session;
        if (!(session.state() == app::State::Unlocked))
            return;
        const bool removed = session.setCustomData(browser::associationKey(name), std::nullopt);
        session.setCustomData(browser::associationCreatedKey(name), std::nullopt);
        if (!removed)
            m_window.toast().show(tr("The pairing can’t be removed now."), cutefish::ui::Toast::Long);
        refresh();
    };
    showConfirmation(std::move(confirmation));
}

void SettingsController::listKeys()
{
    std::weak_ptr<char> alive = m_alive;
    m_services.session.listHardwareKeys([this, alive](std::vector<hardware::KeyInfo> keys) {
        if (alive.lock() && m_keyDialog)
            m_keyDialog->setChoices(hardwareKeyChoices(keys));
    });
}

ui::CurrentPasswordDialog* SettingsController::currentPasswordDialog() const
{
    return m_currentPasswordDialog && m_currentPasswordDialog->isOpen() ? m_currentPasswordDialog.get() : nullptr;
}

void SettingsController::withCurrentPassword(std::string title, std::string message, std::string confirmText,
                                             std::function<void(std::shared_ptr<HeldPassword>)> then)
{
    app::Session& session = m_services.session;
    auto held = std::make_shared<HeldPassword>();
    // A key file or hardware key alone is nothing the user could type.
    if (!session.hasPassword()) {
        then(std::move(held));
        return;
    }
    if (m_currentPasswordDialog)
        m_currentPasswordDialog->close();
    m_currentPasswordDialog = std::make_unique<ui::CurrentPasswordDialog>(
        databaseDialogParent(), ui::CurrentPasswordDialog::Options{std::move(title), std::move(message),
                                                                   std::move(confirmText)});
    ui::CurrentPasswordDialog* dialog = m_currentPasswordDialog.get();
    m_subscriptions.push_back(dialog->accepted.connect([this, dialog, held, then](std::string password) {
        app::Session& session = m_services.session;
        if (session.state() != app::State::Unlocked)
            return;
        if (!session.checkPassword(password)) {
            app::wipe(password);
            dialog->showProblem(tr("This is not the password the database opens with now."));
            return;
        }
        held->text = std::move(password);
        dialog->close();
        then(held);
    }));
    dialog->show();
}

void SettingsController::chooseHardwareKey()
{
    app::Session& session = m_services.session;
    if (session.state() != app::State::Unlocked || session.isChangingKey())
        return;
    const bool hasKey = session.hardwareKey().has_value();
    withCurrentPassword(hasKey ? tr("Change the Hardware Key") : tr("Add a Hardware Key"),
                        tr("Type the password the database opens with now to change what protects it."),
                        tr("Continue"),
                        [this](std::shared_ptr<HeldPassword> current) { showHardwareKeyDialog(std::move(current)); });
}

void SettingsController::showHardwareKeyDialog(std::shared_ptr<HeldPassword> current)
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
    m_keyDialog = std::make_unique<ui::HardwareKeyDialog>(databaseDialogParent(), std::move(options));
    m_subscriptions.push_back(
        m_keyDialog->accepted.connect([this, current](hardware::KeySlot key) { confirmHardwareKey(key, current); }));
    m_subscriptions.push_back(
        m_keyDialog->removeRequested.connect([this, current] { confirmHardwareKey(std::nullopt, current); }));
    m_keyDialog->setSearching(true);
    m_keyDialog->show();
    listKeys();
}

void SettingsController::confirmHardwareKey(std::optional<hardware::KeySlot> key,
                                            std::shared_ptr<HeldPassword> current)
{
    cutefish::ui::Window* parent = databaseDialogParent();
    auto confirmation = key ? ui::addHardwareKeyConfirmation(parent, hardwareKeyName(*key))
                            : ui::removeHardwareKeyConfirmation(parent);
    confirmation->onAccepted = [this, key, current] {
        // Kept, not taken: the key dialog stays open for another choice.
        if (m_services.session.changeHardwareKey(key, current->text.value_or(std::string())))
            m_changingTo = key;
        else
            m_window.toast().show(tr("The hardware key can’t be changed now."), cutefish::ui::Toast::Long);
        refresh();
    };
    showConfirmation(std::move(confirmation));
}

bool SettingsController::changeKey(app::KeyChange change, std::function<void(const app::KeyChangeResult&)> done)
{
    std::weak_ptr<char> alive = m_alive;
    const bool started = m_services.session.changeKey(
        std::move(change), [this, alive, done = std::move(done)](const app::KeyChangeResult& result) {
            if (!alive.lock())
                return;
            if (result.saved)
                m_offerBackupCleanup = true;
            done(result);
            refresh();
            offerBackupCleanup();
        });
    refresh();
    return started;
}

void SettingsController::changePassword()
{
    app::Session& session = m_services.session;
    if (session.state() != app::State::Unlocked || session.isChangingKey())
        return;
    ui::ChangePasswordDialog::Options options;
    options.asksCurrent = session.hasPassword();
    options.allowsEmpty = session.hasKeyFile() || session.hardwareKey().has_value();
    m_passwordDialog = std::make_unique<ui::ChangePasswordDialog>(databaseDialogParent(), options);
    m_passwordDialog->strengthOf = [](const std::string& password) { return int(vault::estimateStrength(password)); };
    m_subscriptions.push_back(
        m_passwordDialog->accepted.connect([this](std::string current, std::string password) {
            app::Session& session = m_services.session;
            ui::ChangePasswordDialog* dialog = m_passwordDialog.get();
            if (session.hasPassword() && !session.checkPassword(current)) {
                dialog->showProblem(tr("This is not the password the database opens with now."), true);
                return;
            }
            const bool keyFile = session.hasKeyFile();
            if (password.empty() && keyFile && !session.hasPassword()) {
                // No password before and none after: nothing to change.
                dialog->close();
                return;
            }
            app::KeyChange change;
            if (session.hasPassword())
                change.currentPassword = std::move(current);
            change.replacesPassword = true;
            // As the unlock form takes it: an empty password beside a key
            // file is none.
            if (!password.empty() || !keyFile)
                change.password = std::move(password);
            dialog->setBusy(true);
            const bool started = changeKey(std::move(change), [this](const app::KeyChangeResult& result) {
                ui::ChangePasswordDialog* dialog = m_passwordDialog.get();
                if (dialog)
                    dialog->setBusy(false);
                if (result.saved) {
                    if (dialog)
                        dialog->close();
                    m_window.toast().show(tr("The password is changed."));
                } else if (dialog && dialog->isOpen()) {
                    dialog->showProblem(keyChangeFailureText(result));
                } else {
                    m_window.toast().show(keyChangeFailureText(result), cutefish::ui::Toast::Long);
                }
            });
            if (!started) {
                dialog->setBusy(false);
                dialog->showProblem(tr("The password can’t be changed now."));
            }
        }));
    m_passwordDialog->show();
}

// What opens the database stays; only the key derivation's parameters
// change, to those a new database gets.
void SettingsController::strengthenKdf()
{
    app::Session& session = m_services.session;
    if (session.state() != app::State::Unlocked || session.isChangingKey())
        return;
    withCurrentPassword(tr("Strengthen Key Derivation"),
                        tr("Type the password the database opens with now to derive its key with stronger "
                           "settings."),
                        tr("Strengthen"), [this](std::shared_ptr<HeldPassword> current) {
                            app::KeyChange change;
                            change.currentPassword = current->take();
                            change.replacesKdf = true;
                            const bool started = changeKey(std::move(change), [this](const app::KeyChangeResult& result) {
                                m_window.toast().show(result.saved
                                                          ? std::string(tr("The key derivation is strengthened."))
                                                          : keyChangeFailureText(result),
                                                      result.saved ? cutefish::ui::Toast::Normal
                                                                   : cutefish::ui::Toast::Long);
                            });
                            if (!started)
                                m_window.toast().show(tr("The key derivation can’t be changed now."),
                                                      cutefish::ui::Toast::Long);
                        });
}

void SettingsController::keyFileRequested(ui::KeyFileAction action)
{
    app::Session& session = m_services.session;
    if (session.state() != app::State::Unlocked || session.isChangingKey())
        return;
    const char* title = action == ui::KeyFileAction::Remove ? tr("Remove the Key File")
                        : session.hasKeyFile()             ? tr("Change the Key File")
                                                            : tr("Add a Key File");
    withCurrentPassword(title, tr("Type the password the database opens with now to change what protects it."),
                        tr("Continue"), [this, action](std::shared_ptr<HeldPassword> current) {
                            keyFileChosen(action, std::move(current));
                        });
}

void SettingsController::keyFileChosen(ui::KeyFileAction action, std::shared_ptr<HeldPassword> current)
{
    app::Session& session = m_services.session;
    std::weak_ptr<char> alive = m_alive;
    switch (action) {
    case ui::KeyFileAction::Choose: {
        FileDialogs::Request request;
        request.purpose = FileDialogs::Purpose::KeyFile;
        request.parent = databaseDialogParent();
        m_services.files.choose(request, [this, alive, current](std::optional<std::string> path) {
            if (alive.lock() && path && !path->empty())
                confirmKeyFile(*path, false, current);
        });
        break;
    }
    case ui::KeyFileAction::Create: {
        FileDialogs::Request request;
        request.purpose = FileDialogs::Purpose::CreateKeyFile;
        request.parent = databaseDialogParent();
        request.suggestedName = std::filesystem::path(session.databasePath()).stem().string() + ".keyx";
        m_services.files.choose(request, [this, alive, current](std::optional<std::string> path) {
            if (!alive.lock() || !path || path->empty())
                return;
            // Another database may open with the file that is there.
            std::error_code error;
            if (std::filesystem::exists(*path, error) || error) {
                m_window.toast().show(tr("A file with that name is already there. Choose a new name for the key "
                                         "file."),
                                      cutefish::ui::Toast::Long);
                return;
            }
            std::string contents = kdbx::createKeyFile();
            const bool written = writePrivateFile(*path, contents);
            std::fill(contents.begin(), contents.end(), '\0');
            if (!written) {
                m_window.toast().show(tr("The key file can’t be written there."), cutefish::ui::Toast::Long);
                return;
            }
            confirmKeyFile(*path, true, current);
        });
        break;
    }
    case ui::KeyFileAction::Remove: {
        auto confirmation = ui::removeKeyFileConfirmation(databaseDialogParent());
        confirmation->onAccepted = [this, current] {
            app::KeyChange change;
            change.currentPassword = current->take();
            change.replacesKeyFile = true;
            const bool started = changeKey(std::move(change), [this](const app::KeyChangeResult& result) {
                if (!result.saved) {
                    m_window.toast().show(keyChangeFailureText(result), cutefish::ui::Toast::Long);
                    return;
                }
                m_services.preferences.setKeyFilePath(m_services.session.databasePath(), std::string());
                m_window.toast().show(tr("The database no longer needs the key file."));
            });
            if (!started)
                m_window.toast().show(tr("The key file can’t be changed now."), cutefish::ui::Toast::Long);
        };
        showConfirmation(std::move(confirmation));
        break;
    }
    }
}

void SettingsController::confirmKeyFile(const std::string& path, bool created,
                                        std::shared_ptr<HeldPassword> current)
{
    const auto discard = [path, created] {
        if (!created)
            return;
        std::error_code error;
        std::filesystem::remove(path, error);
    };
    auto confirmation = ui::addKeyFileConfirmation(databaseDialogParent(),
                                                   std::filesystem::path(path).filename().string(),
                                                   m_services.session.hasKeyFile());
    confirmation->onRejected = discard;
    confirmation->onAccepted = [this, path, created, discard, current] {
        app::KeyChange change;
        change.currentPassword = current->take();
        change.replacesKeyFile = true;
        change.keyFilePath = path;
        const auto finished = [this, path, created, discard](const app::KeyChangeResult& result) {
            if (!result.saved) {
                // The file on disk may need the new key file now: it is
                // deleted only once known to open without it.
                if (result.previousKeyHolds || !created) {
                    discard();
                    m_window.toast().show(keyChangeFailureText(result), cutefish::ui::Toast::Long);
                } else {
                    m_window.toast().show(keptKeyFileText(result, path), cutefish::ui::Toast::Long);
                }
                return;
            }
            m_services.preferences.setKeyFilePath(m_services.session.databasePath(), path);
            m_window.toast().show(tr("The database now opens with the key file."));
        };
        const bool started = changeKey(std::move(change), finished);
        if (!started) {
            discard();
            m_window.toast().show(tr("The key file can’t be changed now."), cutefish::ui::Toast::Long);
        }
    };
    showConfirmation(std::move(confirmation));
}

void SettingsController::offerBackupCleanup()
{
    app::Session& session = m_services.session;
    if (!m_offerBackupCleanup || session.hasUnsavedCredentials() || session.state() != app::State::Unlocked ||
        session.saveState() != app::SaveState::Idle)
        return;
    m_offerBackupCleanup = false;
    const std::vector<std::string> backups = vault::existingBackups(session.databasePath(), session.backupDirectory());
    if (backups.empty())
        return;
    auto confirmation = ui::deleteOlderBackupsConfirmation(databaseDialogParent(), backups.size());
    confirmation->onAccepted = [this, backups] {
        const std::vector<std::string> left = vault::removeBackups(backups);
        m_window.toast().show(left.empty() ? std::string(tr("The older backups are deleted."))
                                           : std::string(tr("Some older backups could not be deleted.")),
                              left.empty() ? cutefish::ui::Toast::Normal : cutefish::ui::Toast::Long);
    };
    showConfirmation(std::move(confirmation));
}

} // namespace passwords::shell
