// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/windowcontroller.h"

#include "shell/services.h"
#include "shell/texts.h"

#include "app/preferences.h"
#include "ui/hardwarekeydialog.h"
#include "ui/newdatabasedialog.h"
#include "ui/passwordswindow.h"
#include "ui/unlockview.h"
#include "ui/welcomeview.h"
#include "vault/generator.h"

#include "base/i18n.h"
#include "ui/text_field.h"
#include "ui/toast.h"

#include <filesystem>
#include <utility>

using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::shell {

using Content = ui::PasswordsWindow::Content;

static constexpr std::string_view kExtension = ".kdbx";

WindowController::WindowController(ui::PasswordsWindow& window, Services& services)
    : m_window(window)
    , m_services(services)
{
    app::Session& session = m_services.session;
    m_subscriptions.push_back(session.stateChanged.connect([this](app::State state) { stateChanged(state); }));
    m_subscriptions.push_back(session.unlockFailed.connect([this](app::UnlockError error) {
        m_unlockKeyFile.reset();
        // Unlocking with the kept key, from here or for a browser or app.
        if (std::exchange(m_quickAttempt, false) || m_window.unlockView().isQuickUnlockShown()) {
            quickUnlockFailed(error);
            return;
        }
        ui::UnlockView& view = m_window.unlockView();
        view.setBusy(false);
        // A key file or hardware key may be what is missing or wrong.
        view.showMoreOptions();
        const bool supported = m_services.session.hardwareKeysSupported();
        const std::string text = unlockErrorText(error, m_unlockWithHardwareKey);
        const std::string hint = unlockErrorHint(error, m_unlockWithHardwareKey, supported);
        // Waiting for the key, or a touch that did not come, keeps the
        // password: nothing about it was wrong.
        m_awaitingKey = error == app::UnlockError::HardwareKeyMissing;
        if (m_awaitingKey || error == app::UnlockError::HardwareKeyNotTouched
            || error == app::UnlockError::HardwareKeyCancelled)
            view.showNotice(text, hint);
        else
            view.showError(text, hint);
    }));
    m_subscriptions.push_back(session.touchChanged.connect([this](bool waiting) {
        if (m_services.session.state() == app::State::Unlocking)
            m_window.unlockView().setWaitingForTouch(waiting);
    }));
    m_subscriptions.push_back(session.hardwareKeysChanged.connect([this] { hardwareKeysChanged(); }));
    m_subscriptions.push_back(
        session.keyWaitChanged.connect([this](app::KeyWait wait) { keyWaitChanged(wait); }));
    m_subscriptions.push_back(session.createFailed.connect([this](const app::CreateFailure& failure) {
        m_creating.clear();
        m_window.toast().show(createFailureText(failure), cutefish::ui::Toast::Long);
    }));
    m_subscriptions.push_back(
        session.saveStateChanged.connect([this](app::SaveState state) { saveStateChanged(state); }));
    m_subscriptions.push_back(session.quickUnlockChanged.connect([this] {
        ui::UnlockView& view = m_window.unlockView();
        if (view.isQuickUnlockShown() && !m_services.session.canQuickUnlock() && !m_quickAttempt)
            view.setQuickUnlock(false);
    }));
    m_subscriptions.push_back(session.quickUnlockFinished.connect(
        [this](app::QuickUnlockResult result) { quickUnlockFinished(result); }));
    m_subscriptions.push_back(session.keptKeyOutdated.connect([this] {
        m_quickAttempt = false;
        ui::UnlockView& view = m_window.unlockView();
        view.showPasswordForm();
        view.showError(tr("The password or key file was changed."), tr("Enter the database’s new one to unlock."));
    }));
    m_subscriptions.push_back(session.keyChangedElsewhere.connect([this] {
        m_window.unlockView().showError(
            tr("The database’s password or key file was changed on another device. Unlock it with the new one."));
    }));
    m_subscriptions.push_back(session.replacementRefused.connect([this] {
        m_window.toast().show(tr("This folder doesn’t let a new file replace the database, so changes are written "
                                 "directly to the file. A copy is taken before each save."),
                              cutefish::ui::Toast::Long);
    }));
    m_subscriptions.push_back(session.heavierCopyRefused.connect([this] {
        m_window.toast().show(tr("The database file was changed elsewhere with much stronger key settings. Lock the "
                                 "database and unlock it to read the changes."),
                              cutefish::ui::Toast::Long, tr("Lock"), [this] { m_services.session.lock(); });
    }));
    m_subscriptions.push_back(session.conflictCopySaved.connect([this](const std::string& path) {
        m_window.toast().show(format(tr("Some changes couldn’t be written into the database. They were saved to "
                                        "“{path}” for you to open and copy over."),
                                     {{"path", path}}),
                              cutefish::ui::Toast::Long);
    }));

    m_subscriptions.push_back(m_window.welcomeView().openRequested.connect([this] { openDatabase(); }));
    m_subscriptions.push_back(m_window.welcomeView().createRequested.connect([this] { createDatabase(); }));
    ui::UnlockView& unlock = m_window.unlockView();
    m_subscriptions.push_back(unlock.unlockRequested.connect(
        [this](std::string password, std::string keyFile) { this->unlock(std::move(password), keyFile); }));
    m_subscriptions.push_back(unlock.chooseKeyFileRequested.connect([this] { chooseKeyFile(); }));
    m_subscriptions.push_back(unlock.chooseHardwareKeyRequested.connect([this] { chooseHardwareKey(); }));
    m_subscriptions.push_back(
        unlock.cancelTouchRequested.connect([this] { m_services.session.cancelHardwareKey(); }));
    m_subscriptions.push_back(unlock.openOtherRequested.connect([this] { openDatabase(); }));
    m_subscriptions.push_back(unlock.quickUnlockRequested.connect([this] { startQuickUnlock(); }));
    m_subscriptions.push_back(
        unlock.passwordInsteadRequested.connect([this] { m_services.session.cancelQuickUnlock(); }));
    m_subscriptions.push_back(m_window.lockRequested.connect([this] { m_services.session.lock(); }));
    // Another locked database leaves the state as it was.
    m_subscriptions.push_back(m_services.preferences.changed.connect([this] {
        if (m_window.content() == Content::Unlock && m_services.session.state() == app::State::Locked
            && m_shownPath != m_services.session.databasePath())
            showUnlock();
    }));

    stateChanged(session.state());
}

WindowController::~WindowController() = default;

void WindowController::stateChanged(app::State state)
{
    switch (state) {
    case app::State::NoDatabase:
        m_window.showContent(Content::Welcome);
        break;
    case app::State::Locked:
        if (m_window.content() == Content::Unlock)
            m_window.unlockView().setBusy(false);
        else
            showUnlock();
        break;
    case app::State::Unlocking:
        if (m_window.content() != Content::Unlock)
            showUnlock();
        m_window.unlockView().setBusy(true);
        break;
    case app::State::Unlocked:
        if (!m_creating.empty()) {
            m_services.preferences.setDatabasePath(m_creating);
            m_creating.clear();
        }
        if (m_unlockKeyFile) {
            m_services.preferences.setKeyFilePath(m_services.session.databasePath(), *m_unlockKeyFile);
            m_unlockKeyFile.reset();
            m_services.preferences.setHardwareKey(m_services.session.databasePath(),
                                                  m_services.session.hardwareKey());
        }
        m_awaitingKey = false;
        m_quickAttempt = false;
        m_window.unlockView().reset();
        m_window.showContent(Content::Browser);
        break;
    }
}

void WindowController::showUnlock()
{
    ui::UnlockView& view = m_window.unlockView();
    view.reset();
    const std::string& path = m_services.session.databasePath();
    m_shownPath = path;
    view.setDatabase(m_services.session.fileName(), path);
    view.setKeyFile(m_services.preferences.keyFilePath(path));
    view.setHardwareKeysAvailable(m_services.session.hardwareKeysSupported());
    const std::optional<hardware::KeySlot> key = m_services.preferences.hardwareKey(path);
    view.setHardwareKey(key, key ? hardwareKeyName(*key) : std::string());
    view.setQuickUnlock(m_services.session.canQuickUnlock());
    m_awaitingKey = false;
    m_window.showContent(Content::Unlock);
}

void WindowController::startQuickUnlock()
{
    ui::UnlockView& view = m_window.unlockView();
    if (!m_services.session.quickUnlock()) {
        // Expired meanwhile, or the system cannot be asked.
        if (!m_services.session.isAuthorizing())
            view.showPasswordForm();
        return;
    }
    m_quickAttempt = true;
    view.setAuthorizing(true);
}

void WindowController::quickUnlockFinished(app::QuickUnlockResult result)
{
    ui::UnlockView& view = m_window.unlockView();
    view.setAuthorizing(false);
    if (result == app::QuickUnlockResult::Unlocking) {
        view.setBusy(true);
        return;
    }
    m_quickAttempt = false;
    view.setBusy(false);
    switch (result) {
    case app::QuickUnlockResult::Unlocking:
    case app::QuickUnlockResult::Cancelled:
        break;
    case app::QuickUnlockResult::Denied:
        view.showPasswordForm();
        view.showError(tr("Your system password wasn’t accepted."), tr("Enter the database’s password instead."));
        break;
    case app::QuickUnlockResult::Unavailable:
        view.showPasswordForm();
        if (m_services.session.quickUnlockAsksNobody())
            view.showNotice(tr("This system’s rules would unlock without asking for your password."),
                            tr("Enter the database’s password instead."));
        else
            view.showNotice(tr("Your system password can’t be asked for now."),
                            tr("Enter the database’s password instead."));
        break;
    }
}

void WindowController::quickUnlockFailed(app::UnlockError error)
{
    ui::UnlockView& view = m_window.unlockView();
    view.setBusy(false);
    const bool hardwareKey = m_services.preferences.hardwareKey(m_services.session.databasePath()).has_value();
    const std::string text = unlockErrorText(error, hardwareKey);
    const std::string hint = unlockErrorHint(error, hardwareKey, m_services.session.hardwareKeysSupported());
    // The kept key was not at fault: Unlock asks again once the key is there.
    if (app::isHardwareKeyError(error) && error != app::UnlockError::HardwareKeyOther) {
        view.showNotice(text, hint);
        return;
    }
    view.showPasswordForm();
    view.showError(text, hint);
}

void WindowController::unlock(std::string password, const std::string& keyFile)
{
    std::optional<std::string> given;
    if (!password.empty() || keyFile.empty())
        given = std::move(password);
    m_unlockKeyFile = keyFile;
    m_awaitingKey = false;
    app::Credentials credentials(std::move(given), keyFile);
    credentials.hardwareKey = m_window.unlockView().hardwareKey();
    m_unlockWithHardwareKey = credentials.hardwareKey.has_value();
    if (!m_services.session.unlock(std::move(credentials)))
        m_unlockKeyFile.reset();
}

void WindowController::listKeys(std::function<void(std::vector<ui::KeyChoice>)> done)
{
    std::weak_ptr<char> alive = m_alive;
    m_services.session.listHardwareKeys([alive, done = std::move(done)](std::vector<hardware::KeyInfo> keys) {
        if (alive.lock())
            done(hardwareKeyChoices(keys));
    });
}

void WindowController::chooseHardwareKey()
{
    ui::HardwareKeyDialog::Options options;
    options.title = tr("Use a Hardware Key");
    options.message = tr("Choose the key and slot that protect this database together with its password.");
    options.confirmText = tr("Use Key");
    m_keyDialog = std::make_unique<ui::HardwareKeyDialog>(&m_window.window(), std::move(options));
    m_keyAccepted = m_keyDialog->accepted.connect([this](hardware::KeySlot key) {
        m_window.unlockView().setHardwareKey(key, hardwareKeyName(key));
    });
    m_keyDialog->setSearching(true);
    m_keyDialog->show();
    listKeys([this](std::vector<ui::KeyChoice> choices) {
        if (m_keyDialog)
            m_keyDialog->setChoices(std::move(choices));
    });
}

void WindowController::hardwareKeysChanged()
{
    if (m_keyDialog && m_keyDialog->isOpen())
        listKeys([this](std::vector<ui::KeyChoice> choices) {
            if (m_keyDialog)
                m_keyDialog->setChoices(std::move(choices));
        });
    if (m_newDatabase && m_newDatabase->isOpen())
        listKeys([this](std::vector<ui::KeyChoice> choices) {
            if (m_newDatabase)
                m_newDatabase->setHardwareKeyChoices(std::move(choices));
        });
    // The password is still in the field: try again with the key.
    ui::UnlockView& view = m_window.unlockView();
    if (m_awaitingKey && m_services.session.state() == app::State::Locked && m_window.content() == Content::Unlock
        && view.hardwareKey())
        unlock(view.passwordField()->text(), view.keyFile());
}

void WindowController::keyWaitChanged(app::KeyWait wait)
{
    if (wait != app::KeyWait::None)
        m_window.toast().show(keyWaitText(wait), cutefish::ui::Toast::Long);
}

void WindowController::chooseKeyFile()
{
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::KeyFile;
    request.parent = &m_window.window();
    std::weak_ptr<char> alive = m_alive;
    m_services.files.choose(request, [this, alive](std::optional<std::string> path) {
        if (alive.lock() && path)
            m_window.unlockView().setKeyFile(*path);
    });
}

void WindowController::openDatabase()
{
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::OpenDatabase;
    request.parent = &m_window.window();
    std::weak_ptr<char> alive = m_alive;
    m_services.files.choose(request, [this, alive](std::optional<std::string> path) {
        if (!alive.lock() || !path || path->empty())
            return;
        m_services.preferences.setDatabasePath(*path);
        app::Session& session = m_services.session;
        if (session.databasePath() != *path || session.state() == app::State::NoDatabase)
            session.setDatabasePath(*path);
    });
}

void WindowController::createDatabase()
{
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::CreateDatabase;
    request.suggestedName = std::string(tr("Passwords")) + std::string(kExtension);
    request.parent = &m_window.window();
    std::weak_ptr<char> alive = m_alive;
    m_services.files.choose(request, [this, alive](std::optional<std::string> path) {
        if (!alive.lock() || !path || path->empty())
            return;
        std::string chosen = *path;
        if (std::filesystem::path(chosen).extension() != kExtension)
            chosen += kExtension;
        askForNewDatabase(chosen);
    });
}

void WindowController::askForNewDatabase(const std::string& path)
{
    const std::string name = std::filesystem::path(path).stem().string();
    m_newDatabase = std::make_unique<ui::NewDatabaseDialog>(&m_window.window(), path, name);
    m_newDatabase->strengthOf = [](const std::string& password) { return int(vault::estimateStrength(password)); };
    m_newDatabase->setHardwareKeysAvailable(m_services.session.hardwareKeysSupported());
    m_newDatabaseKeys = m_newDatabase->hardwareKeysWanted.connect([this] {
        listKeys([this](std::vector<ui::KeyChoice> choices) {
            if (m_newDatabase)
                m_newDatabase->setHardwareKeyChoices(std::move(choices));
        });
    });
    m_newDatabaseAccepted = m_newDatabase->accepted.connect([this, path](std::string name, std::string password) {
        std::error_code error;
        if (std::filesystem::exists(path, error)) {
            m_window.toast().show(
                format(tr("A file named “{name}” is already there. Choose another name for the new database."),
                       {{"name", std::filesystem::path(path).filename().string()}}),
                cutefish::ui::Toast::Long);
            return;
        }
        app::Credentials credentials(std::move(password), {});
        credentials.hardwareKey = m_newDatabase->hardwareKey();
        if (m_services.session.createDatabase(path, std::move(name), std::move(credentials))) {
            m_creating = path;
            m_services.preferences.setHardwareKey(path, m_newDatabase->hardwareKey());
        }
        else
            m_window.toast().show(tr("The database can’t be created now."), cutefish::ui::Toast::Long);
    });
    m_newDatabase->show();
}

void WindowController::saveStateChanged(app::SaveState state)
{
    if (state != app::SaveState::Failed)
        return;
    app::Session& session = m_services.session;
    // Waiting for the hardware key retries by itself when it comes.
    if (session.keyWait() == app::KeyWait::Save)
        return;
    m_window.toast().show(saveFailureText(session.saveFailure()), cutefish::ui::Toast::Long, tr("Retry"),
                          [&session] { session.retrySave(); });
    // A copy kept by an earlier failure stays named until the user has
    // looked at it or a save succeeds.
    const std::string kept = session.keptCopy();
    if (!kept.empty() && session.saveFailure().error != vault::StorageError::NotRestored)
        m_window.toast().show(format(tr("The database file’s previous version is still kept at {path}."),
                                     {{"path", kept}}),
                              cutefish::ui::Toast::Long, tr("Show in Files"), [this, &session, kept] {
                                  m_services.urls.revealFile(kept);
                                  session.dismissKeptCopy();
                              });
}

} // namespace passwords::shell
