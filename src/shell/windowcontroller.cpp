// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/windowcontroller.h"

#include "shell/services.h"
#include "shell/texts.h"

#include "app/preferences.h"
#include "ui/newdatabasedialog.h"
#include "ui/passwordswindow.h"
#include "ui/unlockview.h"
#include "ui/welcomeview.h"
#include "vault/generator.h"

#include "base/i18n.h"
#include "ui/toast.h"

#include <filesystem>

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
        m_window.unlockView().setBusy(false);
        m_window.unlockView().showError(unlockErrorText(error), unlockErrorHint(error));
    }));
    m_subscriptions.push_back(session.createFailed.connect([this](const app::CreateFailure& failure) {
        m_creating.clear();
        m_window.toast().show(createFailureText(failure), cutefish::ui::Toast::Long);
    }));
    m_subscriptions.push_back(
        session.saveStateChanged.connect([this](app::SaveState state) { saveStateChanged(state); }));
    m_subscriptions.push_back(session.keyChangedElsewhere.connect([this] {
        m_window.unlockView().showError(
            tr("The database’s password or key file was changed on another device. Unlock it with the new one."));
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
    m_subscriptions.push_back(unlock.openOtherRequested.connect([this] { openDatabase(); }));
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
        }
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
    m_window.showContent(Content::Unlock);
}

void WindowController::unlock(std::string password, const std::string& keyFile)
{
    std::optional<std::string> given;
    if (!password.empty() || keyFile.empty())
        given = std::move(password);
    m_unlockKeyFile = keyFile;
    if (!m_services.session.unlock(app::Credentials(std::move(given), keyFile)))
        m_unlockKeyFile.reset();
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
    m_newDatabaseAccepted = m_newDatabase->accepted.connect([this, path](std::string name, std::string password) {
        std::error_code error;
        if (std::filesystem::exists(path, error)) {
            m_window.toast().show(
                format(tr("A file named “{name}” is already there. Choose another name for the new database."),
                       {{"name", std::filesystem::path(path).filename().string()}}),
                cutefish::ui::Toast::Long);
            return;
        }
        if (m_services.session.createDatabase(path, std::move(name), app::Credentials(std::move(password), {})))
            m_creating = path;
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
    m_window.toast().show(saveFailureText(session.saveFailure().error), cutefish::ui::Toast::Long, tr("Retry"),
                          [&session] { session.retrySave(); });
}

} // namespace passwords::shell
