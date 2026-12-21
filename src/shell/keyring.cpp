// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/keyring.h"

#include "shell/services.h"

#include "app/preferences.h"
#include "app/session.h"
#include "secrets/caller.h"
#include "secrets/protocol.h"
#include "secrets/server.h"
#include "secrets/session_store.h"

#include "base/event_loop.h"

#include <cstdio>

namespace dbus = cutefish::base::dbus;

namespace passwords::shell {

namespace {

constexpr const char* kManagerName = "org.freedesktop.systemd1";
constexpr const char* kManagerPath = "/org/freedesktop/systemd1";
constexpr const char* kManagerInterface = "org.freedesktop.systemd1.Manager";
constexpr const char* kUnitInterface = "org.freedesktop.systemd1.Unit";

template<typename T>
std::optional<T> property(const dbus::VariantMap& properties, const std::string& name)
{
    const auto found = properties.find(name);
    return found == properties.end() ? std::nullopt : found->second.get<T>();
}

} // namespace

Keyring::Keyring(Services& services, secrets::Prompter& prompter, KeyringOptions options)
    : m_services(services)
    , m_prompter(prompter)
    , m_options(std::move(options))
    , m_loop(cutefish::base::EventLoop::current())
{
    if (!isAvailable())
        return;
    secrets::GroupChoice choice;
    choice.name = m_options.groupName;
    m_store = std::make_unique<secrets::SessionStore>(m_services.session, choice);
    apply();
}

Keyring::~Keyring()
{
    *m_alive = false;
    m_importSubscriptions.clear();
    m_importer.reset();
    m_watch = {};
    m_identifying.reset();
    m_unitCall.reset();
    m_server.reset();
}

bool Keyring::isServedEntry(const model::Uuid& uuid) const
{
    return m_store && m_store->entry(uuid).has_value();
}

model::Uuid Keyring::servedGroup() const
{
    if (!isAvailable() || !m_store || !m_services.preferences.keyring())
        return {};
    const model::Group* group = m_store->servedGroup();
    return group ? group->uuid : model::Uuid();
}

std::string Keyring::activationFile() const
{
    return activationFilePath(m_options.dataHome, secrets::protocol::BusName);
}

void Keyring::shutdown()
{
    m_shutDown = true;
    m_importSubscriptions.clear();
    m_importer.reset();
    m_progress.reset();
    m_watch = {};
    m_identifying.reset();
    m_unitCall.reset();
    m_server.reset();
}

void Keyring::apply()
{
    if (!isAvailable() || m_shutDown)
        return;
    const bool wanted = m_services.preferences.keyring();
    if (wanted && !m_server)
        start();
    else if (!wanted && (m_server || m_status.state != KeyringStatus::State::Off))
        stop();
    if (m_server)
        m_server->setAskBeforeAccess(m_services.preferences.keyringAsksBeforeAccess());
}

void Keyring::later(std::function<void()> task)
{
    cutefish::base::EventLoop* loop = m_loop ? m_loop : cutefish::base::EventLoop::current();
    // Without a loop nothing else runs meanwhile: now is as late as it gets.
    if (loop)
        loop->post(std::move(task));
    else
        task();
}

void Keyring::start()
{
    secrets::ServerOptions options;
    options.collectionId = "login";
    options.askBeforeAccess = m_services.preferences.keyringAsksBeforeAccess();
    m_server = std::make_unique<secrets::Server>(*m_store, m_prompter, m_options.bus, std::move(options));
    if (!m_server->publish()) {
        m_server.reset();
        KeyringStatus status;
        status.state = KeyringStatus::State::Failed;
        status.error = "the keyring's objects could not be put on the bus";
        std::fprintf(stderr, "cutefish-passwords: %s\n", status.error.c_str());
        setStatus(std::move(status));
        return;
    }
    claim();
    std::weak_ptr<bool> alive = m_alive;
    m_watch = m_options.bus->watchName(secrets::protocol::BusName, [this, alive](const std::string& owner) {
        // Not from within the watch's own call, which ownerChanged() may end.
        later([this, alive, owner] {
            if (!alive.expired())
                ownerChanged(owner);
        });
    });
    writeActivationFile(true);
}

void Keyring::stop()
{
    m_watch = {};
    m_identifying.reset();
    m_unitCall.reset();
    m_owner.clear();
    m_server.reset();
    writeActivationFile(false);
    setStatus(KeyringStatus{});
}

void Keyring::claim()
{
    if (!m_server)
        return;
    switch (m_server->claim()) {
    case secrets::Server::Claim::Owned: {
        m_owner.clear();
        KeyringStatus status;
        status.state = KeyringStatus::State::Serving;
        status.activationFileTaken = m_status.activationFileTaken;
        setStatus(std::move(status));
        break;
    }
    case secrets::Server::Claim::Taken:
        ownerChanged(m_server->nameOwner());
        break;
    case secrets::Server::Claim::Failed: {
        KeyringStatus status;
        status.state = KeyringStatus::State::Failed;
        status.error = "the session bus refused the name";
        setStatus(std::move(status));
        break;
    }
    }
}

void Keyring::ownerChanged(const std::string& owner)
{
    if (!m_server)
        return;
    if (owner.empty()) {
        claim();
        return;
    }
    if (owner == m_options.bus->uniqueName()) {
        if (m_status.state != KeyringStatus::State::Serving)
            claim();
        return;
    }
    if (owner == m_owner && m_status.state == KeyringStatus::State::Taken)
        return;
    m_owner = owner;
    KeyringStatus status;
    status.state = KeyringStatus::State::Taken;
    status.activationFileTaken = m_status.activationFileTaken;
    setStatus(status);
    identify(owner);
}

void Keyring::identify(const std::string& owner)
{
    std::weak_ptr<bool> alive = m_alive;
    // Off the loop, as the other program may run from a file system that
    // does not answer.
    m_identifying = std::make_unique<secrets::CallerIdentifier>(m_options.bus);
    m_identifying->identify(owner, [this, alive, owner](secrets::Caller caller) {
        if (alive.expired() || owner != m_owner)
            return;
        KeyringStatus status = m_status;
        status.provider.executable = caller.executable;
        setStatus(status);
        if (!caller.processId)
            return;
        // Which of the user's units runs it, if any: asked of the service
        // manager, read only.
        dbus::Proxy manager(m_options.bus, kManagerName, kManagerPath, kManagerInterface);
        m_unitCall = manager.callAsync(
            "GetUnitByPID",
            [this, alive, owner](const dbus::Reply& reply) {
                const std::optional<dbus::ObjectPath> unit = reply.value<dbus::ObjectPath>();
                if (alive.expired() || owner != m_owner || !unit)
                    return;
                dbus::Proxy properties(m_options.bus, kManagerName, unit->path, kUnitInterface);
                m_unitCall = properties.getAllAsync([this, alive, owner](const dbus::Reply& reply) {
                    const std::optional<dbus::VariantMap> values = reply.value<dbus::VariantMap>();
                    if (alive.expired() || owner != m_owner || !values)
                        return;
                    const std::string id = property<std::string>(*values, "Id").value_or("");
                    // A unit made for this run alone (as the bus makes for
                    // what it starts) comes back by itself only through the
                    // bus, which the activation file answers.
                    if (property<bool>(*values, "Transient").value_or(false) || !id.ends_with(".service"))
                        return;
                    KeyringStatus status = m_status;
                    status.provider.units =
                        property<std::vector<std::string>>(*values, "TriggeredBy").value_or(std::vector<std::string>{});
                    status.provider.units.push_back(id);
                    setStatus(status);
                });
            },
            *caller.processId);
    });
}

void Keyring::setStatus(KeyringStatus status)
{
    if (status == m_status)
        return;
    m_status = std::move(status);
    changed.emit();
}

void Keyring::writeActivationFile(bool on)
{
    const std::string path = activationFile();
    if (path.empty() || m_options.executable.empty())
        return;
    FileResult result;
    if (on) {
        std::vector<std::string> arguments{"--background"};
        arguments.insert(arguments.end(), m_options.arguments.begin(), m_options.arguments.end());
        result = installActivationFile(path, secrets::protocol::BusName, m_options.executable, arguments);
    } else {
        result = removeActivationFile(path, m_options.executable);
    }
    KeyringStatus status = m_status;
    status.activationFileTaken = on && result == FileResult::OwnedByAnother;
    setStatus(status);
    if (result == FileResult::Done)
        reloadBus();
    else if (result == FileResult::Failed)
        std::fprintf(stderr, "cutefish-passwords: the bus's activation file %s could not be %s\n", path.c_str(),
                     on ? "written" : "removed");
}

void Keyring::reloadBus()
{
    // The bus also notices the file by itself, but not in a directory that
    // did not exist when it last read its configuration.
    dbus::Proxy driver(m_options.bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
    m_reload = driver.callAsync("ReloadConfig", [](const dbus::Reply&) {});
}

HandOverSteps Keyring::handOverSteps() const
{
    return shell::handOverSteps(m_status.provider);
}

std::vector<std::string> Keyring::loginStartLines() const
{
    return shell::loginStartLines(m_options.loginConfigDirectory);
}

bool Keyring::startImport()
{
    if (!isAvailable() || m_importer || m_services.session.state() != app::State::Unlocked)
        return false;
    m_importer = std::make_unique<secrets::Importer>(*m_store, m_options.bus);
    m_progress = secrets::ImportProgress{};
    m_importSubscriptions.push_back(m_importer->progress.connect([this](const secrets::ImportProgress& progress) {
        m_progress = progress;
        changed.emit();
    }));
    m_importSubscriptions.push_back(m_importer->finished.connect([this](const secrets::ImportReport& report) {
        m_report = report;
        m_progress.reset();
        // Not from within its own signal.
        auto going = std::make_shared<std::unique_ptr<secrets::Importer>>(std::move(m_importer));
        auto subscriptions =
            std::make_shared<std::vector<cutefish::base::Subscription>>(std::move(m_importSubscriptions));
        m_importSubscriptions.clear();
        later([going, subscriptions] {});
        changed.emit();
    }));
    changed.emit();
    if (!m_importer->start()) {
        m_importSubscriptions.clear();
        m_importer.reset();
        m_progress.reset();
        changed.emit();
        return false;
    }
    return true;
}

void Keyring::cancelImport()
{
    if (m_importer)
        m_importer->cancel();
}

} // namespace passwords::shell
