// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"
#include "secrets/importer.h"
#include "shell/keyringsetup.h"

#include "base/dbus.h"
#include "base/signal.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::base {
class EventLoop;
}

namespace passwords::secrets {
class CallerIdentifier;
class Prompter;
class Server;
class SessionStore;
}

namespace passwords::shell {

struct Services;

// Where the keyring finds and puts things; all given by main.cpp, so a
// test runs it on a private bus and in a scratch directory.
struct KeyringOptions
{
    // Off: no keyring and no Keyring section, as in most tests.
    bool available = false;
    // The session bus; the keyring serves and claims its name there.
    cutefish::base::dbus::Connection* bus = nullptr;
    // The user's data directory, under which the activation file goes;
    // empty: none is written.
    std::string dataHome;
    // The program the activation file starts, with --background and any
    // arguments.
    std::string executable;
    std::vector<std::string> arguments;
    // The login configuration, shown in the hand-over steps when a line
    // there starts a program at login; empty: not looked at.
    std::string loginConfigDirectory;
    // The group served, and made on the first write.
    std::string groupName = "Keyring";
};

struct KeyringStatus
{
    bool operator==(const KeyringStatus&) const = default;

    enum class State {
        Off,
        // This application has the bus name: programs reach it.
        Serving,
        // Another program has it; the keyring takes it once that goes.
        Taken,
        Failed,
    };

    State state = State::Off;
    // While Taken: the other program, as far as the system tells.
    ProviderInfo provider;
    // While Failed, in English.
    std::string error;
    // Another program's activation file is where ours goes: the bus
    // starts that program, not this one.
    bool activationFileTaken = false;
};

// The desktop's keyring served from the database while the preference has
// it on: the Secret Service and the desktop portal's secret backend on the
// session bus, the user's activation file that has the bus start this
// application for them, and the import from the program that serves them
// now, which works whether the keyring is on or not.
//
// Turned on, it publishes the objects and asks for the name at once,
// before anything slow, without queueing. When another program has it,
// that program is identified (its executable, and the user's service
// manager units it runs in) for the hand-over steps, and the name is
// taken as soon as that program lets it go; nothing is ever done to the
// other program. Turned off, the name is released and only an activation
// file of ours is removed.
class Keyring
{
public:
    Keyring(Services& services, secrets::Prompter& prompter, KeyringOptions options);
    ~Keyring();

    Keyring(const Keyring&) = delete;
    Keyring& operator=(const Keyring&) = delete;

    bool isAvailable() const { return m_options.available && m_options.bus; }
    // As the preferences say: starts or stops serving.
    void apply();
    // On the way out: answers every waiting program and releases the name,
    // keeping the activation file for the next start; nothing starts again.
    void shutdown();
    bool isServing() const { return m_status.state == KeyringStatus::State::Serving; }
    const KeyringStatus& status() const { return m_status; }
    const std::string& groupName() const { return m_options.groupName; }
    // In the group served, whether serving or not: its access list
    // applies (secrets/access.h).
    bool isServedEntry(const model::Uuid& uuid) const;
    // The group served while the Keyring setting is on and the database
    // is unlocked; a null UUID otherwise.
    model::Uuid servedGroup() const;
    secrets::Server* server() const { return m_server.get(); }
    std::string activationFile() const;
    HandOverSteps handOverSteps() const;
    // The login configuration's lines that start a program at login.
    std::vector<std::string> loginStartLines() const;

    // Copies the items of the program that serves the keyring now into
    // the group; false when the database is not unlocked or an import
    // runs.
    bool startImport();
    void cancelImport();
    bool isImporting() const { return m_importer != nullptr; }
    const std::optional<secrets::ImportProgress>& importProgress() const { return m_progress; }
    const std::optional<secrets::ImportReport>& lastImport() const { return m_report; }

    // The status, the import's progress or its end.
    cutefish::base::Signal<> changed;

private:
    void start();
    void stop();
    void claim();
    void ownerChanged(const std::string& owner);
    void identify(const std::string& owner);
    void setStatus(KeyringStatus status);
    void writeActivationFile(bool on);
    void reloadBus();
    // On the next turn of the loop.
    void later(std::function<void()> task);

    Services& m_services;
    secrets::Prompter& m_prompter;
    KeyringOptions m_options;
    cutefish::base::EventLoop* m_loop;
    std::unique_ptr<secrets::SessionStore> m_store;
    std::unique_ptr<secrets::Server> m_server;
    std::unique_ptr<secrets::Importer> m_importer;
    std::optional<secrets::ImportProgress> m_progress;
    std::optional<secrets::ImportReport> m_report;
    KeyringStatus m_status;
    cutefish::base::dbus::NameWatch m_watch;
    std::string m_owner;
    bool m_shutDown = false;
    std::unique_ptr<secrets::CallerIdentifier> m_identifying;
    cutefish::base::dbus::PendingCall m_unitCall;
    cutefish::base::dbus::PendingCall m_reload;
    std::vector<cutefish::base::Subscription> m_importSubscriptions;
    std::shared_ptr<bool> m_alive = std::make_shared<bool>(true);
};

} // namespace passwords::shell
