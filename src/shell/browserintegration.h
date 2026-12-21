// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/known_database.h"
#include "browser/manifest.h"
#include "model/model.h"

#include "base/signal.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace passwords::browser {
class Prompter;
class PublicSuffixList;
class Server;
class SessionStore;
}

namespace passwords::shell {

struct Services;

// Where the browser integration finds and puts things; all given by
// main.cpp, so a test runs it in a scratch directory.
struct BrowserOptions
{
    // Off: no server and no Browsers section, as in most tests.
    bool available = false;
    std::string socketPath;
    // The system's public suffix list; empty or missing: hosts match exactly.
    std::string publicSuffixListPath;
    // The home directory the browsers' manifest directories are under.
    std::string home;
    // The host program the manifests name, and the one a pairing question
    // expects to be asked through.
    std::string hostPath;
    // Where what is known of the paired database is kept between runs;
    // empty: only while running.
    std::string stateDirectory;
};

// A browser found on this computer, and what its manifest directory holds.
struct BrowserState
{
    bool operator==(const BrowserState&) const = default;

    enum class Manifest {
        None,
        Ours,
        // Another program's manifest by the same name.
        Another,
    };

    std::string id;
    std::string name;
    Manifest manifest = Manifest::None;
};

// The browser extension's server over the session, while the preference
// has it on; and the manifests that let each browser start the host.
class BrowserIntegration
{
public:
    BrowserIntegration(Services& services, browser::Prompter& prompter, BrowserOptions options);
    ~BrowserIntegration();

    BrowserIntegration(const BrowserIntegration&) = delete;
    BrowserIntegration& operator=(const BrowserIntegration&) = delete;

    bool isAvailable() const { return m_options.available; }
    // Starts or stops the server and puts back missing manifests of ours,
    // as the preferences say.
    void apply();
    // Stops for good, as the application quits: apply() no longer starts it.
    void shutdown();
    bool isListening() const;
    // Why the server could not listen; empty while it is fine or off.
    const std::string& errorText() const { return m_error; }
    // Sites are matched by their registrable domain only with the list.
    bool hasSuffixList() const { return m_suffixes != nullptr; }
    const browser::PublicSuffixList* suffixList() const { return m_suffixes.get(); }
    browser::Server* server() const { return m_server.get(); }
    // The group the browsers never see nor save into: the keyring's
    // (browser::ClientPolicy::excludedGroup). Null: none.
    std::function<model::Uuid()> excludedGroup;

    // What the server answers from while the database is locked: what was
    // known of it at its last unlock, in this run or an earlier one; null
    // when that was another file or nothing is known.
    const browser::KnownDatabase* knownDatabase() const;
    // The file that keeps it; empty without a state directory.
    std::string knownDatabasePath() const;

    // The browsers whose configuration directory exists, in a fixed order.
    std::vector<BrowserState> browsers() const;

    enum class ManifestResult {
        Done,
        // Another program's manifest is there; replacing it needs `replace`.
        OwnedByAnother,
        Failed,
    };
    // Writes or removes the manifest for the browser and remembers the
    // choice. Removing ours never restores another program's.
    ManifestResult setManifest(const std::string& id, bool installed, bool replace = false);

    // A browser wants the database unlocked.
    cutefish::base::Signal<> unlockRequested;
    // Listening, the error or a manifest changed.
    cutefish::base::Signal<> changed;

private:
    bool m_shutDown = false;
    void start();
    void stop();
    std::optional<browser::BrowserLocation> location(const std::string& id) const;
    void loadKnownDatabase();
    // Follows the unlocked database's hash and pairings, and keeps them.
    void refreshKnownDatabase();
    void forgetKnownDatabase();
    void writeKnownDatabase();

    Services& m_services;
    browser::Prompter& m_prompter;
    BrowserOptions m_options;
    std::unique_ptr<browser::PublicSuffixList> m_suffixes;
    std::unique_ptr<browser::SessionStore> m_store;
    std::unique_ptr<browser::Server> m_server;
    std::optional<browser::KnownDatabase> m_known;
    std::string m_error;
    cutefish::base::Subscription m_unlock;
    cutefish::base::Subscription m_preferences;
    std::vector<cutefish::base::Subscription> m_sessionSubscriptions;
};

} // namespace passwords::shell
