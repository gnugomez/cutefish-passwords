// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/browserintegration.h"

#include "shell/privatefile.h"
#include "shell/services.h"

#include "app/preferences.h"
#include "app/session.h"
#include "browser/public_suffix.h"
#include "browser/server.h"
#include "browser/session_store.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/stat.h>

namespace passwords::shell {

static constexpr const char* kKnownDatabaseFile = "browser-pairings.json";
static constexpr std::uintmax_t kMaxKnownDatabaseBytes = 64 * 1024;

static bool isDirectory(const std::string& path)
{
    struct stat info{};
    return !path.empty() && ::stat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode);
}

BrowserIntegration::BrowserIntegration(Services& services, browser::Prompter& prompter, BrowserOptions options)
    : m_services(services)
    , m_prompter(prompter)
    , m_options(std::move(options))
{
    if (!m_options.available)
        return;
    if (!m_options.publicSuffixListPath.empty()) {
        if (std::optional<browser::PublicSuffixList> list = browser::PublicSuffixList::load(m_options.publicSuffixListPath))
            m_suffixes = std::make_unique<browser::PublicSuffixList>(std::move(*list));
    }
    m_store = std::make_unique<browser::SessionStore>(m_services.session, m_services.clock);
    app::Session& session = m_services.session;
    m_sessionSubscriptions.push_back(session.stateChanged.connect([this](app::State state) {
        if (state == app::State::Unlocked)
            refreshKnownDatabase();
    }));
    m_sessionSubscriptions.push_back(
        session.databaseChanged.connect([this](const app::DatabaseChange&) { refreshKnownDatabase(); }));
    if (m_services.preferences.browserIntegration())
        loadKnownDatabase();
    apply();
}

BrowserIntegration::~BrowserIntegration()
{
    stop();
}

void BrowserIntegration::apply()
{
    if (!m_options.available || m_shutDown)
        return;
    const bool wanted = m_services.preferences.browserIntegration();
    if (wanted && !m_server)
        start();
    else if (!wanted && (m_server || !m_error.empty()))
        stop();
    if (!wanted) {
        forgetKnownDatabase();
        return;
    }
    refreshKnownDatabase();
    // A manifest of ours that went missing, or names an older path, is put
    // back; another program's is left alone.
    for (const std::string& id : m_services.preferences.browserManifests()) {
        const std::optional<browser::BrowserLocation> place = location(id);
        if (!place || !browser::isOffered(*place, isDirectory(browser::browserConfigDirectory(*place))))
            continue;
        const std::optional<std::string> owner = browser::manifestHostPath(place->directory);
        const bool ours = owner && owner->find("cutefish-passwords-browser-host") != std::string::npos;
        if (!owner || (ours && *owner != m_options.hostPath))
            browser::installManifest(place->directory, place->family, m_options.hostPath, ours);
    }
}

void BrowserIntegration::shutdown()
{
    m_shutDown = true;
    stop();
}

void BrowserIntegration::start()
{
    browser::ServerOptions options;
    options.socketPath = m_options.socketPath;
    options.policy.suffixes = m_suffixes.get();
    options.policy.timers = m_services.timers;
    options.policy.excludedGroup = [this] { return excludedGroup ? excludedGroup() : model::Uuid(); };
    options.knownDatabase = [this] { return knownDatabase(); };
    options.hostRelayPath = m_options.hostPath;
    m_server = std::make_unique<browser::Server>(*m_store, m_prompter, std::move(options));
    m_unlock = m_server->unlockRequested.connect([this] { unlockRequested.emit(); });
    if (!m_server->start()) {
        m_error = m_server->errorText();
        std::fprintf(stderr, "cutefish-passwords: the browser integration cannot listen: %s\n", m_error.c_str());
        m_unlock.reset();
        m_server.reset();
    } else {
        m_error.clear();
    }
    changed.emit();
}

void BrowserIntegration::stop()
{
    m_unlock.reset();
    const bool had = m_server || !m_error.empty();
    m_server.reset();
    m_error.clear();
    if (had)
        changed.emit();
}

bool BrowserIntegration::isListening() const
{
    return m_server && m_server->isListening();
}

const browser::KnownDatabase* BrowserIntegration::knownDatabase() const
{
    const app::Session& session = m_services.session;
    if (!m_known || session.state() == app::State::NoDatabase || m_known->path != session.databasePath())
        return nullptr;
    return &*m_known;
}

std::string BrowserIntegration::knownDatabasePath() const
{
    if (m_options.stateDirectory.empty())
        return {};
    return m_options.stateDirectory + "/" + kKnownDatabaseFile;
}

void BrowserIntegration::loadKnownDatabase()
{
    const std::string path = knownDatabasePath();
    std::error_code error;
    if (path.empty() || std::filesystem::file_size(path, error) > kMaxKnownDatabaseBytes || error)
        return;
    std::ifstream file(path, std::ios::binary);
    std::ostringstream text;
    text << file.rdbuf();
    m_known = browser::parseKnownDatabase(text.str());
}

void BrowserIntegration::refreshKnownDatabase()
{
    const app::Session& session = m_services.session;
    if (!m_options.available || m_shutDown || !m_services.preferences.browserIntegration()
        || session.state() != app::State::Unlocked)
        return;
    std::optional<browser::KnownDatabase> known = browser::knownDatabase(session.database(), session.databasePath());
    if (known == m_known)
        return;
    m_known = std::move(known);
    writeKnownDatabase();
}

void BrowserIntegration::forgetKnownDatabase()
{
    m_known.reset();
    writeKnownDatabase();
}

void BrowserIntegration::writeKnownDatabase()
{
    const std::string path = knownDatabasePath();
    if (path.empty())
        return;
    std::error_code error;
    if (!m_known) {
        std::filesystem::remove(path, error);
        return;
    }
    if (!std::filesystem::is_directory(m_options.stateDirectory, error)) {
        std::filesystem::create_directories(m_options.stateDirectory, error);
        std::filesystem::permissions(m_options.stateDirectory, std::filesystem::perms::owner_all, error);
    }
    if (!writePrivateFile(path, browser::serializeKnownDatabase(*m_known)))
        std::fprintf(stderr, "cutefish-passwords: cannot write %s\n", path.c_str());
}

std::optional<browser::BrowserLocation> BrowserIntegration::location(const std::string& id) const
{
    for (browser::BrowserLocation& place : browser::defaultBrowserLocations(m_options.home)) {
        if (place.id == id)
            return std::move(place);
    }
    return std::nullopt;
}

std::vector<BrowserState> BrowserIntegration::browsers() const
{
    std::vector<BrowserState> found;
    if (!m_options.available)
        return found;
    for (const browser::BrowserLocation& place : browser::defaultBrowserLocations(m_options.home)) {
        if (!browser::isOffered(place, isDirectory(browser::browserConfigDirectory(place))))
            continue;
        BrowserState state;
        state.id = place.id;
        state.name = browser::browserDisplayName(place.id);
        if (const std::optional<std::string> owner = browser::manifestHostPath(place.directory))
            state.manifest = *owner == m_options.hostPath ? BrowserState::Manifest::Ours : BrowserState::Manifest::Another;
        found.push_back(std::move(state));
    }
    return found;
}

BrowserIntegration::ManifestResult BrowserIntegration::setManifest(const std::string& id, bool installed, bool replace)
{
    const std::optional<browser::BrowserLocation> place = location(id);
    if (!place)
        return ManifestResult::Failed;
    std::vector<std::string> chosen = m_services.preferences.browserManifests();
    std::erase(chosen, id);
    ManifestResult result = ManifestResult::Done;
    if (installed) {
        switch (browser::installManifest(place->directory, place->family, m_options.hostPath, replace)) {
        case browser::InstallResult::Installed:
        case browser::InstallResult::Unchanged:
            chosen.push_back(id);
            break;
        case browser::InstallResult::OwnedByAnother:
            result = ManifestResult::OwnedByAnother;
            break;
        case browser::InstallResult::Failed:
            result = ManifestResult::Failed;
            break;
        }
    } else if (!browser::removeManifest(place->directory, m_options.hostPath)) {
        result = ManifestResult::Failed;
    }
    m_services.preferences.setBrowserManifests(std::move(chosen));
    changed.emit();
    return result;
}

} // namespace passwords::shell
