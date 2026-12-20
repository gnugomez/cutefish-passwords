// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/browserintegration.h"

#include "shell/services.h"

#include "app/preferences.h"
#include "app/session.h"
#include "browser/public_suffix.h"
#include "browser/server.h"
#include "browser/session_store.h"

#include <algorithm>
#include <cstdio>
#include <sys/stat.h>

namespace passwords::shell {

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
    if (!wanted)
        return;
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
