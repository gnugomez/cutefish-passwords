// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/desktopservices.h"

#include "base/dbus.h"
#include "base/i18n.h"
#include "base/mime_apps.h"
#include "base/url.h"
#include "ui/file_chooser.h"

#include <algorithm>

using cutefish::i18n::tr;
using cutefish::ui::FileChooser;

namespace passwords::shell {

PortalFileDialogs::PortalFileDialogs() = default;

PortalFileDialogs::~PortalFileDialogs() = default;

static std::vector<FileChooser::Filter> databaseFilters()
{
    FileChooser::Filter databases;
    databases.name = tr("Password databases");
    databases.patterns = {"*.kdbx"};
    FileChooser::Filter all;
    all.name = tr("All files");
    all.patterns = {"*"};
    return {databases, all};
}

static std::vector<FileChooser::Filter> importFilters()
{
    FileChooser::Filter importable;
    importable.name = tr("Exports and databases");
    importable.patterns = {"*.csv", "*.kdbx"};
    FileChooser::Filter all;
    all.name = tr("All files");
    all.patterns = {"*"};
    return {importable, all};
}

void PortalFileDialogs::choose(const Request& request, std::function<void(std::optional<std::string> path)> done)
{
    if (m_chooser) {
        m_chooser->onAccepted = nullptr;
        m_chooser->onRejected = nullptr;
    }
    m_chooser = std::make_unique<FileChooser>(request.parent);
    FileChooser& chooser = *m_chooser;
    switch (request.purpose) {
    case Purpose::OpenDatabase:
        chooser.setMode(FileChooser::Mode::OpenFile);
        chooser.setTitle(tr("Open Database"));
        chooser.setAcceptLabel(tr("Open"));
        chooser.setFilters(databaseFilters());
        break;
    case Purpose::CreateDatabase:
        chooser.setMode(FileChooser::Mode::SaveFile);
        chooser.setTitle(tr("New Database"));
        chooser.setAcceptLabel(tr("Create"));
        chooser.setFilters(databaseFilters());
        chooser.setCurrentFile(request.suggestedName);
        break;
    case Purpose::KeyFile:
        chooser.setMode(FileChooser::Mode::OpenFile);
        chooser.setTitle(tr("Choose Key File"));
        chooser.setAcceptLabel(tr("Choose"));
        break;
    case Purpose::CreateKeyFile:
        chooser.setMode(FileChooser::Mode::SaveFile);
        chooser.setTitle(tr("New Key File"));
        chooser.setAcceptLabel(tr("Create"));
        chooser.setCurrentFile(request.suggestedName);
        break;
    case Purpose::SaveAttachment:
        chooser.setMode(FileChooser::Mode::SaveFile);
        chooser.setTitle(tr("Save Attachment"));
        chooser.setAcceptLabel(tr("Save"));
        chooser.setCurrentFile(request.suggestedName);
        break;
    case Purpose::BackupFolder:
        chooser.setMode(FileChooser::Mode::OpenFolder);
        chooser.setTitle(tr("Choose Backup Folder"));
        chooser.setAcceptLabel(tr("Choose"));
        break;
    case Purpose::ImportFile:
        chooser.setMode(FileChooser::Mode::OpenFile);
        chooser.setTitle(tr("Import Passwords"));
        chooser.setAcceptLabel(tr("Import"));
        chooser.setFilters(importFilters());
        break;
    case Purpose::SaveCopy:
        chooser.setMode(FileChooser::Mode::SaveFile);
        chooser.setTitle(tr("Save a Copy"));
        chooser.setAcceptLabel(tr("Save"));
        chooser.setFilters(databaseFilters());
        chooser.setCurrentFile(request.suggestedName);
        break;
    }
    auto shared = std::make_shared<std::function<void(std::optional<std::string>)>>(std::move(done));
    chooser.onAccepted = [shared](const std::vector<std::string>& paths, const std::string&) {
        if (paths.empty())
            (*shared)(std::nullopt);
        else
            (*shared)(paths.front());
    };
    chooser.onRejected = [shared] { (*shared)(std::nullopt); };
    chooser.open();
}

void DesktopUrlOpener::open(const std::string& url)
{
    cutefish::base::mimeapps::openUri(url);
}

static constexpr const char* kFileManagerService = "org.freedesktop.FileManager1";

bool DesktopUrlOpener::canRevealFolders()
{
    if (m_canReveal)
        return *m_canReveal;
    m_canReveal = false;
    cutefish::base::dbus::Connection* bus = cutefish::base::dbus::Connection::session();
    if (!bus)
        return false;
    const cutefish::base::dbus::Proxy daemon(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
    for (const char* method : {"ListNames", "ListActivatableNames"}) {
        const std::optional<std::vector<std::string>> names = daemon.call(method).value<std::vector<std::string>>();
        if (names && std::ranges::find(*names, kFileManagerService) != names->end()) {
            m_canReveal = true;
            break;
        }
    }
    return *m_canReveal;
}

void DesktopUrlOpener::revealFolder(const std::string& path)
{
    cutefish::base::dbus::Connection* bus = cutefish::base::dbus::Connection::session();
    if (!bus)
        return;
    const cutefish::base::dbus::Proxy proxy(bus, kFileManagerService, "/org/freedesktop/FileManager1",
                                            kFileManagerService);
    proxy.send("ShowFolders", std::vector<std::string>{cutefish::base::url::fromLocalFile(path)}, std::string());
}

void DesktopUrlOpener::revealFile(const std::string& path)
{
    cutefish::base::dbus::Connection* bus = cutefish::base::dbus::Connection::session();
    if (!bus)
        return;
    const cutefish::base::dbus::Proxy proxy(bus, kFileManagerService, "/org/freedesktop/FileManager1",
                                            kFileManagerService);
    proxy.send("ShowItems", std::vector<std::string>{cutefish::base::url::fromLocalFile(path)}, std::string());
}

} // namespace passwords::shell
