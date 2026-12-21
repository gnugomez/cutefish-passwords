// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/desktopservices.h"

#include "base/dbus.h"
#include "base/mime_apps.h"
#include "base/url.h"

#include <algorithm>

namespace passwords::shell {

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
