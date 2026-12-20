// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// Manifests for the native messaging host of the KeePassXC-Browser
// extension; the names and IDs below are that protocol's.

#include "browser/manifest.h"

#include "browser/protocol.h"

#include "base/file.h"
#include "base/json.h"

#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>

using cutefish::base::json::Value;

namespace passwords::browser {

static constexpr const char* kGeckoExtensionId = "keepassxc-browser@keepassxc.org";
static constexpr const char* kChromiumOrigins[] = {
    "chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/",
    "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/",
};
static constexpr size_t kMaxManifestBytes = 64 * 1024;

std::string installedHostPath()
{
    return PASSWORDS_BROWSER_HOST_PATH;
}

std::string manifestFileName()
{
    return std::string(protocol::kHostName) + ".json";
}

std::string manifestJson(BrowserFamily family, const std::string& hostPath)
{
    Value manifest = Value::object();
    manifest.insert("name", std::string(protocol::kHostName));
    manifest.insert("description", "Cutefish Passwords browser integration");
    manifest.insert("path", hostPath);
    manifest.insert("type", "stdio");
    Value::Array allowed;
    if (family == BrowserFamily::Gecko) {
        allowed.emplace_back(kGeckoExtensionId);
        manifest.insert("allowed_extensions", Value(std::move(allowed)));
    } else {
        for (const char* origin : kChromiumOrigins)
            allowed.emplace_back(origin);
        manifest.insert("allowed_origins", Value(std::move(allowed)));
    }
    return manifest.serialize(false) + "\n";
}

std::vector<BrowserLocation> defaultBrowserLocations(const std::string& home)
{
    const std::string config = home + "/.config";
    return {
        {"mozilla", BrowserFamily::Gecko, home + "/.mozilla/native-messaging-hosts"},
        {"torbrowser", BrowserFamily::Gecko,
         home + "/.local/share/torbrowser/tbb/x86_64/tor-browser/Browser/TorBrowser/Data/Browser/.mozilla/native-messaging-hosts"},
        {"chromium", BrowserFamily::Chromium, config + "/chromium/NativeMessagingHosts"},
        {"google-chrome", BrowserFamily::Chromium, config + "/google-chrome/NativeMessagingHosts"},
        {"brave", BrowserFamily::Chromium, config + "/BraveSoftware/Brave-Browser/NativeMessagingHosts"},
        {"vivaldi", BrowserFamily::Chromium, config + "/vivaldi/NativeMessagingHosts"},
        {"microsoft-edge", BrowserFamily::Chromium, config + "/microsoft-edge/NativeMessagingHosts"},
    };
}

static std::string manifestPath(const std::string& directory)
{
    return directory + "/" + manifestFileName();
}

std::optional<std::string> manifestHostPath(const std::string& directory)
{
    const std::string path = manifestPath(directory);
    struct stat status{};
    if (::stat(path.c_str(), &status) != 0 || !S_ISREG(status.st_mode) || size_t(status.st_size) > kMaxManifestBytes)
        return std::nullopt;
    const std::optional<std::string> text = cutefish::base::file::read(path);
    const std::optional<Value> json = text ? Value::parse(*text) : std::nullopt;
    if (!json || !json->isObject() || !(*json)["path"].isString())
        return std::nullopt;
    return (*json)["path"].toString();
}

static bool exists(const std::string& path)
{
    struct stat status{};
    return ::lstat(path.c_str(), &status) == 0;
}

InstallResult installManifest(const std::string& directory, BrowserFamily family, const std::string& hostPath,
                              bool replaceOther)
{
    if (directory.empty() || hostPath.empty() || hostPath.front() != '/')
        return InstallResult::Failed;
    const std::string path = manifestPath(directory);
    const std::string contents = manifestJson(family, hostPath);
    if (exists(path)) {
        const std::optional<std::string> current = cutefish::base::file::read(path);
        if (current && *current == contents)
            return InstallResult::Unchanged;
        const std::optional<std::string> owner = manifestHostPath(directory);
        if ((!owner || *owner != hostPath) && !replaceOther)
            return InstallResult::OwnedByAnother;
    }
    if (!cutefish::base::file::writeAtomically(path, contents))
        return InstallResult::Failed;
    ::chmod(path.c_str(), 0644);
    return InstallResult::Installed;
}

bool removeManifest(const std::string& directory, const std::string& hostPath)
{
    const std::string path = manifestPath(directory);
    if (!exists(path))
        return true;
    const std::optional<std::string> owner = manifestHostPath(directory);
    if (!owner || *owner != hostPath)
        return true;
    return ::unlink(path.c_str()) == 0 || errno == ENOENT;
}

} // namespace passwords::browser
