// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <optional>
#include <string>
#include <vector>

// The native messaging manifests that tell browsers where the host is.
namespace passwords::browser {

enum class BrowserFamily {
    // Manifests naming the extensions allowed by their ID.
    Gecko,
    // Manifests naming them by their origin.
    Chromium,
};

struct BrowserLocation
{
    // A stable identifier for settings, taken from the directory's name;
    // what to call it on screen is the caller's choice.
    std::string id;
    BrowserFamily family;
    // The directory the browser reads manifests from.
    std::string directory;
};

// Where the build installs the host program.
std::string installedHostPath();

// The manifest file's name: the host's name and ".json".
std::string manifestFileName();
std::string manifestJson(BrowserFamily family, const std::string& hostPath);

// The usual manifest directories of the browsers the extension supports,
// under the given home directory.
std::vector<BrowserLocation> defaultBrowserLocations(const std::string& home);

enum class InstallResult {
    Installed,
    // Already there, as it would be written.
    Unchanged,
    // A manifest for another host program is there and was left alone.
    OwnedByAnother,
    Failed,
};

// The host program a manifest in `directory` names, nullopt when there is
// none or it cannot be read.
std::optional<std::string> manifestHostPath(const std::string& directory);

// Writes the manifest into `directory`, creating it. A manifest naming
// another program is replaced only with `replaceOther`.
InstallResult installManifest(const std::string& directory, BrowserFamily family, const std::string& hostPath,
                              bool replaceOther = false);
// Removes the manifest if it names `hostPath`; true when none is left
// that does.
bool removeManifest(const std::string& directory, const std::string& hostPath);

} // namespace passwords::browser
