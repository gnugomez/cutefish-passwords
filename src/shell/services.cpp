// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/services.h"

#include "app/preferences.h"
#include "app/service.h"
#include "app/session.h"

#include <algorithm>
#include <cctype>
#include <cstdint>

namespace passwords::shell {

static std::string lowered(std::string_view text)
{
    std::string result(text);
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    return result;
}

std::string instanceSuffix(const std::string& configPath)
{
    if (configPath.empty())
        return {};
    // FNV-1a: the same name for the same file on every run.
    uint64_t hash = 0xcbf29ce484222325ull;
    for (unsigned char c : configPath) {
        hash ^= c;
        hash *= 0x100000001b3ull;
    }
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string suffix;
    for (int shift = 60; shift >= 0; shift -= 4)
        suffix.push_back(kDigits[(hash >> shift) & 0xf]);
    return suffix;
}

std::string instanceServiceName(const std::string& configPath)
{
    if (configPath.empty())
        return app::Service::kName;
    return std::string(app::Service::kName) + ".Config_" + instanceSuffix(configPath);
}

std::optional<std::string> websiteAddress(const std::string& url)
{
    const size_t first = url.find_first_not_of(" \t\r\n");
    if (first == std::string::npos)
        return std::nullopt;
    const size_t last = url.find_last_not_of(" \t\r\n");
    const std::string trimmed = url.substr(first, last - first + 1);
    if (trimmed.find_first_of(" \t\r\n") != std::string::npos)
        return std::nullopt;
    const size_t colon = trimmed.find(':');
    const size_t slash = trimmed.find('/');
    const bool hasScheme = colon != std::string::npos && (slash == std::string::npos || colon < slash)
                           && trimmed.compare(colon, 3, "://") == 0;
    if (!hasScheme) {
        // A host with a port ("example.com:8080") has a colon but no scheme;
        // "mailto:" and the like have no "//".
        if (colon != std::string::npos && (slash == std::string::npos || colon < slash)) {
            const std::string_view after = std::string_view(trimmed).substr(colon + 1);
            const size_t digits = after.find_first_not_of("0123456789");
            const bool isPort = !after.empty() && digits != 0 && (digits == std::string_view::npos || after[digits] == '/');
            if (!isPort)
                return std::nullopt;
        }
        return "https://" + trimmed;
    }
    const std::string scheme = lowered(std::string_view(trimmed).substr(0, colon));
    if (scheme != "http" && scheme != "https")
        return std::nullopt;
    if (trimmed.size() == colon + 3)
        return std::nullopt;
    return trimmed;
}

app::Credentials rememberedCredentials(const Services& services, std::string password)
{
    const std::string& database = services.session.databasePath();
    const std::string keyFile = services.preferences.keyFilePath(database);
    std::optional<std::string> given;
    if (!password.empty() || keyFile.empty())
        given = std::move(password);
    app::Credentials credentials(std::move(given), keyFile);
    credentials.hardwareKey = services.preferences.hardwareKey(database);
    return credentials;
}

} // namespace passwords::shell
