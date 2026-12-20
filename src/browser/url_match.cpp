// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/url_match.h"

#include "browser/passkey_entry.h"
#include "browser/public_suffix.h"

#include <algorithm>
#include <charconv>

namespace passwords::browser {

static constexpr size_t kMaxUrlBytes = 8 * 1024;

static bool isDigit(char c)
{
    return c >= '0' && c <= '9';
}

static bool isLabelCharacter(char c)
{
    return (c >= 'a' && c <= 'z') || isDigit(c) || c == '-' || c == '_';
}

static std::optional<int> parseDecimal(std::string_view text, int max)
{
    if (text.empty() || text.size() > 5)
        return std::nullopt;
    for (char c : text) {
        if (!isDigit(c))
            return std::nullopt;
    }
    int value = 0;
    std::from_chars(text.data(), text.data() + text.size(), value);
    if (value > max)
        return std::nullopt;
    return value;
}

static bool isIpv4(std::string_view host)
{
    int parts = 0;
    size_t start = 0;
    while (true) {
        const size_t dot = host.find('.', start);
        const std::string_view part = host.substr(start, dot == std::string_view::npos ? std::string_view::npos : dot - start);
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0') || !parseDecimal(part, 255))
            return false;
        ++parts;
        if (dot == std::string_view::npos)
            break;
        start = dot + 1;
    }
    return parts == 4;
}

static bool isIpv6(std::string_view host)
{
    if (host.size() < 4 || host.front() != '[' || host.back() != ']')
        return false;
    const std::string_view inner = host.substr(1, host.size() - 2);
    int groups = 0;
    int compressions = 0;
    size_t i = 0;
    while (i < inner.size()) {
        if (inner.substr(i).starts_with("::")) {
            ++compressions;
            i += 2;
            continue;
        }
        if (inner[i] == ':') {
            if (i == 0)
                return false;
            ++i;
            continue;
        }
        size_t end = i;
        while (end < inner.size() && inner[end] != ':')
            ++end;
        const std::string_view group = inner.substr(i, end - i);
        if (group.find('.') != std::string_view::npos) {
            // An embedded IPv4 address ends the address and counts as two groups.
            if (end != inner.size() || !isIpv4(group))
                return false;
            groups += 2;
        } else {
            if (group.empty() || group.size() > 4)
                return false;
            for (char c : group) {
                if (!isDigit(c) && !(c >= 'a' && c <= 'f'))
                    return false;
            }
            ++groups;
        }
        i = end;
    }
    if (compressions > 1 || (inner.ends_with(":") && !inner.ends_with("::")))
        return false;
    return compressions == 1 ? groups < 8 : groups == 8;
}

HostKind hostKind(std::string_view host)
{
    if (host.empty() || host.size() > 254)
        return HostKind::Invalid;
    if (host.front() == '[')
        return isIpv6(host) ? HostKind::Ipv6 : HostKind::Invalid;

    std::string_view name = host;
    if (name.ends_with('.'))
        name.remove_suffix(1);
    if (name.empty() || name.size() > 253)
        return HostKind::Invalid;
    // Something that looks like a number is an IPv4 address or nothing:
    // browsers read "1.2.3" and "0x7f.1" as addresses too.
    const bool numeric = std::all_of(name.begin(), name.end(), [](char c) { return isDigit(c) || c == '.'; });
    const size_t lastDot = name.rfind('.');
    const std::string_view lastLabel = lastDot == std::string_view::npos ? name : name.substr(lastDot + 1);
    const bool lastNumeric = !lastLabel.empty()
            && (std::all_of(lastLabel.begin(), lastLabel.end(), isDigit) || lastLabel.starts_with("0x"));
    if (numeric || lastNumeric)
        return host == name && isIpv4(name) ? HostKind::Ipv4 : HostKind::Invalid;

    size_t start = 0;
    while (start <= name.size()) {
        size_t dot = name.find('.', start);
        if (dot == std::string_view::npos)
            dot = name.size();
        const std::string_view label = name.substr(start, dot - start);
        if (label.empty() || label.size() > 63 || !std::all_of(label.begin(), label.end(), isLabelCharacter))
            return HostKind::Invalid;
        start = dot + 1;
    }
    return HostKind::Domain;
}

static int defaultPort(std::string_view scheme)
{
    if (scheme == "https")
        return 443;
    if (scheme == "http")
        return 80;
    return -1;
}

int Url::effectivePort() const
{
    return port >= 0 ? port : defaultPort(scheme);
}

std::string Url::origin() const
{
    std::string out = scheme + "://" + host;
    if (port >= 0 && port != defaultPort(scheme))
        out += ":" + std::to_string(port);
    return out;
}

std::optional<Url> parseUrl(std::string_view text)
{
    if (text.empty() || text.size() > kMaxUrlBytes)
        return std::nullopt;
    for (char c : text) {
        if (uint8_t(c) <= 0x20 || uint8_t(c) >= 0x7f || c == '\\')
            return std::nullopt;
    }

    Url url;
    const size_t schemeEnd = text.find("://");
    if (schemeEnd == std::string_view::npos || schemeEnd == 0)
        return std::nullopt;
    for (size_t i = 0; i < schemeEnd; ++i) {
        char c = text[i];
        if (c >= 'A' && c <= 'Z')
            c = char(c + 0x20);
        const bool allowed = (c >= 'a' && c <= 'z') || (i > 0 && (isDigit(c) || c == '+' || c == '-' || c == '.'));
        if (!allowed)
            return std::nullopt;
        url.scheme.push_back(c);
    }

    std::string_view rest = text.substr(schemeEnd + 3);
    const size_t authorityEnd = rest.find_first_of("/?#");
    std::string_view authority = rest.substr(0, authorityEnd);
    rest = authorityEnd == std::string_view::npos ? std::string_view() : rest.substr(authorityEnd);

    const size_t at = authority.rfind('@');
    if (at != std::string_view::npos) {
        url.hasUserInfo = true;
        authority.remove_prefix(at + 1);
    }

    std::string_view host = authority;
    std::string_view port;
    bool hasPort = false;
    if (authority.starts_with('[')) {
        const size_t close = authority.find(']');
        if (close == std::string_view::npos)
            return std::nullopt;
        host = authority.substr(0, close + 1);
        const std::string_view after = authority.substr(close + 1);
        if (!after.empty()) {
            if (after.front() != ':')
                return std::nullopt;
            port = after.substr(1);
            hasPort = true;
        }
    } else {
        const size_t colon = authority.find(':');
        if (colon != std::string_view::npos) {
            host = authority.substr(0, colon);
            port = authority.substr(colon + 1);
            hasPort = true;
        }
    }
    if (hasPort) {
        const std::optional<int> value = parseDecimal(port, 65535);
        if (!value)
            return std::nullopt;
        url.port = *value;
    }

    url.host.assign(host);
    for (char& c : url.host) {
        if (c >= 'A' && c <= 'Z')
            c = char(c + 0x20);
    }
    if (hostKind(url.host) == HostKind::Invalid)
        return std::nullopt;

    const size_t fragmentStart = rest.find('#');
    if (fragmentStart != std::string_view::npos) {
        url.fragment.assign(rest.substr(fragmentStart + 1));
        rest = rest.substr(0, fragmentStart);
    }
    const size_t queryStart = rest.find('?');
    if (queryStart != std::string_view::npos) {
        url.query.assign(rest.substr(queryStart + 1));
        rest = rest.substr(0, queryStart);
    }
    url.path.assign(rest);
    if (url.path.empty() && defaultPort(url.scheme) > 0)
        url.path = "/";
    return url;
}

static bool isWebScheme(std::string_view scheme)
{
    return scheme == "http" || scheme == "https";
}

static Match matchHost(const Url& entry, const Url& page, const PublicSuffixList* suffixes)
{
    if (!isWebScheme(entry.scheme) || !isWebScheme(page.scheme) || entry.hasUserInfo || page.hasUserInfo)
        return Match::None;
    if (entry.scheme == "https" && page.scheme == "http")
        return Match::None;
    if (entry.port >= 0) {
        if (entry.port != page.effectivePort())
            return Match::None;
    } else if (page.effectivePort() != defaultPort(page.scheme)) {
        return Match::None;
    }

    if (entry.host == page.host)
        return Match::Host;
    if (!suffixes || hostKind(entry.host) != HostKind::Domain || hostKind(page.host) != HostKind::Domain)
        return Match::None;
    if (!page.host.ends_with("." + entry.host))
        return Match::None;
    const std::optional<std::string> pageSite = suffixes->registrableDomain(page.host);
    const std::optional<std::string> entrySite = suffixes->registrableDomain(entry.host);
    if (!pageSite || !entrySite || *pageSite != *entrySite)
        return Match::None;
    return Match::Subdomain;
}

static bool pathContains(std::string_view outer, std::string_view inner)
{
    if (!inner.starts_with(outer))
        return false;
    return outer.ends_with('/') || inner.size() == outer.size() || inner[outer.size()] == '/';
}

Match matchUrl(std::string_view entryUrl, std::string_view pageUrl, const PublicSuffixList* suffixes, bool allowQuoted)
{
    const std::optional<Url> page = parseUrl(pageUrl);
    if (!page || entryUrl.empty())
        return Match::None;

    if (entryUrl.size() >= 2 && entryUrl.front() == '"' && entryUrl.back() == '"') {
        if (!allowQuoted)
            return Match::None;
        const std::string_view exact = entryUrl.substr(1, entryUrl.size() - 2);
        const std::optional<Url> entry = parseUrl(exact);
        if (!entry || exact != pageUrl || matchHost(*entry, *page, nullptr) != Match::Host)
            return Match::None;
        return Match::Exact;
    }
    if (entryUrl.find('*') != std::string_view::npos)
        return Match::None;

    std::string written(entryUrl);
    if (written.find("://") == std::string::npos)
        written = "https://" + written;
    const std::optional<Url> entry = parseUrl(written);
    if (!entry)
        return Match::None;

    const Match host = matchHost(*entry, *page, suffixes);
    if (host != Match::Host)
        return host;
    if (entry->scheme == page->scheme && entry->path == page->path && entry->query == page->query)
        return Match::Exact;
    if (entry->path != "/" && pathContains(entry->path, page->path))
        return Match::Path;
    return Match::Host;
}

bool isAdditionalUrlField(std::string_view key)
{
    if (key.starts_with(kAdditionalUrlPrefix))
        return true;
    if (!key.starts_with(kNumberedUrlPrefix) || key.size() == kNumberedUrlPrefix.size())
        return false;
    const std::string_view number = key.substr(kNumberedUrlPrefix.size());
    return std::all_of(number.begin(), number.end(), [](char c) { return c >= '0' && c <= '9'; });
}

Match matchEntry(const model::Entry& entry, std::string_view pageUrl, const PublicSuffixList* suffixes)
{
    Match best = matchUrl(entry.value(model::fields::Url), pageUrl, suffixes);
    for (const model::StringField& field : entry.strings) {
        if (best == Match::Exact)
            break;
        Match match = Match::None;
        if (isAdditionalUrlField(field.key))
            match = matchUrl(field.value, pageUrl, suffixes, true);
        else if (field.key == passkey_fields::RelyingParty)
            match = matchUrl(field.value, pageUrl, suffixes);
        best = std::max(best, match);
    }
    return best;
}

} // namespace passwords::browser
