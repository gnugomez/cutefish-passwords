// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/public_suffix.h"

#include "browser/url_match.h"

#include <fstream>
#include <vector>

namespace passwords::browser {

static constexpr size_t kMaxListBytes = 8 * 1024 * 1024;

static std::string lowered(std::string_view text)
{
    std::string out(text);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z')
            c = char(c + 0x20);
    }
    return out;
}

static bool isAscii(std::string_view text)
{
    for (char c : text) {
        if (uint8_t(c) >= 0x80)
            return false;
    }
    return true;
}

PublicSuffixList PublicSuffixList::parse(std::string_view text)
{
    PublicSuffixList list;
    size_t start = 0;
    while (start < text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string_view::npos)
            end = text.size();
        std::string_view line = text.substr(start, end - start);
        start = end + 1;

        // A rule is the line's first word; comments start with "//".
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t'))
            line.remove_prefix(1);
        const size_t space = line.find_first_of(" \t\r");
        if (space != std::string_view::npos)
            line = line.substr(0, space);
        if (line.empty() || line.starts_with("//") || !isAscii(line))
            continue;

        std::string rule = lowered(line);
        if (rule.starts_with('!')) {
            rule.erase(0, 1);
            if (!rule.empty() && rule.find('*') == std::string::npos)
                list.m_exceptions.insert(rule);
        } else if (rule.starts_with("*.")) {
            rule.erase(0, 2);
            if (!rule.empty() && rule.find('*') == std::string::npos)
                list.m_wildcards.insert(rule);
        } else if (rule.find('*') == std::string::npos) {
            list.m_rules.insert(rule);
        }
    }
    return list;
}

std::optional<PublicSuffixList> PublicSuffixList::load(const std::string& path)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream)
        return std::nullopt;
    std::string text;
    char buffer[65536];
    while (stream.read(buffer, sizeof(buffer)) || stream.gcount() > 0) {
        text.append(buffer, size_t(stream.gcount()));
        if (text.size() > kMaxListBytes)
            return std::nullopt;
    }
    PublicSuffixList list = parse(text);
    if (list.ruleCount() == 0)
        return std::nullopt;
    return list;
}

std::optional<size_t> PublicSuffixList::suffixStart(std::string_view host, size_t* labelCount) const
{
    if (hostKind(host) != HostKind::Domain || host.ends_with('.'))
        return std::nullopt;

    // Offsets of each label's first character.
    std::vector<size_t> starts{0};
    for (size_t i = 0; i < host.size(); ++i) {
        if (host[i] == '.')
            starts.push_back(i + 1);
    }
    for (size_t start : starts) {
        if (host.substr(start).starts_with("xn--"))
            return std::nullopt;
    }
    *labelCount = starts.size();

    // An exception rule prevails over every other; its suffix drops the
    // rule's first label.
    for (size_t i = 0; i < starts.size(); ++i) {
        if (m_exceptions.contains(std::string(host.substr(starts[i]))))
            return i + 1;
    }
    // Otherwise the rule with the most labels, the implicit "*" when none
    // matches.
    for (size_t i = 0; i < starts.size(); ++i) {
        if (m_rules.contains(std::string(host.substr(starts[i]))))
            return i;
        if (i + 1 < starts.size() && m_wildcards.contains(std::string(host.substr(starts[i + 1]))))
            return i;
    }
    return starts.size() - 1;
}

std::optional<std::string> PublicSuffixList::publicSuffix(std::string_view host) const
{
    size_t labels = 0;
    const std::optional<size_t> start = suffixStart(host, &labels);
    if (!start)
        return std::nullopt;
    size_t offset = 0;
    for (size_t label = 0; label < *start; ++label)
        offset = host.find('.', offset) + 1;
    return std::string(host.substr(offset));
}

std::optional<std::string> PublicSuffixList::registrableDomain(std::string_view host) const
{
    size_t labels = 0;
    const std::optional<size_t> start = suffixStart(host, &labels);
    if (!start || *start == 0)
        return std::nullopt;
    size_t offset = 0;
    for (size_t label = 0; label + 1 < *start; ++label)
        offset = host.find('.', offset) + 1;
    return std::string(host.substr(offset));
}

} // namespace passwords::browser
