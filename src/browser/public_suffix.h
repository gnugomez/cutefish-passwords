// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>

// The Public Suffix List (publicsuffix.org): which parts of a domain name
// anyone may register under, so that "example.co.uk" is one site and
// "co.uk" is not.
namespace passwords::browser {

// Where distributions install the list.
inline constexpr std::string_view kSystemPublicSuffixList = "/usr/share/publicsuffix/public_suffix_list.dat";

class PublicSuffixList
{
public:
    // From the list's text. Rules written in Unicode are left out: hosts
    // are only ever looked up in their ASCII form, and a host with a
    // punycode label gets no answer at all (see registrableDomain()).
    static PublicSuffixList parse(std::string_view text);
    // Nullopt when the file cannot be read, is larger than a few megabytes
    // or holds no rule.
    static std::optional<PublicSuffixList> load(const std::string& path);

    size_t ruleCount() const { return m_rules.size() + m_wildcards.size() + m_exceptions.size(); }

    // The public suffix of a lower case ASCII domain name, by the list's
    // algorithm, the implicit "*" rule included; nullopt for an invalid
    // name, an IP address, a trailing dot or a punycode label.
    std::optional<std::string> publicSuffix(std::string_view host) const;
    // The public suffix and one label before it: the part of the name
    // that one party controls. Nullopt when publicSuffix() is, and when
    // the host is itself a public suffix.
    std::optional<std::string> registrableDomain(std::string_view host) const;

private:
    // The index of the label where the public suffix starts.
    std::optional<size_t> suffixStart(std::string_view host, size_t* labelCount) const;

    std::unordered_set<std::string> m_rules;
    // "*.ck" is kept as "ck".
    std::unordered_set<std::string> m_wildcards;
    // "!www.ck" is kept as "www.ck".
    std::unordered_set<std::string> m_exceptions;
};

} // namespace passwords::browser
