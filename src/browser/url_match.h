// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Which entries a web page is offered. This decides who gets a password,
// so every rule refuses rather than guesses:
//
// - Only http and https pages. A page's scheme must be the entry's, except
//   that an entry saved for http is offered to https on the same host; an
//   https entry is never offered to an http page. An entry URL without a
//   scheme means https.
// - Ports must agree: an entry with a port matches only that port; one
//   without matches only the page's default port.
// - The host must be the entry's host, or a subdomain of it within the
//   same registrable domain ("login.example.com" for "example.com"), the
//   latter only when a public suffix list is given and knows both names.
//   IP addresses, names with a trailing dot and names with a punycode label
//   match only exactly.
// - Any user name or password in either URL, any character outside
//   printable ASCII, a percent sign or a malformed host, port or IP
//   address, and every entry URL with a wildcard, refuses the match.
// - The path never restricts a match; it only ranks one.
namespace passwords::browser {

class PublicSuffixList;

enum class HostKind { Invalid, Domain, Ipv4, Ipv6 };

// A lower case host as a URL holds it: a domain name (letters, digits,
// hyphens and underscores in labels of 1 to 63 characters, an optional
// trailing dot), four decimal octets without leading zeros, or an IPv6
// address in brackets.
HostKind hostKind(std::string_view host);

struct Url
{
    // Lower case.
    std::string scheme;
    // Lower case; an IPv6 address keeps its brackets.
    std::string host;
    // -1 when the URL names none.
    int port = -1;
    // "/" when an http or https URL has none.
    std::string path;
    std::string query;
    std::string fragment;
    bool hasUserInfo = false;

    // The port, or the scheme's default; -1 when neither is known.
    int effectivePort() const;
    // scheme://host[:port], the port only when it is not the default.
    std::string origin() const;
};

// An absolute URL with an authority ("scheme://host..."), in printable
// ASCII and at most 8 KiB; nullopt otherwise.
std::optional<Url> parseUrl(std::string_view text);

// How well a URL fits a page, worst to best.
enum class Match {
    None,
    // A subdomain of the entry's host.
    Subdomain,
    // The same host, another path.
    Host,
    // The same host, and the page's path is within the entry's.
    Path,
    // The same URL, the fragment aside.
    Exact,
};

// `entryUrl` as written in an entry. A value wrapped in double quotes
// matches only the very same text as `pageUrl` (when `allowQuoted`, as
// for the additional URL fields).
Match matchUrl(std::string_view entryUrl, std::string_view pageUrl, const PublicSuffixList* suffixes,
               bool allowQuoted = false);

// The field prefix of an entry's additional URLs.
inline constexpr std::string_view kAdditionalUrlPrefix = "KP2A_URL";
// Another family of programs names them "URL-2", "URL-3" and so on.
inline constexpr std::string_view kNumberedUrlPrefix = "URL-";

// A field holding an additional URL: its key starts with
// kAdditionalUrlPrefix, or is kNumberedUrlPrefix followed by digits only.
// Other keys that start with "URL" ("URLs", "URL-old") are not taken: a
// field the user named so is not a promise to log in there.
bool isAdditionalUrlField(std::string_view key);

// The best match among the entry's URL field, its additional URL fields
// and the relying party of a passkey it holds.
Match matchEntry(const model::Entry& entry, std::string_view pageUrl, const PublicSuffixList* suffixes);

} // namespace passwords::browser
