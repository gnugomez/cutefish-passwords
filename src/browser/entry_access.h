// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/url_match.h"
#include "model/model.h"

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Which entries a browser may see, from what the file says: the per-entry
// site permissions and the options other programs keep in custom data, in
// the KeePassXC-Browser format so both programs read the same choices.
namespace passwords::browser {

class PublicSuffixList;

// An entry's custom data item holding its remembered site permissions, as
// compact JSON: {"Allow":[hosts],"Deny":[hosts],"Realm":""}.
inline constexpr std::string_view kSitePermissionsKey = "KeePassXC-Browser Settings";

namespace options {
// Custom data on entries ("true" or absent) and groups ("true", "false" or
// absent to inherit from the parent).
inline constexpr std::string_view HideEntry = "BrowserHideEntry";
inline constexpr std::string_view OnlyHttpAuth = "BrowserOnlyHttpAuth";
inline constexpr std::string_view NotHttpAuth = "BrowserNotHttpAuth";
inline constexpr std::string_view SkipAutoSubmit = "BrowserSkipAutoSubmit";
// On groups: the name of the one browser association that may see them.
inline constexpr std::string_view RestrictKey = "BrowserRestrictKey";
// Custom data on entries that another family of programs sets to "True" to
// keep the entry out of its autofill suggestions; any case of "true" hides
// the entry from the browser as well.
inline constexpr std::string_view DoNotSuggest = "KPEX_DoNotSuggestForAutoFill";
} // namespace options

struct SitePermissions
{
    std::vector<std::string> allowed;
    std::vector<std::string> denied;
    std::string realm;
};

// Nullopt when the entry has none or they do not parse.
std::optional<SitePermissions> sitePermissions(const model::Entry& entry);
std::string serializeSitePermissions(const SitePermissions& permissions);
// Moves the host to the allowed or the denied list.
void allowSite(SitePermissions& permissions, const std::string& host);
void denySite(SitePermissions& permissions, const std::string& host);

enum class Access { Unknown, Allowed, Denied };

// Allowed when the page's host, and the form's when there is one, are
// allowed; denied when either is denied.
Access siteAccess(const model::Entry& entry, std::string_view pageHost, std::string_view formHost);

// The entry's value of the option: its own custom data, else for groups
// the nearest group on its path that sets it.
std::optional<bool> groupOption(std::span<const model::Group* const> path, std::string_view key);

struct Candidate
{
    const model::Entry* entry = nullptr;
    const model::Group* group = nullptr;
    Match match = Match::None;
};

struct Visibility
{
    // The names of the browser associations the request proved it holds.
    std::vector<std::string> associations;
    model::Time now = 0;
    bool includeExpired = false;
    // A group whose entries, at any depth, the browser never sees: the
    // keyring's, where any program with keyring access can write a URL and
    // a user name. Null: none.
    model::Uuid excludedGroup;
};

// True when `uuid` is the excluded group, or a group or entry within it.
bool isExcluded(const model::Database& database, const model::Uuid& uuid, const model::Uuid& excludedGroup);

// Entries outside the recycle bin and the excluded group that the browser
// may see at all: not hidden (by either program's option), not restricted
// to another association, not expired.
bool isVisible(const model::Database& database, const model::Entry& entry, std::span<const model::Group* const> path,
               const Visibility& visibility);

// The entries offered for the page, best match first, then by title and
// UUID. HTTP authentication requests skip entries marked for forms only,
// and form requests skip those marked for HTTP authentication only.
std::vector<Candidate> loginCandidates(const model::Database& database, std::string_view pageUrl, bool httpAuth,
                                       const PublicSuffixList* suffixes, const Visibility& visibility);

// Visible entries holding a usable passkey for exactly this RP ID.
std::vector<Candidate> passkeyCandidates(const model::Database& database, std::string_view rpId,
                                         const Visibility& visibility);

} // namespace passwords::browser
