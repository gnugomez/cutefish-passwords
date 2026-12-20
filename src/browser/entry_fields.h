// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <optional>
#include <string>
#include <string_view>

// The entry fields the browser protocol gives a meaning to, by the names
// the programs sharing the file use. Plain model code, so the views can
// tell these fields apart without depending on the protocol.
namespace passwords::browser {

// The field prefix of an entry's additional URLs.
inline constexpr std::string_view kAdditionalUrlPrefix = "KP2A_URL";
// Another family of programs names them "URL-2", "URL-3" and so on.
inline constexpr std::string_view kNumberedUrlPrefix = "URL-";

// A field holding an additional URL: its key starts with
// kAdditionalUrlPrefix, or is kNumberedUrlPrefix followed by digits only.
// Other keys that start with "URL" ("URLs", "URL-old") are not taken: a
// field the user named so is not a promise to log in there.
bool isAdditionalUrlField(std::string_view key);

// The key for one more additional URL: kNumberedUrlPrefix and the number
// after the highest one the entry uses, from 2.
std::string nextAdditionalUrlKey(const model::Entry& entry);

// A passkey kept in an entry the way KeePassXC keeps it, so that either
// program can use one the other made in the same file.
namespace passkey_fields {
// Every field of a passkey starts with this.
inline constexpr std::string_view Prefix = "KPEX_PASSKEY";
inline constexpr std::string_view UserName = "KPEX_PASSKEY_USERNAME";
// Protected.
inline constexpr std::string_view CredentialId = "KPEX_PASSKEY_CREDENTIAL_ID";
// Protected; PKCS #8 PEM.
inline constexpr std::string_view PrivateKeyPem = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
inline constexpr std::string_view RelyingParty = "KPEX_PASSKEY_RELYING_PARTY";
// Protected.
inline constexpr std::string_view UserHandle = "KPEX_PASSKEY_USER_HANDLE";
// "1" or "true" when set; both are set by default.
inline constexpr std::string_view BackupEligible = "KPEX_PASSKEY_FLAG_BE";
inline constexpr std::string_view BackupState = "KPEX_PASSKEY_FLAG_BS";
// Written by other programs in place of the two above: when present it is
// the credential ID, and the user name.
inline constexpr std::string_view GeneratedUserId = "KPEX_PASSKEY_GENERATED_USER_ID";
// Unprotected. Also written here, with the user name, because a program
// adds it to every passkey entry lacking it on each save.
inline constexpr std::string_view AlternativeUserName = "KPXC_PASSKEY_USERNAME";
} // namespace passkey_fields

// The tag an entry with a passkey gets.
inline constexpr std::string_view kPasskeyTag = "Passkey";

// Any passkey field at all.
bool hasPasskey(const model::Entry& entry);
// One of the fields a passkey is kept in, which only the passkey's own
// operations change.
bool isPasskeyField(std::string_view key);

// What may be shown of an entry's passkey: never its keys.
struct PasskeySummary
{
    bool operator==(const PasskeySummary&) const = default;

    std::string relyingParty;
    std::string userName;
};

// Nullopt without a relying party.
std::optional<PasskeySummary> passkeySummary(const model::Entry& entry);

// Removes every passkey field and the passkey tag; false when there were
// none.
bool removePasskey(model::Entry& entry);

} // namespace passwords::browser
