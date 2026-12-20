// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/passkey.h"
#include "model/model.h"

#include <optional>
#include <string>
#include <string_view>

// A passkey kept in an entry the way KeePassXC keeps it, so that either
// program can use one the other made in the same file.
namespace passwords::browser {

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

// Nullopt unless the entry has a credential ID, a relying party and a
// private key.
std::optional<passkey::Credential> readPasskey(const model::Entry& entry);

// The credential ID the entry answers to: the other programs' field first.
std::string passkeyCredentialId(const model::Entry& entry);
std::string passkeyUserName(const model::Entry& entry);

// Writes every field of the passkey, replacing any passkey the entry had,
// with the protection each field is stored with, and adds the tag. An
// entry without a user name takes the passkey's; one with another keeps
// its own (it may be the login of a password).
void writePasskey(model::Entry& entry, const passkey::Credential& credential);

// A new entry for the passkey: "<RP name> (Passkey)", the user name, the
// origin as its URL.
model::Entry newPasskeyEntry(const passkey::Credential& credential, std::string_view rpName, std::string_view origin);

} // namespace passwords::browser
