// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/entry_fields.h"
#include "browser/passkey.h"
#include "model/model.h"

#include <optional>
#include <string>
#include <string_view>

// A passkey in an entry by the fields of entry_fields.h: hasPasskey(),
// isPasskeyField(), passkeySummary() and removePasskey() are there.
namespace passwords::browser {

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
