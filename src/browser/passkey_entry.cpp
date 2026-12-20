// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "browser/passkey_entry.h"

#include <algorithm>

namespace passwords::browser {

// The entry icon the other program gives passkey entries.
static constexpr int kPasskeyIcon = 13;

bool hasPasskey(const model::Entry& entry)
{
    return std::any_of(entry.strings.begin(), entry.strings.end(), [](const model::StringField& field) {
        return field.key.starts_with(passkey_fields::Prefix);
    });
}

static bool flagValue(const model::Entry& entry, std::string_view key)
{
    const model::StringField* field = entry.field(key);
    if (!field)
        return true;
    return field->value == "1" || field->value == "true";
}

std::string passkeyCredentialId(const model::Entry& entry)
{
    if (const model::StringField* field = entry.field(passkey_fields::GeneratedUserId))
        return field->value;
    return std::string(entry.value(passkey_fields::CredentialId));
}

std::string passkeyUserName(const model::Entry& entry)
{
    if (const model::StringField* field = entry.field(passkey_fields::AlternativeUserName))
        return field->value;
    return std::string(entry.value(passkey_fields::UserName));
}

std::optional<passkey::Credential> readPasskey(const model::Entry& entry)
{
    passkey::Credential credential;
    credential.credentialId = passkeyCredentialId(entry);
    credential.privateKeyPem = entry.value(passkey_fields::PrivateKeyPem);
    credential.relyingParty = entry.value(passkey_fields::RelyingParty);
    credential.userHandle = entry.value(passkey_fields::UserHandle);
    credential.userName = passkeyUserName(entry);
    credential.backupEligible = flagValue(entry, passkey_fields::BackupEligible);
    credential.backupState = flagValue(entry, passkey_fields::BackupState);
    if (credential.credentialId.empty() || credential.privateKeyPem.empty() || credential.relyingParty.empty())
        return std::nullopt;
    return credential;
}

static void setField(model::Entry& entry, std::string_view key, std::string value, bool isProtected)
{
    for (model::StringField& field : entry.strings) {
        if (field.key == key) {
            field.value = std::move(value);
            field.isProtected = isProtected;
            return;
        }
    }
    entry.strings.push_back({std::string(key), std::move(value), isProtected});
}

void writePasskey(model::Entry& entry, const passkey::Credential& credential)
{
    std::erase_if(entry.strings, [](const model::StringField& field) {
        return field.key.starts_with(passkey_fields::Prefix) || field.key == passkey_fields::AlternativeUserName;
    });
    setField(entry, passkey_fields::UserName, credential.userName, false);
    setField(entry, passkey_fields::CredentialId, credential.credentialId, true);
    setField(entry, passkey_fields::PrivateKeyPem, credential.privateKeyPem, true);
    setField(entry, passkey_fields::RelyingParty, credential.relyingParty, false);
    setField(entry, passkey_fields::UserHandle, credential.userHandle, true);
    setField(entry, passkey_fields::BackupEligible, credential.backupEligible ? "1" : "0", false);
    setField(entry, passkey_fields::BackupState, credential.backupState ? "1" : "0", false);
    setField(entry, passkey_fields::AlternativeUserName, credential.userName, false);
    if (entry.value(model::fields::UserName).empty())
        entry.setValue(model::fields::UserName, credential.userName);
    if (std::find(entry.tags.begin(), entry.tags.end(), kPasskeyTag) == entry.tags.end())
        entry.tags.emplace_back(kPasskeyTag);
}

model::Entry newPasskeyEntry(const passkey::Credential& credential, std::string_view rpName, std::string_view origin)
{
    model::Entry entry;
    const std::string_view name = rpName.empty() ? std::string_view(credential.relyingParty) : rpName;
    entry.setValue(model::fields::Title, std::string(name) + " (Passkey)");
    entry.setValue(model::fields::UserName, credential.userName);
    entry.setValue(model::fields::Password, std::string(), true);
    entry.setValue(model::fields::Url, std::string(origin));
    entry.setValue(model::fields::Notes, std::string());
    entry.iconId = kPasskeyIcon;
    writePasskey(entry, credential);
    return entry;
}

} // namespace passwords::browser
