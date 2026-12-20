// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/texts.h"

#include "model/model.h"

#include "base/i18n.h"

using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

namespace passwords::shell {

std::string unlockErrorText(app::UnlockError error)
{
    switch (error) {
    case app::UnlockError::WrongKey:
        return tr("The password or key file is not correct.");
    case app::UnlockError::UnreadableFile:
        return tr("The database file can’t be read.");
    case app::UnlockError::UnreadableKeyFile:
        return tr("The key file can’t be read.");
    case app::UnlockError::UnsupportedFormat:
        return tr("This file isn’t a database in a format Passwords can open.");
    case app::UnlockError::Corrupted:
        return tr("The database file is damaged.");
    case app::UnlockError::OlderVersion:
        return tr("This database was saved in an older format version. Convert it to version 4 in the app that "
                  "wrote it, then open it here.");
    }
    return tr("The database can’t be opened.");
}

std::string unlockErrorHint(app::UnlockError error)
{
    if (error != app::UnlockError::WrongKey)
        return {};
    // Nothing in the file tells a wrong password from a missing hardware key.
    return tr("A database that other devices also open with a hardware key can’t be opened here yet.");
}

std::string saveFailureText(vault::StorageError error)
{
    switch (error) {
    case vault::StorageError::NotFound:
        return tr("Changes can’t be saved: the database’s folder is gone.");
    case vault::StorageError::PermissionDenied:
        return tr("Changes can’t be saved: writing the database file isn’t allowed.");
    default:
        return tr("Changes can’t be saved to the database file.");
    }
}

std::string createFailureText(const app::CreateFailure& failure)
{
    if (failure.keyFileUnreadable)
        return tr("The database can’t be created: the key file can’t be read.");
    switch (failure.error) {
    case vault::StorageError::PermissionDenied:
        return tr("The database can’t be created: writing to that folder isn’t allowed.");
    case vault::StorageError::Changed:
        return tr("The database can’t be created: a file with that name is already there.");
    default:
        return tr("The database can’t be created there.");
    }
}

static std::string clearedText(int seconds)
{
    return trn("It will be cleared from the clipboard in {n} second.",
               "It will be cleared from the clipboard in {n} seconds.", uint64_t(seconds));
}

std::string copiedText(std::string_view fieldKey, bool secret, int clearAfterSeconds)
{
    std::string text;
    if (fieldKey == model::fields::Password)
        text = tr("Password copied.");
    else if (fieldKey == model::fields::UserName)
        text = tr("User name copied.");
    else if (fieldKey == model::fields::Url)
        text = tr("Website copied.");
    else
        text = format(tr("“{field}” copied."), {{"field", fieldKey}});
    if (secret && clearAfterSeconds > 0)
        text += " " + clearedText(clearAfterSeconds);
    return text;
}

std::string codeCopiedText(int clearAfterSeconds)
{
    std::string text = tr("Verification code copied.");
    if (clearAfterSeconds > 0)
        text += " " + clearedText(clearAfterSeconds);
    return text;
}

} // namespace passwords::shell

namespace passwords::shell {

std::string securityIssueText(bool weak, size_t reusedBy)
{
    if (weak && reusedBy > 0)
        return tr("Easily guessed and reused password");
    if (reusedBy > 0)
        return tr("Reused password");
    return tr("Easily guessed password");
}

std::string listCountText(size_t count, bool recommendations)
{
    if (recommendations)
        return trn("{n} Recommendation", "{n} Recommendations", uint64_t(count));
    return trn("{n} Item", "{n} Items", uint64_t(count));
}

} // namespace passwords::shell
