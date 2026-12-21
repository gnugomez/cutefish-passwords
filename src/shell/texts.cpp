// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/texts.h"

#include "model/model.h"

#include "base/i18n.h"

using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

namespace passwords::shell {

std::string unlockErrorText(app::UnlockError error, bool hardwareKey)
{
    switch (error) {
    case app::UnlockError::WrongKey:
        if (hardwareKey)
            return tr("The password, key file or hardware key is not correct.");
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
    case app::UnlockError::HardwareKeyMissing:
        return tr("Insert your hardware key.");
    case app::UnlockError::HardwareKeyNotSetUp:
        return tr("Your hardware key has no challenge-response set up in that slot.");
    case app::UnlockError::HardwareKeyNotTouched:
        return tr("The hardware key wasn’t touched in time.");
    case app::UnlockError::HardwareKeyCancelled:
        return tr("Unlocking was canceled.");
    case app::UnlockError::HardwareKeyDenied:
        return tr("Passwords isn’t allowed to use the hardware key.");
    case app::UnlockError::HardwareKeyFailed:
        return tr("The hardware key didn’t answer. Plug it in again and try once more.");
    case app::UnlockError::HardwareKeyUnsupported:
        return tr("This copy of Passwords can’t use hardware keys.");
    case app::UnlockError::HardwareKeyOther:
        return tr("This hardware key doesn’t belong to the database.");
    case app::UnlockError::HeavierCopy:
        return tr("This copy was saved with much stronger key settings than the open database. Lock the database "
                  "and unlock it to read it.");
    }
    return tr("The database can’t be opened.");
}

std::string unlockErrorHint(app::UnlockError error, bool hardwareKey, bool hardwareKeysSupported)
{
    switch (error) {
    case app::UnlockError::WrongKey:
        if (hardwareKey)
            return {};
        // Nothing in the file tells a wrong password from a missing hardware key.
        if (!hardwareKeysSupported)
            return tr("A database that other devices also open with a hardware key can’t be opened by this copy "
                      "of Passwords.");
        return tr("If other devices also open it with a hardware key, choose Use a Hardware Key.");
    case app::UnlockError::HardwareKeyMissing:
        return tr("Unlocking goes on as soon as the key is plugged in.");
    case app::UnlockError::HardwareKeyNotSetUp:
        return tr("Set up HMAC-SHA1 challenge-response in the slot with your key’s management tool, or choose the "
                  "other slot.");
    case app::UnlockError::HardwareKeyDenied:
        return tr("The system lets you use a key that shows its smart card interface. Turn that interface on with "
                  "your key’s management tool, or add a device rule for the key.");
    default:
        return {};
    }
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

std::string saveFailureText(const app::SaveFailure& failure)
{
    if (failure.error == vault::StorageError::NotRestored) {
        if (failure.keptCopy.empty())
            return tr("Changes can’t be saved, and the database file may be damaged. Your changes are kept while "
                      "the database stays unlocked.");
        return format(tr("Changes can’t be saved, and the database file may be damaged. Its previous version is "
                         "kept at {path}."),
                      {{"path", failure.keptCopy}});
    }
    if (failure.error == vault::StorageError::TooLarge)
        return tr("Changes can’t be saved: the database would be too large to open again.");
    if (failure.heavierCopy)
        return tr("Changes can’t be saved: the database file was saved elsewhere with much stronger key settings. "
                  "Lock the database and unlock it to read them.");
    if (!failure.keyFailure)
        return saveFailureText(failure.error);
    switch (*failure.keyFailure) {
    case app::UnlockError::HardwareKeyMissing:
        return tr("Insert your hardware key to save your changes. They are kept until then.");
    case app::UnlockError::HardwareKeyNotTouched:
    case app::UnlockError::HardwareKeyCancelled:
        return tr("Your changes aren’t saved yet: touch your hardware key when asked.");
    case app::UnlockError::HardwareKeyOther:
        return tr("The hardware key plugged in isn’t this database’s. Insert its key to save your changes.");
    default:
        return tr("Changes can’t be saved: the hardware key didn’t answer. They are kept until it does.");
    }
}

std::string syncErrorText(const app::SyncError& error)
{
    switch (error.kind) {
    case app::SyncError::Kind::NotSetUp:
        return tr("Enter both sync commands first.");
    case app::SyncError::Kind::NoFolder:
        return tr("No private folder could be made for the download.");
    case app::SyncError::Kind::NoFile:
        return tr("The download command ended without writing the file. Check that it writes to {file}.");
    case app::SyncError::Kind::Unreadable:
        if (error.unlockError && app::isHardwareKeyError(*error.unlockError))
            return format(tr("The downloaded copy needs the hardware key: {reason}"),
                          {{"reason", unlockErrorText(*error.unlockError, true)}});
        if (error.unlockError == app::UnlockError::WrongKey)
            return tr("The downloaded copy doesn’t open with this database’s password and key. Nothing was "
                      "uploaded.");
        if (error.unlockError == app::UnlockError::HeavierCopy)
            return tr("The downloaded copy was saved with much stronger key settings than this database. Lock the "
                      "database and unlock it, then sync again. Nothing was uploaded.");
        return tr("The downloaded file isn’t a database this app can open. Nothing was uploaded.");
    case app::SyncError::Kind::OtherDatabase:
        return tr("The downloaded copy is another database, though it opens with this one’s password. Nothing was "
                  "merged or uploaded.");
    case app::SyncError::Kind::NotSaved:
        return format(tr("{reason} Nothing was uploaded."), {{"reason", saveFailureText(error.saveFailure)}});
    case app::SyncError::Kind::Command:
        break;
    }
    const app::CommandOutcome& command = error.command;
    const bool upload = error.upload;
    switch (command.kind) {
    case app::CommandOutcome::Kind::NotStarted:
        return format(upload ? tr("The upload command couldn’t start: {reason}.")
                             : tr("The download command couldn’t start: {reason}. Nothing was uploaded."),
                      {{"reason", command.detail}});
    case app::CommandOutcome::Kind::TimedOut:
        return upload ? tr("The upload command took too long and was stopped.")
                      : tr("The download command took too long and was stopped. Nothing was uploaded.");
    case app::CommandOutcome::Kind::Killed:
        return format(upload ? tr("The upload command was stopped by signal {signal}.")
                             : tr("The download command was stopped by signal {signal}. Nothing was uploaded."),
                      {{"signal", std::to_string(command.exitCode)}});
    case app::CommandOutcome::Kind::Cancelled:
        return tr("The sync was stopped.");
    case app::CommandOutcome::Kind::Exited:
        break;
    }
    return format(upload ? tr("The upload command failed with exit status {status}.")
                         : tr("The download command failed with exit status {status}. Nothing was uploaded."),
                  {{"status", std::to_string(command.exitCode)}});
}

std::string commandProblemText(app::CommandProblem problem)
{
    switch (problem) {
    case app::CommandProblem::None:
    case app::CommandProblem::Empty:
        break;
    case app::CommandProblem::SeveralLines:
        return tr("A command is a single line.");
    case app::CommandProblem::OpenQuote:
        return tr("A quote is not closed.");
    case app::CommandProblem::TrailingBackslash:
        return tr("The command ends with a lone backslash.");
    case app::CommandProblem::NoFile:
        return tr("The command needs {file}, where the database file goes.");
    }
    return {};
}

std::string keyChangeFailureText(const app::KeyChangeResult& result)
{
    if (result.wrongPassword)
        return tr("This is not the password the database opens with now. Nothing was changed.");
    if (result.keyError)
        return unlockErrorText(*result.keyError, app::isHardwareKeyError(*result.keyError));
    if (!result.previousKeyHolds) {
        if (result.saveFailure)
            return format(tr("{reason} The database may open only with the new protection now."),
                          {{"reason", saveFailureText(*result.saveFailure)}});
        return tr("The database locked while the change was saved. It may open only with the new protection now.");
    }
    if (result.saveFailure)
        return format(tr("{reason} The database still opens as before."),
                      {{"reason", saveFailureText(*result.saveFailure)}});
    if (result.locked)
        return tr("The database locked before the change was saved. It still opens as before.");
    return tr("The change couldn’t be made. The database still opens as before.");
}

std::string keptKeyFileText(const app::KeyChangeResult& result, const std::string& keyFile)
{
    return format(tr("{reason} Keep the new key file “{path}”: the database may need it."),
                  {{"reason", keyChangeFailureText(result)}, {"path", keyFile}});
}

std::string touchKeyText()
{
    return tr("Touch your hardware key.");
}

std::string keyWaitText(app::KeyWait wait)
{
    switch (wait) {
    case app::KeyWait::Save:
        return tr("Insert your hardware key to save your changes. They are kept until then.");
    case app::KeyWait::Changes:
        return tr("Changes made on another device are waiting for your hardware key.");
    case app::KeyWait::None:
        break;
    }
    return {};
}

std::string hardwareKeyName(const hardware::KeySlot& key)
{
    if (key.serial == 0)
        return format(tr("Any key, slot {slot}"), {{"slot", std::to_string(key.slot)}});
    return format(tr("Key {serial}, slot {slot}"),
                  {{"serial", std::to_string(key.serial)}, {"slot", std::to_string(key.slot)}});
}

std::vector<ui::KeyChoice> hardwareKeyChoices(const std::vector<hardware::KeyInfo>& keys)
{
    std::vector<ui::KeyChoice> choices;
    for (const hardware::KeyInfo& key : keys) {
        for (const hardware::SlotInfo& slot : key.slots) {
            if (!slot.challengeResponse)
                continue;
            const hardware::KeySlot chosen{key.serial, slot.number};
            std::string label = hardwareKeyName(chosen);
            if (slot.needsTouch)
                label = format(tr("{key} (touch)"), {{"key", label}});
            choices.push_back({chosen, std::move(label)});
        }
    }
    return choices;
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
