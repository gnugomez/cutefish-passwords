// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/commands.h"
#include "app/session.h"
#include "app/sync.h"
#include "app/session_work.h"
#include "hardware/keys.h"
#include "ui/hardwarekeydialog.h"
#include "vault/storage.h"

#include <string>
#include <string_view>
#include <vector>

// The sentences the controllers show, translated.
namespace passwords::shell {

// `hardwareKey`: a hardware key was part of the attempt.
std::string unlockErrorText(app::UnlockError error, bool hardwareKey = false);
// A quieter second line under the message; empty when there is none.
// `hardwareKeysSupported`: this build can use hardware keys.
std::string unlockErrorHint(app::UnlockError error, bool hardwareKey = false, bool hardwareKeysSupported = true);
std::string createFailureText(const app::CreateFailure& failure);
// Why a save failed, for the toast that offers to retry.
std::string saveFailureText(vault::StorageError error);
std::string saveFailureText(const app::SaveFailure& failure);
// Why a sync failed, in a sentence or two; what the command wrote is
// shown apart.
std::string syncErrorText(const app::SyncError& error);
// Why a sync command was refused.
std::string commandProblemText(app::CommandProblem problem);
// Why a new password or key file was not saved; what opened the database
// before still does.
std::string keyChangeFailureText(const app::KeyChangeResult& result);
// A key change that was not saved and may have reached the file: the key
// file made for it is kept, at `keyFile`.
std::string keptKeyFileText(const app::KeyChangeResult& result, const std::string& keyFile);
// While work waits for a touch of the hardware key.
std::string touchKeyText();
// What waits for the hardware key to be plugged in.
std::string keyWaitText(app::KeyWait wait);
// "Key 12345678, slot 2", or "Any key, slot 2" without a serial number.
std::string hardwareKeyName(const hardware::KeySlot& key);
// Each slot set up for challenge-response, in the order listed; a slot that
// needs a touch says so.
std::vector<ui::KeyChoice> hardwareKeyChoices(const std::vector<hardware::KeyInfo>& keys);

// "Password copied." and, when it will be, when it is cleared again.
std::string copiedText(std::string_view fieldKey, bool secret, int clearAfterSeconds);
std::string codeCopiedText(int clearAfterSeconds);

// What a row in Security says is wrong with its password.
std::string securityIssueText(bool weak, size_t reusedBy);
// Under the list's heading: "5 Items", or in Security "2 Recommendations".
std::string listCountText(size_t count, bool recommendations);

} // namespace passwords::shell
