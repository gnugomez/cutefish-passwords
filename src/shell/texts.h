// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/session.h"
#include "app/session_work.h"
#include "vault/storage.h"

#include <string>
#include <string_view>

// The sentences the controllers show, translated.
namespace passwords::shell {

std::string unlockErrorText(app::UnlockError error);
// A quieter second line under the message; empty when there is none.
std::string unlockErrorHint(app::UnlockError error);
std::string createFailureText(const app::CreateFailure& failure);
// Why a save failed, for the toast that offers to retry.
std::string saveFailureText(vault::StorageError error);

// "Password copied." and, when it will be, when it is cleared again.
std::string copiedText(std::string_view fieldKey, bool secret, int clearAfterSeconds);
std::string codeCopiedText(int clearAfterSeconds);

// What a row in Security says is wrong with its password.
std::string securityIssueText(bool weak, size_t reusedBy);
// Under the list's heading: "5 Items", or in Security "2 Recommendations".
std::string listCountText(size_t count, bool recommendations);

} // namespace passwords::shell
