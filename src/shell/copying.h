// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <optional>
#include <string>

namespace passwords::shell {

struct Services;

// Copies the entry's field: the password and protected fields as secrets,
// which the clipboard guard clears again, the rest as plain text. Copying
// is not recorded as a use of the entry, which would rewrite the file (and
// have a sync tool upload it) for every copy. The toast's text, or nullopt
// when the entry or field is missing or empty.
std::optional<std::string> copyEntryField(Services& services, const model::Uuid& entry, const std::string& key);
// The entry's current one-time code, as a secret.
std::optional<std::string> copyVerificationCode(Services& services, const model::Uuid& entry);

} // namespace passwords::shell
