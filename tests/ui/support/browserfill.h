// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"

#include <string>

namespace passwords::ui {
class PasswordsWindow;
}

namespace passwords::ui::testing {

// What the application layer does with an unlocked database, as far as the
// views see it: the sidebar's items, every entry as a row sorted by title,
// and the entry whose uuid is given, if any, selected and shown.
void showDatabase(PasswordsWindow& window, const model::Database& database, const model::Uuid& selected = {});
// The editor in place of the entry's details, as the caller starts an edit:
// the entry's data with every group of the database to choose from.
void editEntry(PasswordsWindow& window, const model::Database& database, const model::Uuid& uuid);
// The rows of the entries whose title or user name holds the text, ignoring
// ASCII case, with the matching empty state.
void filterRows(PasswordsWindow& window, const model::Database& database, const std::string& query);

} // namespace passwords::ui::testing
