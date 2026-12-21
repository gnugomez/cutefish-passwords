// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"
#include "vault/csv.h"
#include "vault/import.h"

#include "base/signal.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::ui {
class ConfirmDialog;
class Window;
}

namespace passwords::ui {
class ImportDialog;
class PasswordsWindow;
}

namespace passwords::shell {

struct Services;

// Imports into the open database and saves a copy of it. The import asks
// for a file; another database is asked its password, key file and
// hardware key and read off the loop, a CSV file is read whole (its
// columns asked when its header isn't known). The summary then says what
// will change, and only Import changes the database, in one edit that the
// next save writes with its backup. After a CSV file, removing it is
// offered: to the trash when there is one, else deleted.
class ImportController
{
public:
    // `trashDirectory` is the user's trash; empty: none, the file is
    // deleted instead.
    ImportController(ui::PasswordsWindow& window, Services& services, std::string trashDirectory);
    ~ImportController();

    ImportController(const ImportController&) = delete;
    ImportController& operator=(const ImportController&) = delete;

    // Over `parent`, or the main window when null. Only while unlocked.
    void start(cutefish::ui::Window* parent = nullptr);
    void saveCopy(cutefish::ui::Window* parent = nullptr);

    ui::ImportDialog* dialog() const { return m_dialog.get(); }
    cutefish::ui::ConfirmDialog* confirmation() const { return m_confirmation.get(); }

    // The field an imported verification code that isn't a key is kept in.
    static std::string invalidCodeField();

private:
    void openFile(const std::string& path);
    void openCsv(const std::string& text);
    void openDatabase();
    void readDatabase(const std::string& password);
    void chooseKeyFile();
    void listKeys();
    void preview(const std::vector<vault::ImportColumn>& columns, bool hasHeader);
    void plan(vault::ImportSource source);
    void apply(vault::DuplicatePolicy policy, size_t group);
    void offerRemoval();
    void reset();
    cutefish::ui::Window* parentWindow() const;

    ui::PasswordsWindow& m_window;
    Services& m_services;
    std::string m_trash;
    cutefish::ui::Window* m_parent = nullptr;
    std::unique_ptr<ui::ImportDialog> m_dialog;
    // To the dialog's signals: declared after it, so they go first.
    std::vector<cutefish::base::Subscription> m_dialogSubscriptions;
    std::unique_ptr<cutefish::ui::ConfirmDialog> m_confirmation;
    std::string m_path;
    bool m_csv = false;
    std::string m_keyFile;
    vault::CsvTable m_table;
    std::optional<vault::ImportPlan> m_plan;
    // The summary's targets: none for the new group, then the groups.
    std::vector<std::optional<model::Uuid>> m_targets;
    std::shared_ptr<char> m_alive = std::make_shared<char>();
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::shell
