// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/hardwarekeydialog.h"
#include "vault/import.h"

#include "base/signal.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::ui {
class DialogWindow;
class Window;
}

namespace passwords::ui {

// A row of the mapping step's preview: what the item would be called, and
// its user name with the password masked.
struct ImportPreviewRow
{
    bool operator==(const ImportPreviewRow&) const = default;

    std::string title;
    std::string detail;
};

// What the summary shows before anything is written.
struct ImportSummary
{
    size_t additions = 0;
    size_t duplicates = 0;
    // Of the duplicates, those whose password differs.
    size_t differing = 0;
    // Each problem as a line to show.
    std::vector<std::string> problems;
    // The items that can't be imported.
    size_t problemCount = 0;
    // Where the items can go; the first is a new group.
    std::vector<std::string> groups;
    // Passkeys can't come from it.
    bool fromCsv = false;
};

// The import, step by step in one dialog over the main window: the
// password, key file and hardware key of another database; for a CSV file
// whose header isn't known, what each column holds, with a preview whose
// passwords are masked; then the summary of what will be added, what is
// there already and what can't be imported, the target group and what to
// do with items already there. Nothing is told as accepted before Import.
// Escape or Cancel rejects.
// Names: "import:password", "import:keyFile" (the button; its row's detail
// "import:keyFileDetail"), "import:hardwareKey", "import:problem",
// "import:open"; "import:column:<index>", "import:hasHeader",
// "import:preview", "import:continue"; "import:additions",
// "import:duplicates", "import:invalid", "import:policy", "import:group",
// "import:problems", "import:passkeys", "import:import"; "import:cancel"
// on each step.
class ImportDialog
{
public:
    // `fileName` names the file in the steps' texts.
    ImportDialog(cutefish::ui::Window* parent, std::string fileName);
    ~ImportDialog();

    ImportDialog(const ImportDialog&) = delete;
    ImportDialog& operator=(const ImportDialog&) = delete;

    void showCredentials(bool hardwareKeys);
    void setKeyFile(const std::string& path);
    void setHardwareKeyChoices(std::vector<KeyChoice> choices);
    // While the database is read: the step waits.
    void setBusy(bool busy);
    // Why the database didn't open; empty for none.
    void setCredentialsProblem(std::string problem);
    // Chosen on the credentials step; nullopt for none.
    std::optional<hardware::KeySlot> hardwareKey() const;

    void showMapping(std::vector<std::string> headers, std::vector<vault::ImportColumn> columns, bool hasHeader);
    // The first rows as mapped now, and how many rows there are.
    void setPreview(std::vector<ImportPreviewRow> rows, size_t count);

    void showSummary(ImportSummary summary);

    bool isOpen() const;
    void close();
    cutefish::ui::Window* window() const;

    // Open on the credentials step: the password typed.
    cutefish::base::Signal<std::string> credentialsEntered;
    cutefish::base::Signal<> keyFileRequested;
    cutefish::base::Signal<> hardwareKeysWanted;
    // The mapping changed: the caller gives a new preview.
    cutefish::base::Signal<std::vector<vault::ImportColumn>, bool> mappingChanged;
    cutefish::base::Signal<std::vector<vault::ImportColumn>, bool> mappingAccepted;
    // Import, with the choice for items already there and the target's
    // index into ImportSummary::groups.
    cutefish::base::Signal<vault::DuplicatePolicy, size_t> accepted;
    cutefish::base::Signal<> rejected;

private:
    class Step;
    class Credentials;
    class Mapping;
    class Summary;

    void present(std::unique_ptr<Step> step, std::string title);
    void finish(bool accept);

    cutefish::ui::Window* m_parent;
    std::string m_fileName;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    Step* m_step = nullptr;
    Credentials* m_credentials = nullptr;
    Mapping* m_mapping = nullptr;
    Summary* m_summary = nullptr;
    std::vector<KeyChoice> m_choices;
    std::string m_keyFile;
    // The mapping step's state, for going back to it from the summary.
    std::vector<std::string> m_headers;
    std::vector<vault::ImportColumn> m_columns;
    bool m_hasHeader = true;
    bool m_mapped = false;
};

// The column's meaning as the mapping step offers it, in its order.
std::string importColumnText(vault::ImportColumn column);

} // namespace passwords::ui
