// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/importcontroller.h"

#include "shell/services.h"
#include "shell/texts.h"
#include "shell/trash.h"

#include "app/session.h"
#include "app/wipe.h"
#include "ui/dialogs.h"
#include "ui/importdialog.h"
#include "ui/passwordswindow.h"

#include "base/i18n.h"
#include "ui/dialog_window.h"
#include "ui/toast.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>

using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

namespace passwords::shell {

// A CSV export larger than this is not one.
static constexpr uintmax_t kMaxCsvBytes = 64ull * 1024 * 1024;
static constexpr size_t kPreviewRows = 3;
static constexpr size_t kProblemsShown = 8;
static constexpr std::string_view kKdbxSignature = "\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5";
static constexpr std::string_view kDatabaseExtension = ".kdbx";

// What an export holds is in the clear: every password of the source.
static void wipe(vault::CsvTable& table)
{
    for (std::vector<std::string>& row : table.rows) {
        for (std::string& cell : row)
            app::wipe(cell);
    }
    table = {};
}

static void wipe(std::vector<vault::ImportItem>& items)
{
    for (vault::ImportItem& item : items) {
        app::wipe(item.title);
        app::wipe(item.url);
        app::wipe(item.userName);
        app::wipe(item.password);
        app::wipe(item.notes);
        app::wipe(item.otp);
        if (item.entry)
            app::wipe(*item.entry);
    }
    items.clear();
}

std::string ImportController::invalidCodeField()
{
    return tr("Imported Verification Code");
}

ImportController::ImportController(ui::PasswordsWindow& window, Services& services, std::string trashDirectory)
    : m_window(window)
    , m_services(services)
    , m_trash(std::move(trashDirectory))
{
    m_subscriptions.push_back(m_window.importRequested.connect([this] { start(); }));
    m_subscriptions.push_back(m_window.saveCopyRequested.connect([this] { saveCopy(); }));
    // Locked, there is nothing to import into.
    m_subscriptions.push_back(m_services.session.stateChanged.connect([this](app::State state) {
        if (state != app::State::Unlocked && m_dialog) {
            m_dialog->close();
            reset();
        }
    }));
}

ImportController::~ImportController()
{
    reset();
}

cutefish::ui::Window* ImportController::parentWindow() const
{
    return m_parent ? m_parent : &m_window.window();
}

void ImportController::reset()
{
    if (m_plan)
        wipe(m_plan->items);
    m_plan.reset();
    wipe(m_table);
    m_targets.clear();
    m_keyFile.clear();
}

void ImportController::start(cutefish::ui::Window* parent)
{
    if (m_services.session.state() != app::State::Unlocked || (m_dialog && m_dialog->isOpen()))
        return;
    m_parent = parent;
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::ImportFile;
    request.parent = parentWindow();
    std::weak_ptr<char> alive = m_alive;
    m_services.files.choose(request, [this, alive](std::optional<std::string> path) {
        if (alive.lock() && path && !path->empty())
            openFile(*path);
    });
}

void ImportController::openFile(const std::string& path)
{
    if (m_services.session.state() != app::State::Unlocked)
        return;
    reset();
    m_path = path;
    std::error_code error;
    const uintmax_t size = std::filesystem::file_size(path, error);
    std::ifstream file(path, std::ios::binary);
    if (error || !file) {
        m_window.toast().show(tr("The file can’t be read."), cutefish::ui::Toast::Long);
        return;
    }
    std::string head(kKdbxSignature.size(), '\0');
    file.read(head.data(), std::streamsize(head.size()));
    head.resize(size_t(file.gcount()));
    m_dialogSubscriptions.clear();
    m_dialog = std::make_unique<ui::ImportDialog>(parentWindow(), std::filesystem::path(path).filename().string());
    m_dialogSubscriptions.push_back(m_dialog->rejected.connect([this] { reset(); }));
    m_dialogSubscriptions.push_back(m_dialog->accepted.connect(
        [this](vault::DuplicatePolicy policy, size_t group) { apply(policy, group); }));
    if (head == kKdbxSignature) {
        m_csv = false;
        openDatabase();
        return;
    }
    if (size > kMaxCsvBytes) {
        m_window.toast().show(tr("The file is too large for a CSV export."), cutefish::ui::Toast::Long);
        return;
    }
    file.seekg(0);
    std::string text{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    m_csv = true;
    openCsv(text);
    app::wipe(text);
}

void ImportController::openCsv(const std::string& text)
{
    vault::CsvResult csv = vault::parseCsv(text);
    if (csv.error) {
        wipe(csv.table);
        std::string reason;
        switch (csv.error->kind) {
        case vault::CsvError::Kind::NotUtf8:
            reason = tr("it isn’t UTF-8 text");
            break;
        case vault::CsvError::Kind::UnterminatedQuote:
            reason = tr("a quoted value isn’t closed");
            break;
        case vault::CsvError::Kind::TextAfterQuote:
            reason = tr("there is text after a quoted value");
            break;
        }
        m_window.toast().show(format(tr("The file can’t be read as CSV: {reason}, on line {line}."),
                                     {{"reason", reason}, {"line", std::to_string(csv.error->line)}}),
                              cutefish::ui::Toast::Long);
        return;
    }
    if (csv.table.rows.empty()) {
        m_window.toast().show(tr("The file is empty."), cutefish::ui::Toast::Long);
        return;
    }
    m_table = std::move(csv.table);
    const std::vector<std::string>& header = m_table.rows.front();
    const std::vector<vault::ImportColumn> columns = vault::detectImportColumns(header);
    if (vault::isKnownImportHeader(columns)) {
        plan(vault::itemsFromCsv(m_table, columns, true));
        return;
    }
    size_t width = 0;
    for (const std::vector<std::string>& row : m_table.rows)
        width = std::max(width, row.size());
    std::vector<std::string> headers = header;
    headers.resize(width);
    m_dialogSubscriptions.push_back(m_dialog->mappingChanged.connect(
        [this](std::vector<vault::ImportColumn> chosen, bool hasHeader) { preview(chosen, hasHeader); }));
    m_dialogSubscriptions.push_back(m_dialog->mappingAccepted.connect(
        [this](std::vector<vault::ImportColumn> chosen, bool hasHeader) {
            plan(vault::itemsFromCsv(m_table, chosen, hasHeader));
        }));
    std::vector<vault::ImportColumn> guessed = columns;
    guessed.resize(width, vault::ImportColumn::Ignore);
    // A first row of names, not of an address or a mail address, is
    // taken for a header until the user says otherwise.
    const bool named = std::ranges::none_of(header, [](const std::string& cell) {
        return cell.empty() || cell.find("://") != std::string::npos || cell.find('@') != std::string::npos;
    });
    m_dialog->showMapping(std::move(headers), std::move(guessed), named);
}

void ImportController::preview(const std::vector<vault::ImportColumn>& columns, bool hasHeader)
{
    if (!m_dialog)
        return;
    vault::ImportSource source = vault::itemsFromCsv(m_table, columns, hasHeader);
    std::vector<ui::ImportPreviewRow> rows;
    for (size_t i = 0; i < source.items.size() && i < kPreviewRows; ++i) {
        const vault::ImportItem& item = source.items[i];
        ui::ImportPreviewRow row;
        row.title = !item.title.empty() ? item.title : !item.url.empty() ? item.url : std::string(tr("Untitled"));
        std::string detail = item.userName;
        if (!item.password.empty())
            detail += (detail.empty() ? "" : " · ") + std::string("••••••••");
        if (!item.otp.empty())
            detail += (detail.empty() ? "" : " · ") + std::string(tr("verification code"));
        row.detail = detail;
        rows.push_back(std::move(row));
    }
    m_dialog->setPreview(std::move(rows), source.items.size());
    wipe(source.items);
}

void ImportController::openDatabase()
{
    m_subscriptions.push_back(
        m_dialog->credentialsEntered.connect([this](std::string password) { readDatabase(password); }));
    m_dialogSubscriptions.push_back(m_dialog->keyFileRequested.connect([this] { chooseKeyFile(); }));
    m_dialogSubscriptions.push_back(m_dialog->hardwareKeysWanted.connect([this] { listKeys(); }));
    m_dialog->showCredentials(m_services.session.hardwareKeysSupported());
}

void ImportController::listKeys()
{
    std::weak_ptr<char> alive = m_alive;
    m_services.session.listHardwareKeys([this, alive](std::vector<hardware::KeyInfo> keys) {
        if (alive.lock() && m_dialog)
            m_dialog->setHardwareKeyChoices(hardwareKeyChoices(keys));
    });
}

void ImportController::chooseKeyFile()
{
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::KeyFile;
    request.parent = m_dialog && m_dialog->window() ? m_dialog->window() : parentWindow();
    std::weak_ptr<char> alive = m_alive;
    m_services.files.choose(request, [this, alive](std::optional<std::string> path) {
        if (!alive.lock() || !path || !m_dialog)
            return;
        m_keyFile = *path;
        m_dialog->setKeyFile(m_keyFile);
    });
}

void ImportController::readDatabase(const std::string& password)
{
    app::Credentials credentials(password.empty() && !m_keyFile.empty() ? std::nullopt
                                                                         : std::optional<std::string>(password),
                                 m_keyFile);
    credentials.hardwareKey = m_dialog->hardwareKey();
    const bool hardwareKey = credentials.hardwareKey.has_value();
    std::weak_ptr<char> alive = m_alive;
    const bool started = m_services.session.readDatabase(
        m_path, std::move(credentials),
        [this, alive, hardwareKey](std::optional<app::UnlockError> error, std::optional<model::Database> database) {
            if (!alive.lock() || !m_dialog || !m_dialog->isOpen())
                return;
            m_dialog->setBusy(false);
            if (error || !database) {
                m_dialog->setCredentialsProblem(
                    unlockErrorText(error.value_or(app::UnlockError::UnreadableFile), hardwareKey));
                return;
            }
            plan(vault::itemsFromDatabase(*database));
        });
    if (started) {
        m_dialog->setBusy(true);
        m_dialog->setCredentialsProblem({});
    }
}

static void collectTargets(const model::Group& group, const model::Uuid& recycleBin, const std::string& prefix,
                           std::vector<std::string>& names, std::vector<std::optional<model::Uuid>>& targets)
{
    for (const model::Group& child : group.groups) {
        if (!recycleBin.isNull() && child.uuid == recycleBin)
            continue;
        const std::string name = prefix.empty() ? child.name : prefix + " / " + child.name;
        names.push_back(name);
        targets.push_back(child.uuid);
        collectTargets(child, recycleBin, name, names, targets);
    }
}

static std::string problemText(const vault::ImportProblem& problem)
{
    std::string reason;
    switch (problem.kind) {
    case vault::ImportProblem::Kind::Empty:
        reason = tr("every field is empty");
        break;
    case vault::ImportProblem::Kind::ExtraFields:
        reason = tr("it has more values than the file has columns");
        break;
    case vault::ImportProblem::Kind::InvalidOtp:
        reason = format(tr("the verification code isn’t a key; it is kept in the field “{field}”"),
                        {{"field", ImportController::invalidCodeField()}});
        break;
    }
    if (problem.line == 0)
        return reason;
    return format(tr("Line {line}: {reason}."), {{"line", std::to_string(problem.line)}, {"reason", reason}});
}

void ImportController::plan(vault::ImportSource source)
{
    if (!m_dialog || m_services.session.state() != app::State::Unlocked)
        return;
    const model::Database& database = m_services.session.database();
    m_plan = vault::planImport(std::move(source), database);
    ui::ImportSummary summary;
    summary.additions = m_plan->additions.size();
    summary.duplicates = m_plan->duplicates.size();
    for (const vault::ImportDuplicate& duplicate : m_plan->duplicates)
        summary.differing += duplicate.samePassword ? 0 : 1;
    size_t invalid = 0;
    for (const vault::ImportProblem& problem : m_plan->problems) {
        if (problem.kind != vault::ImportProblem::Kind::InvalidOtp)
            ++invalid;
        if (summary.problems.size() < kProblemsShown)
            summary.problems.push_back(problemText(problem));
    }
    // The count says what isn't imported; a code kept aside is imported.
    summary.problemCount = invalid;
    if (m_plan->problems.size() > kProblemsShown)
        summary.problems.push_back(format(tr("and {count} more"),
                                          {{"count", std::to_string(m_plan->problems.size() - kProblemsShown)}}));
    summary.fromCsv = m_csv;
    const std::string stem = std::filesystem::path(m_path).stem().string();
    m_targets = {std::nullopt, database.root.uuid};
    summary.groups = {format(tr("New Group “{name}”"), {{"name", stem}}),
                      database.root.name.empty() ? std::string(tr("All Passwords")) : database.root.name};
    collectTargets(database.root, database.meta.recycleBinEnabled ? database.meta.recycleBinUuid : model::Uuid(), {},
                   summary.groups, m_targets);
    m_dialog->showSummary(std::move(summary));
}

void ImportController::apply(vault::DuplicatePolicy policy, size_t group)
{
    if (!m_plan || group >= m_targets.size())
        return;
    vault::ImportTarget target;
    target.group = m_targets[group];
    target.newGroupName = std::filesystem::path(m_path).stem().string();
    vault::ImportOutcome outcome;
    const std::string field = invalidCodeField();
    const vault::ImportPlan& plan = *m_plan;
    const bool changed = m_services.session.importEntries([&](model::Database& database, model::Time now) {
        outcome = vault::applyImport(database, plan, target, policy, now, field);
        return outcome.added > 0 || outcome.replaced > 0 || (outcome.group && !target.group);
    });
    reset();
    if (!changed) {
        m_window.toast().show(tr("Nothing was imported."));
        return;
    }
    std::string text = format(trn("{count} item imported.", "{count} items imported.", outcome.added),
                              {{"count", std::to_string(outcome.added)}});
    if (outcome.replaced > 0)
        text += " " + format(trn("{count} password updated.", "{count} passwords updated.", outcome.replaced),
                             {{"count", std::to_string(outcome.replaced)}});
    m_window.toast().show(text);
    if (m_csv)
        offerRemoval();
}

void ImportController::offerRemoval()
{
    const std::string path = m_path;
    const bool canTrash = !m_trash.empty();
    m_confirmation = ui::removeExportedFileConfirmation(parentWindow(),
                                                        std::filesystem::path(path).filename().string(), canTrash);
    m_confirmation->onAccepted = [this, path, canTrash] {
        bool removed = false;
        if (canTrash)
            removed = moveToTrash(path, m_trash, std::time_t(m_services.clock()));
        if (!removed && !canTrash)
            removed = deleteFile(path);
        if (removed)
            m_window.toast().show(canTrash ? std::string(tr("The file is in the trash."))
                                           : std::string(tr("The file is deleted.")));
        else
            m_window.toast().show(tr("The file can’t be removed: delete it yourself."), cutefish::ui::Toast::Long);
    };
    m_confirmation->show();
}

void ImportController::saveCopy(cutefish::ui::Window* parent)
{
    app::Session& session = m_services.session;
    if (session.state() != app::State::Unlocked)
        return;
    m_parent = parent;
    FileDialogs::Request request;
    request.purpose = FileDialogs::Purpose::SaveCopy;
    request.parent = parentWindow();
    request.suggestedName = format(tr("{name} copy"), {{"name", std::filesystem::path(session.databasePath()).stem().string()}})
                            + std::string(kDatabaseExtension);
    std::weak_ptr<char> alive = m_alive;
    m_services.files.choose(request, [this, alive](std::optional<std::string> path) {
        if (!alive.lock() || !path || path->empty())
            return;
        std::string target = *path;
        if (std::filesystem::path(target).extension() != kDatabaseExtension)
            target += kDatabaseExtension;
        std::error_code error;
        if (std::filesystem::equivalent(target, m_services.session.databasePath(), error)) {
            m_window.toast().show(tr("Choose another file than the database itself."), cutefish::ui::Toast::Long);
            return;
        }
        const bool started = m_services.session.saveCopy(target, [this, alive, target](vault::StorageError result) {
            if (!alive.lock())
                return;
            if (result == vault::StorageError::None)
                m_window.toast().show(format(tr("A copy is saved as “{name}”."),
                                             {{"name", std::filesystem::path(target).filename().string()}}));
            else if (result == vault::StorageError::Changed)
                m_window.toast().show(tr("A file with that name is already there: choose another name."),
                                      cutefish::ui::Toast::Long);
            else
                m_window.toast().show(tr("The copy can’t be saved there."), cutefish::ui::Toast::Long);
        });
        if (!started)
            m_window.toast().show(tr("The copy can’t be saved now."), cutefish::ui::Toast::Long);
    });
}

} // namespace passwords::shell
