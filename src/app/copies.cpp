// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/copies.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <system_error>

namespace passwords::app {

namespace fs = std::filesystem;

static bool startsWith(std::string_view text, std::string_view prefix)
{
    return text.substr(0, prefix.size()) == prefix;
}

static bool endsWith(std::string_view text, std::string_view suffix)
{
    return text.size() >= suffix.size() && text.substr(text.size() - suffix.size()) == suffix;
}

// "<stem><opening>…<closing><ext>" with something in between.
static bool matches(std::string_view name, const std::string& stem, std::string_view opening, std::string_view closing,
                    const std::string& extension)
{
    const std::string head = stem + std::string(opening);
    const std::string tail = std::string(closing) + extension;
    return name.size() > head.size() + tail.size() && startsWith(name, head) && endsWith(name, tail);
}

static bool containsConflict(std::string_view text)
{
    std::string lowered(text);
    std::ranges::transform(lowered, lowered.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return lowered.find("conflict") != std::string::npos;
}

// The names file sync clients give the copy they keep when two devices
// changed the file, as of 2026:
// - "<stem> (<anything with "conflict">)<ext>", as "Sam's conflicted copy
//   2026-12-01", "Case Conflict", "Selective Sync Conflict", "conflicted
//   copy 2026-12-01 101010" or "SFConflict sam@example.org
//   2026-12-01-10-10-10": the commonest form, in several clients.
// - "<stem>.sync-conflict-<date>-<time>-<device><ext>": peer-to-peer sync.
// - "<stem>_conflict-<date>-<time><ext>": older versions of two
//   self-hosted clients.
// - "<stem>-safeBackup-<n><ext>": the copy some phone password apps keep
//   before they replace a synced file.
// - "<stem>.unmerged-<time><ext>": this application (see
//   vault::conflictCopyPath()).
static bool isUnmergedCopyName(std::string_view name, const std::string& stem, const std::string& extension)
{
    if (matches(name, stem, " (", ")", extension)) {
        const std::string_view inside = name.substr(stem.size() + 2, name.size() - stem.size() - 3 - extension.size());
        if (containsConflict(inside))
            return true;
    }
    return matches(name, stem, ".sync-conflict-", "", extension) || matches(name, stem, "_conflict-", "", extension)
           || matches(name, stem, "-safeBackup-", "", extension) || matches(name, stem, ".unmerged-", "", extension);
}

std::vector<std::string> findUnmergedCopies(const std::string& databasePath)
{
    std::vector<std::string> found;
    if (databasePath.empty())
        return found;
    const fs::path database(databasePath);
    const std::string stem = database.stem().string();
    const std::string extension = database.extension().string();
    std::error_code error;
    fs::directory_iterator it(database.parent_path().empty() ? fs::path(".") : database.parent_path(), error);
    if (error)
        return found;
    for (const fs::directory_entry& entry : it) {
        const std::string name = entry.path().filename().string();
        if (entry.is_regular_file(error) && isUnmergedCopyName(name, stem, extension))
            found.push_back(entry.path().string());
    }
    std::ranges::sort(found);
    return found;
}

std::optional<std::string> moveIntoDirectory(const std::string& path, const std::string& directory)
{
    std::error_code error;
    fs::create_directories(directory, error);
    if (error && !fs::is_directory(directory))
        return std::nullopt;
    const fs::path source(path);
    const std::string stem = source.stem().string();
    const std::string extension = source.extension().string();
    fs::path target = fs::path(directory) / source.filename();
    for (int n = 2; fs::exists(target, error); ++n)
        target = fs::path(directory) / (stem + "-" + std::to_string(n) + extension);
    fs::rename(source, target, error);
    if (error) {
        // Another file system: copied, and the original goes only once the
        // copy is whole.
        error.clear();
        if (!fs::copy_file(source, target, fs::copy_options::none, error) || error) {
            fs::remove(target, error);
            return std::nullopt;
        }
        fs::remove(source, error);
    }
    return target.string();
}

CopyMerger::CopyMerger(Session& session)
    : m_session(session)
{
    m_subscriptions.push_back(m_session.stateChanged.connect([this](State state) {
        if (state == State::Unlocked) {
            rescan();
            return;
        }
        m_merging = false;
        m_waiting.reset();
        m_passedOver.clear();
        setCopies({});
    }));
    m_subscriptions.push_back(m_session.conflictCopySaved.connect([this](const std::string&) { rescan(); }));
    // A sync client's copy can arrive at any time.
    m_subscriptions.push_back(m_session.folderChanged.connect([this] { rescan(); }));
    m_subscriptions.push_back(m_session.saveStateChanged.connect([this](SaveState state) {
        if (state == SaveState::Idle && m_waiting && !m_session.hasUnsavedEdits())
            moveMerged();
    }));
    if (m_session.state() == State::Unlocked)
        rescan();
}

CopyMerger::~CopyMerger() = default;

void CopyMerger::rescan()
{
    if (m_session.state() != State::Unlocked || m_merging)
        return;
    std::vector<std::string> found = findUnmergedCopies(m_session.databasePath());
    std::erase_if(found, [this](const std::string& path) { return std::ranges::find(m_passedOver, path) != m_passedOver.end(); });
    setCopies(std::move(found));
}

void CopyMerger::setCopies(std::vector<std::string> copies)
{
    if (copies == m_copies)
        return;
    m_copies = std::move(copies);
    copiesChanged.emit();
}

bool CopyMerger::merge()
{
    if (m_merging || m_copies.empty() || m_session.state() != State::Unlocked)
        return false;
    m_merging = m_session.mergeCopies(m_copies, [this](std::vector<std::string> merged,
                                                       std::vector<std::string> unreadable) {
        CopiesMerged result;
        result.merged = std::move(merged);
        result.unreadable = std::move(unreadable);
        this->merged(std::move(result));
    });
    return m_merging;
}

void CopyMerger::merged(CopiesMerged result)
{
    m_waiting = std::move(result);
    // What they held is written before they move.
    if (!m_session.hasUnsavedEdits())
        moveMerged();
}

void CopyMerger::moveMerged()
{
    CopiesMerged result = std::move(*m_waiting);
    m_waiting.reset();
    const std::string& backups = m_session.backupDirectory();
    for (const std::string& path : result.merged) {
        if (backups.empty()) {
            result.movedTo.push_back(path);
            continue;
        }
        if (std::optional<std::string> moved = moveIntoDirectory(path, backups))
            result.movedTo.push_back(*moved);
        else
            result.notMoved.push_back(path);
    }
    m_merging = false;
    // What would not open, or stayed where it was, is not offered again
    // until the next unlock.
    for (const std::vector<std::string>* paths : {&result.unreadable, &result.notMoved})
        m_passedOver.insert(m_passedOver.end(), paths->begin(), paths->end());
    if (backups.empty())
        m_passedOver.insert(m_passedOver.end(), result.merged.begin(), result.merged.end());
    rescan();
    finished.emit(result);
}

} // namespace passwords::app
