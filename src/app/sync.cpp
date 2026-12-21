// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/sync.h"

#include "vault/storage.h"

#include <botan/hash.h>
#include <botan/hex.h>

#include <filesystem>
#include <sys/stat.h>
#include <utility>

namespace passwords::app {

std::string fileDigest(const std::string& path)
{
    const vault::FileRead file = vault::readFile(path);
    if (!file)
        return {};
    std::unique_ptr<Botan::HashFunction> hash = Botan::HashFunction::create_or_throw("SHA-256");
    hash->update(file.bytes);
    return Botan::hex_encode(hash->final(), false);
}

// A folder of the user's alone for one download; it goes with what is in
// it when this goes.
class DownloadFolder
{
public:
    static std::unique_ptr<DownloadFolder> make(const std::string& parent)
    {
        if (parent.empty())
            return nullptr;
        std::error_code error;
        std::filesystem::create_directories(parent, error);
        ::chmod(parent.c_str(), 0700);
        std::string pattern = parent + "/download-XXXXXX";
        if (!::mkdtemp(pattern.data()))
            return nullptr;
        return std::unique_ptr<DownloadFolder>(new DownloadFolder(std::move(pattern)));
    }

    ~DownloadFolder()
    {
        std::error_code error;
        std::filesystem::remove_all(m_path, error);
    }

    DownloadFolder(const DownloadFolder&) = delete;
    DownloadFolder& operator=(const DownloadFolder&) = delete;

    const std::string& path() const { return m_path; }

private:
    explicit DownloadFolder(std::string path) : m_path(std::move(path)) {}

    std::string m_path;
};

struct Syncer::Run
{
    bool manual = false;
    bool uploadOnly = false;
    CommandCancel cancel = makeCommandCancel();
    std::string path;
    SyncSettings settings;
    // The database file's digest as the sync started.
    std::string digestBefore;
    std::unique_ptr<DownloadFolder> folder;
    std::string copy;
    bool merged = false;
    bool copyLacks = false;
    bool editedSinceMerge = false;
    // Whether to upload is settled; what is saved from now on waits for
    // the next sync.
    bool decided = false;
};

namespace {

struct Downloaded
{
    std::string digestBefore;
    std::unique_ptr<DownloadFolder> folder;
    std::string file;
    CommandOutcome outcome;
    bool noFolder = false;
    bool noFile = false;
};

struct Uploaded
{
    std::string digest;
    CommandOutcome outcome;
};

SyncError syncError(SyncError::Kind kind)
{
    SyncError error;
    error.kind = kind;
    return error;
}

std::chrono::milliseconds timeoutOf(const SyncSettings& settings)
{
    return std::chrono::seconds(std::max(1, settings.timeoutSeconds));
}

} // namespace

Syncer::Syncer(Session& session, Preferences& preferences, SyncEnvironment environment)
    : m_session(session)
    , m_preferences(preferences)
    , m_environment(std::move(environment))
{
    m_unlockTimer = m_environment.timers();
    m_unlockTimer->onTimeout = [this] { automaticTrigger(); };
    m_saveTimer = m_environment.timers();
    m_saveTimer->onTimeout = [this] { automaticTrigger(); };
    m_saveState = m_session.saveState();
    m_subscriptions.push_back(m_session.stateChanged.connect([this](State state) { stateChanged(state); }));
    m_subscriptions.push_back(
        m_session.saveStateChanged.connect([this](SaveState state) { saveStateChanged(state); }));
    m_subscriptions.push_back(m_session.databaseChanged.connect([this](const DatabaseChange& change) {
        if (m_run && change.source == DatabaseChange::Source::Edit
            && (m_phase == SyncPhase::Saving || m_phase == SyncPhase::Uploading))
            m_run->editedSinceMerge = true;
    }));
    // A copy that waited for the hardware key is tried again when one comes.
    m_subscriptions.push_back(m_session.hardwareKeysChanged.connect([this] {
        const std::optional<SyncError> error = lastError();
        if (error && error->unlockError && isHardwareKeyError(*error->unlockError) && settings().automatic)
            m_unlockTimer->start(m_environment.afterUnlock);
    }));
    m_subscriptions.push_back(m_preferences.changed.connect([this] {
        const bool automatic = unlocked() && settings().automatic;
        if (automatic && !m_automatic && isSetUp())
            m_unlockTimer->start(m_environment.afterUnlock);
        if (!automatic) {
            m_unlockTimer->stop();
            m_saveTimer->stop();
        }
        m_automatic = automatic;
    }));
    if (unlocked())
        stateChanged(State::Unlocked);
}

Syncer::~Syncer()
{
    if (m_run)
        m_run->cancel->store(true);
    m_job.cancel();
}

bool Syncer::unlocked() const
{
    return !m_stopped && m_session.state() == State::Unlocked;
}

void Syncer::stop()
{
    m_stopped = true;
    abandon();
}

SyncSettings Syncer::settings() const
{
    return m_preferences.syncSettings(m_session.databasePath());
}

std::optional<SyncRecord> Syncer::lastSync() const
{
    return m_preferences.lastSync(m_session.databasePath());
}

bool Syncer::isSetUp() const
{
    const SyncSettings current = settings();
    return checkCommand(current.downloadCommand) == CommandProblem::None
           && checkCommand(current.uploadCommand) == CommandProblem::None;
}

bool Syncer::canUpload() const
{
    return checkCommand(settings().uploadCommand) == CommandProblem::None;
}

bool Syncer::isUploadOnly() const
{
    return m_run && m_run->uploadOnly;
}

std::optional<SyncError> Syncer::lastError() const
{
    if (m_errorPath != m_session.databasePath())
        return std::nullopt;
    return m_lastError;
}

bool Syncer::syncNow()
{
    if (!unlocked() || !isSetUp())
        return false;
    if (m_run) {
        requestFollowUp(true);
        return true;
    }
    start(true, false);
    return true;
}

bool Syncer::uploadNow()
{
    if (!unlocked() || m_run || !canUpload())
        return false;
    start(true, true);
    return true;
}

void Syncer::automaticTrigger()
{
    if (!unlocked() || !settings().automatic || !isSetUp())
        return;
    if (m_run) {
        requestFollowUp(false);
        return;
    }
    start(false, false);
}

void Syncer::requestFollowUp(bool manual)
{
    m_followUp = true;
    m_followUpManual = m_followUpManual || manual;
}

void Syncer::setPhase(SyncPhase phase)
{
    if (phase == m_phase)
        return;
    m_phase = phase;
    changed.emit();
}

void Syncer::start(bool manual, bool uploadOnly)
{
    m_unlockTimer->stop();
    m_saveTimer->stop();
    m_run = std::make_unique<Run>();
    m_run->manual = manual;
    m_run->uploadOnly = uploadOnly;
    m_run->path = m_session.databasePath();
    m_run->settings = settings();
    if (uploadOnly)
        waitForSave();
    else
        download();
}

void Syncer::download()
{
    setPhase(SyncPhase::Downloading);
    // Told of the phase, a listener may have locked the database.
    if (!m_run)
        return;
    const SplitCommand command = splitCommand(m_run->settings.downloadCommand);
    const std::string name = std::filesystem::path(m_run->path).filename().string();
    m_job = m_environment.pool->run(
        [runner = m_environment.runner, words = command.words, timeout = timeoutOf(m_run->settings),
         cancel = m_run->cancel, directory = m_environment.directory, path = m_run->path, name]() {
            Downloaded downloaded;
            downloaded.digestBefore = fileDigest(path);
            downloaded.folder = DownloadFolder::make(directory);
            if (!downloaded.folder) {
                downloaded.noFolder = true;
                return downloaded;
            }
            downloaded.file = downloaded.folder->path() + "/" + (name.empty() ? std::string("database") : name);
            downloaded.outcome = runner->run(withFile(words, downloaded.file), timeout, cancel);
            if (downloaded.outcome.succeeded()) {
                struct stat status{};
                downloaded.noFile = ::stat(downloaded.file.c_str(), &status) != 0 || !S_ISREG(status.st_mode)
                                    || status.st_size == 0;
                if (!downloaded.noFile)
                    ::chmod(downloaded.file.c_str(), 0600);
            }
            if (!downloaded.outcome.succeeded() || downloaded.noFile)
                downloaded.folder.reset();
            return downloaded;
        },
        [this](Downloaded downloaded) {
            m_run->digestBefore = downloaded.digestBefore;
            if (downloaded.noFolder) {
                finish(syncError(SyncError::Kind::NoFolder));
                return;
            }
            if (!downloaded.outcome.succeeded()) {
                SyncError error = syncError(SyncError::Kind::Command);
                error.command = std::move(downloaded.outcome);
                finish(std::move(error));
                return;
            }
            if (downloaded.noFile) {
                SyncError error = syncError(SyncError::Kind::NoFile);
                error.command = std::move(downloaded.outcome);
                finish(std::move(error));
                return;
            }
            m_run->folder = std::move(downloaded.folder);
            m_run->copy = downloaded.file;
            merge();
        });
}

void Syncer::merge()
{
    setPhase(SyncPhase::Merging);
    // Told of the phase, a listener may have locked the database.
    if (!m_run)
        return;
    const bool started = m_session.mergeCopy(m_run->copy, [this](const CopyMerge& merge) {
        m_run->folder.reset();
        if (merge.error) {
            SyncError error = syncError(SyncError::Kind::Unreadable);
            error.unlockError = merge.error;
            finish(std::move(error));
            return;
        }
        m_run->merged = merge.changed;
        m_run->copyLacks = merge.copyLacks;
        waitForSave();
    });
    if (!started) {
        m_run->folder.reset();
        SyncError error = syncError(SyncError::Kind::Unreadable);
        error.unlockError = UnlockError::UnreadableFile;
        finish(std::move(error));
    }
}

void Syncer::waitForSave()
{
    setPhase(SyncPhase::Saving);
    // Told of the phase, a listener may have locked the database.
    if (!m_run)
        return;
    // A save that already failed would leave the file older than the
    // database: nothing is uploaded from it.
    if (m_session.saveState() == SaveState::Failed) {
        SyncError error = syncError(SyncError::Kind::NotSaved);
        error.saveFailure = m_session.saveFailure();
        finish(std::move(error));
        return;
    }
    checkSaved();
}

void Syncer::checkSaved()
{
    if (m_session.saveState() == SaveState::Failed) {
        SyncError error = syncError(SyncError::Kind::NotSaved);
        error.saveFailure = m_session.saveFailure();
        finish(std::move(error));
        return;
    }
    if (m_session.saveState() == SaveState::Saving || m_session.hasUnsavedEdits())
        return;
    decide();
}

void Syncer::decide()
{
    m_run->decided = true;
    if (m_run->uploadOnly) {
        upload();
        return;
    }
    const std::optional<SyncRecord> last = m_preferences.lastSync(m_run->path);
    const bool changedHere = !last || last->digest.empty() || last->digest != m_run->digestBefore;
    if (changedHere || m_run->copyLacks || m_run->editedSinceMerge) {
        upload();
        return;
    }
    m_job = m_environment.pool->run([path = m_run->path]() { return fileDigest(path); },
                                    [this](std::string digest) {
                                        record(digest);
                                        finish(std::nullopt);
                                    });
}

void Syncer::upload()
{
    setPhase(SyncPhase::Uploading);
    // Told of the phase, a listener may have locked the database.
    if (!m_run)
        return;
    const SplitCommand command = splitCommand(m_run->settings.uploadCommand);
    m_job = m_environment.pool->run(
        [runner = m_environment.runner, words = command.words, timeout = timeoutOf(m_run->settings),
         cancel = m_run->cancel, path = m_run->path]() {
            Uploaded uploaded;
            uploaded.digest = fileDigest(path);
            uploaded.outcome = runner->run(withFile(words, path), timeout, cancel);
            return uploaded;
        },
        [this](Uploaded uploaded) {
            if (!uploaded.outcome.succeeded()) {
                SyncError error = syncError(SyncError::Kind::Command);
                error.upload = true;
                error.command = std::move(uploaded.outcome);
                finish(std::move(error));
                return;
            }
            record(uploaded.digest);
            finish(std::nullopt);
        });
}

void Syncer::record(const std::string& digest)
{
    m_preferences.setLastSync(m_run->path, SyncRecord{m_environment.clock(), digest});
}

void Syncer::finish(std::optional<SyncError> error)
{
    SyncResult result;
    result.manual = m_run->manual;
    result.uploadOnly = m_run->uploadOnly;
    result.merged = m_run->merged;
    result.uploaded = !error && m_phase == SyncPhase::Uploading;
    if (error) {
        result.firstFailure = ++m_failures == 1;
        m_lastError = error;
    } else {
        m_failures = 0;
        m_lastError.reset();
    }
    m_errorPath = m_run->path;
    result.error = std::move(error);
    m_run.reset();
    m_phase = SyncPhase::Idle;
    changed.emit();
    finished.emit(result);
    if (m_followUp && unlocked()) {
        const bool manual = m_followUpManual;
        m_followUp = false;
        m_followUpManual = false;
        if (manual ? isSetUp() : settings().automatic && isSetUp())
            start(manual, false);
    }
}

void Syncer::abandon()
{
    m_unlockTimer->stop();
    m_saveTimer->stop();
    m_followUp = false;
    m_followUpManual = false;
    if (!m_run)
        return;
    m_run->cancel->store(true);
    m_job.cancel();
    m_run.reset();
    setPhase(SyncPhase::Idle);
}

void Syncer::stateChanged(State state)
{
    m_saveState = m_session.saveState();
    if (state != State::Unlocked) {
        m_automatic = false;
        abandon();
        return;
    }
    m_automatic = settings().automatic;
    if (m_automatic && isSetUp())
        m_unlockTimer->start(m_environment.afterUnlock);
    changed.emit();
}

void Syncer::saveStateChanged(SaveState state)
{
    const bool saveEnded = m_saveState == SaveState::Saving && state == SaveState::Idle;
    m_saveState = state;
    if (m_run) {
        // A save after the decision to upload or not holds what the other
        // copy may lack.
        if (saveEnded && (m_phase == SyncPhase::Uploading || m_run->decided))
            requestFollowUp(false);
        else if (m_phase == SyncPhase::Saving)
            checkSaved();
        return;
    }
    if (saveEnded && unlocked() && !m_session.hasUnsavedEdits() && settings().automatic && isSetUp())
        m_saveTimer->start(m_environment.afterSave);
}

} // namespace passwords::app
