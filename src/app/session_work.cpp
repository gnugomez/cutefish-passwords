// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/session_work.h"

#include "app/wipe.h"
#include "vault/merge.h"

#include <utility>

namespace passwords::app {

// Conditional saves in a row that may find the file changed again before
// one gets through.
static constexpr int kMaxSaveAttempts = 5;

Credentials::Credentials(std::optional<std::string> password, std::string keyFilePath)
    : password(std::move(password))
    , keyFilePath(std::move(keyFilePath))
{
}

Credentials::~Credentials()
{
    if (password)
        wipe(*password);
}

namespace work {

Keys::~Keys()
{
    wipe(transformed);
}

Opened::~Opened()
{
    wipe(database);
}

KeyResult::~KeyResult() = default;

SaveRequest::~SaveRequest()
{
    wipe(snapshot);
}

static bool sameKdf(const kdbx::KdfParameters& a, const kdbx::KdfParameters& b)
{
    return a.type == b.type && a.seed == b.seed && a.iterations == b.iterations && a.memoryBytes == b.memoryBytes
        && a.parallelism == b.parallelism && a.argon2Version == b.argon2Version;
}

kdbx::Result<model::Database> decrypt(std::string_view file, const Keys& keys)
{
    const kdbx::Result<kdbx::KdfParameters> parameters = kdbx::readKdfParameters(file);
    if (!parameters)
        return {std::nullopt, parameters.error};
    if (sameKdf(*parameters.value, keys.transformed.kdf) || !keys.composite)
        return kdbx::read(file, keys.transformed);
    kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(*keys.composite, *parameters.value);
    if (!derived)
        return {std::nullopt, derived.error};
    kdbx::Result<model::Database> database = kdbx::read(file, *derived.value);
    wipe(*derived.value);
    return database;
}

SaveOutcome::~SaveOutcome()
{
    wipe(database);
}

ReloadOutcome::~ReloadOutcome()
{
    wipe(database);
}

static UnlockError unlockErrorFor(kdbx::ErrorCode code)
{
    switch (code) {
    case kdbx::ErrorCode::WrongKey:
        return UnlockError::WrongKey;
    case kdbx::ErrorCode::Corrupted:
        return UnlockError::Corrupted;
    case kdbx::ErrorCode::UnsupportedVersion:
        return UnlockError::OlderVersion;
    case kdbx::ErrorCode::None:
    case kdbx::ErrorCode::NotKdbx:
    case kdbx::ErrorCode::NewerVersion:
    case kdbx::ErrorCode::UnsupportedCipher:
    case kdbx::ErrorCode::UnsupportedKdf:
        break;
    }
    return UnlockError::UnsupportedFormat;
}

// The composite key, or the reason the key file spoiled it.
static std::optional<UnlockError> compose(const Credentials& credentials, kdbx::CompositeKey& key, std::string& detail)
{
    if (credentials.password)
        key.setPassword(*credentials.password);
    if (!credentials.keyFilePath.empty()) {
        vault::FileRead keyFile = vault::readFile(credentials.keyFilePath, vault::kMaxKeyFileSize);
        if (!keyFile) {
            detail = keyFile.detail;
            return UnlockError::UnreadableKeyFile;
        }
        const bool valid = key.setKeyFile(keyFile.bytes);
        wipe(keyFile.bytes);
        if (!valid) {
            detail = "Damaged key file " + credentials.keyFilePath;
            return UnlockError::UnreadableKeyFile;
        }
    }
    return std::nullopt;
}

UnlockResult unlock(const std::string& path, const Credentials& credentials)
{
    UnlockResult result;
    vault::FileRead file = vault::readFile(path);
    if (!file) {
        result.error = UnlockError::UnreadableFile;
        result.detail = file.detail;
        return result;
    }
    auto composite = std::make_shared<kdbx::CompositeKey>();
    if (const std::optional<UnlockError> error = compose(credentials, *composite, result.detail)) {
        result.error = error;
        return result;
    }
    const kdbx::Result<kdbx::KdfParameters> parameters = kdbx::readKdfParameters(file.bytes);
    if (!parameters) {
        result.error = unlockErrorFor(parameters.error.code);
        result.detail = parameters.error.detail;
        return result;
    }
    kdbx::Result<kdbx::TransformedKey> key = kdbx::deriveKey(*composite, *parameters.value);
    if (!key) {
        result.error = unlockErrorFor(key.error.code);
        result.detail = key.error.detail;
        return result;
    }
    auto opened = std::make_unique<Opened>();
    opened->keys.transformed = *key.value;
    opened->keys.composite = std::move(composite);
    wipe(*key.value);
    kdbx::Result<model::Database> database = kdbx::read(file.bytes, opened->keys.transformed);
    if (!database) {
        result.error = unlockErrorFor(database.error.code);
        result.detail = database.error.detail;
        return result;
    }
    opened->database = std::move(*database.value);
    opened->identity = file.identity;
    result.opened = std::move(opened);
    return result;
}

KeyResult deriveKey(const Credentials& credentials, const kdbx::KdfParameters& parameters)
{
    KeyResult result;
    auto composite = std::make_shared<kdbx::CompositeKey>();
    if (const std::optional<UnlockError> error = compose(credentials, *composite, result.detail)) {
        result.error = error;
        return result;
    }
    kdbx::Result<kdbx::TransformedKey> key = kdbx::deriveKey(*composite, parameters);
    if (!key) {
        result.error = unlockErrorFor(key.error.code);
        result.detail = key.error.detail;
        return result;
    }
    result.keys = Keys();
    result.keys->transformed = *key.value;
    result.keys->composite = std::move(composite);
    wipe(*key.value);
    return result;
}

CreateResult create(const std::string& path, model::Database database, const Credentials& credentials,
                    const kdbx::KdfParameters& parameters)
{
    CreateResult result;
    KeyResult key = deriveKey(credentials, parameters);
    if (!key.keys) {
        result.keyError = key.error;
        result.detail = key.detail;
        wipe(database);
        return result;
    }
    const vault::SaveResult saved = vault::saveDatabase(path, database, key.keys->transformed,
                                                        vault::SaveCondition::absent());
    if (!saved) {
        result.storageError = saved.error;
        result.detail = saved.detail;
        wipe(database);
        return result;
    }
    result.opened = std::make_unique<Opened>();
    result.opened->database = std::move(database);
    result.opened->keys = *key.keys;
    result.opened->identity = saved.identity;
    return result;
}

// What a final save does with a snapshot the file did not take.
static void keepElsewhere(SaveRequest& request, SaveOutcome& outcome)
{
    if (!request.final)
        return;
    const vault::SaveResult copy = vault::saveConflictCopy(request.path, request.snapshot, request.keys.transformed,
                                                           request.now);
    if (copy) {
        outcome.conflictCopy = copy.path;
        return;
    }
    outcome.detail += "; the conflict copy failed too: " + copy.detail;
    kdbx::Result<std::string> bytes = kdbx::write(request.snapshot, request.keys.transformed);
    if (bytes && kdbx::read(*bytes.value, request.keys.transformed))
        outcome.unwritten = std::move(*bytes.value);
}

static SaveOutcome failed(SaveRequest& request, vault::StorageError error, std::string detail)
{
    SaveOutcome outcome;
    outcome.kind = SaveOutcome::Kind::Failed;
    outcome.error = error;
    outcome.detail = std::move(detail);
    keepElsewhere(request, outcome);
    return outcome;
}

static SaveOutcome keyChanged(SaveRequest& request)
{
    SaveOutcome outcome;
    outcome.kind = SaveOutcome::Kind::KeyChanged;
    outcome.detail = "The file on disk no longer opens with this key";
    keepElsewhere(request, outcome);
    return outcome;
}

SaveOutcome save(SaveRequest& request)
{
    if (request.copyOnly)
        return keyChanged(request);

    vault::SaveCondition condition = request.base ? vault::SaveCondition::matching(*request.base)
                                                  : vault::SaveCondition::absent();
    vault::SaveOptions options;
    options.backupDirectory = request.backupDirectory;
    bool merged = false;
    for (int attempt = 0; attempt < kMaxSaveAttempts; ++attempt) {
        const vault::SaveResult saved = vault::saveDatabase(request.path, request.snapshot, request.keys.transformed,
                                                            condition, options);
        if (saved) {
            SaveOutcome outcome;
            outcome.kind = SaveOutcome::Kind::Saved;
            outcome.identity = saved.identity;
            outcome.merged = merged;
            if (merged)
                outcome.database = std::move(request.snapshot);
            return outcome;
        }
        if (saved.error != vault::StorageError::Changed)
            return failed(request, saved.error, saved.detail);

        vault::FileRead file = vault::readFile(request.path);
        if (file.error == vault::StorageError::NotFound) {
            condition = vault::SaveCondition::absent();
            continue;
        }
        if (!file)
            return failed(request, file.error, file.detail);
        kdbx::Result<model::Database> disk = decrypt(file.bytes, request.previousKeys ? *request.previousKeys
                                                                                      : request.keys);
        if (!disk && disk.error.code == kdbx::ErrorCode::WrongKey && request.previousKeys)
            disk = decrypt(file.bytes, request.keys);
        if (!disk) {
            if (disk.error.code == kdbx::ErrorCode::WrongKey)
                return keyChanged(request);
            return failed(request, vault::StorageError::Io, "The file on disk cannot be read: " + disk.error.detail);
        }
        vault::merge(request.snapshot, *disk.value);
        wipe(*disk.value);
        merged = true;
        condition = vault::SaveCondition::matching(file.identity);
    }
    return failed(request, vault::StorageError::Changed, "The file kept changing on disk");
}

SaveOutcome saveUnwritten(const std::string& path, const std::string& bytes, model::Time now)
{
    SaveOutcome outcome;
    const vault::SaveResult copy = vault::saveEncryptedConflictCopy(path, bytes, now);
    if (!copy) {
        outcome.kind = SaveOutcome::Kind::Failed;
        outcome.error = copy.error;
        outcome.detail = copy.detail;
        outcome.unwritten = bytes;
        return outcome;
    }
    outcome.kind = SaveOutcome::Kind::Saved;
    outcome.conflictCopy = copy.path;
    return outcome;
}

ReloadOutcome reload(const std::string& path, const std::optional<vault::FileIdentity>& known,
                     const Keys& keys)
{
    ReloadOutcome outcome;
    if (known && vault::statMatches(path, *known)) {
        outcome.kind = ReloadOutcome::Kind::Unchanged;
        return outcome;
    }
    vault::FileRead file = vault::readFile(path);
    if (file.error == vault::StorageError::NotFound) {
        outcome.kind = ReloadOutcome::Kind::Missing;
        return outcome;
    }
    if (!file) {
        outcome.kind = ReloadOutcome::Kind::Unreadable;
        outcome.detail = file.detail;
        return outcome;
    }
    outcome.identity = file.identity;
    if (known && file.identity.sameContent(*known)) {
        outcome.kind = ReloadOutcome::Kind::SameContent;
        return outcome;
    }
    kdbx::Result<model::Database> database = decrypt(file.bytes, keys);
    if (!database) {
        outcome.kind = database.error.code == kdbx::ErrorCode::WrongKey ? ReloadOutcome::Kind::KeyChanged
                                                                         : ReloadOutcome::Kind::Unreadable;
        outcome.detail = database.error.detail;
        return outcome;
    }
    outcome.kind = ReloadOutcome::Kind::Loaded;
    outcome.database = std::move(*database.value);
    return outcome;
}

} // namespace work

} // namespace passwords::app
