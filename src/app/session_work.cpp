// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/session_work.h"

#include "app/wipe.h"
#include "vault/merge.h"

#include <algorithm>
#include <utility>
#include <vector>

namespace passwords::app {

// Conditional saves in a row that may find the file changed again before
// one gets through.
static constexpr int kMaxSaveAttempts = 5;

Credentials::Credentials(std::optional<std::string> password, std::string keyFilePath)
    : password(std::move(password))
    , keyFilePath(std::move(keyFilePath))
{
}

Credentials& Credentials::operator=(Credentials&& other) noexcept
{
    if (this == &other)
        return *this;
    if (password)
        wipe(*password);
    password = std::move(other.password);
    if (other.password)
        wipe(*other.password);
    other.password.reset();
    keyFilePath = std::move(other.keyFilePath);
    hardwareKey = other.hardwareKey;
    keptKey = std::move(other.keptKey);
    return *this;
}

Credentials::~Credentials()
{
    if (password)
        wipe(*password);
}

KeyChange& KeyChange::operator=(KeyChange&& other) noexcept
{
    if (this == &other)
        return *this;
    if (currentPassword)
        wipe(*currentPassword);
    currentPassword = std::move(other.currentPassword);
    if (other.currentPassword)
        wipe(*other.currentPassword);
    other.currentPassword.reset();
    if (password)
        wipe(*password);
    replacesPassword = other.replacesPassword;
    password = std::move(other.password);
    if (other.password)
        wipe(*other.password);
    other.password.reset();
    replacesKeyFile = other.replacesKeyFile;
    keyFilePath = std::move(other.keyFilePath);
    replacesKdf = other.replacesKdf;
    return *this;
}

KeyChange::~KeyChange()
{
    if (currentPassword)
        wipe(*currentPassword);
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

bool copyKdfAllowed(const kdbx::KdfParameters& copy, const kdbx::KdfParameters& open)
{
    // The open database's parameters passed the reader's limits, which keep
    // these products far from overflowing.
    if (copy.type == kdbx::KdfType::AesKdf) {
        if (copy.iterations > kMaxCopyAesKdfRounds)
            return false;
        return open.type != kdbx::KdfType::AesKdf || copy.iterations <= 8 * open.iterations;
    }
    if (copy.memoryBytes > kMaxCopyArgon2Memory
        || copy.iterations > kMaxCopyArgon2Work / std::max<uint64_t>(copy.memoryBytes, 1))
        return false;
    if (open.type == kdbx::KdfType::AesKdf)
        return true;
    return copy.memoryBytes <= 4 * open.memoryBytes
        && copy.memoryBytes * copy.iterations <= 8 * open.memoryBytes * open.iterations;
}

static constexpr std::string_view kHeavierCopy =
    "The copy asks for a key derivation far heavier than the open database's; lock and open it to take its settings";

bool isHeavierCopy(const kdbx::Error& error)
{
    return error.code == kdbx::ErrorCode::UnsupportedKdf && error.detail == kHeavierCopy;
}

kdbx::Result<model::Database> decrypt(std::string_view file, const Keys& keys, const KeyAccess* access,
                                      KeyFailure* failure, CopyLimit limit)
{
    const kdbx::Result<kdbx::KdfParameters> parameters = kdbx::readKdfParameters(file);
    if (!parameters)
        return {std::nullopt, parameters.error};
    if (sameKdf(*parameters.value, keys.transformed.kdf) || !keys.composite)
        return kdbx::read(file, keys.transformed);
    if (limit == CopyLimit::Relative && !copyKdfAllowed(*parameters.value, keys.transformed.kdf))
        return {std::nullopt, {kdbx::ErrorCode::UnsupportedKdf, std::string(kHeavierCopy)}};
    KeyFailure keyFailure;
    kdbx::Result<kdbx::TransformedKey> derived = deriveFor(keys, *parameters.value, access, keyFailure);
    if (keyFailure) {
        if (failure)
            *failure = keyFailure;
        return {std::nullopt, {kdbx::ErrorCode::None, "The hardware key did not answer"}};
    }
    if (!derived)
        return {std::nullopt, derived.error};
    kdbx::Result<model::Database> database = kdbx::read(file, *derived.value);
    wipe(*derived.value);
    return database;
}

CopyRead::~CopyRead()
{
    if (database)
        wipe(*database);
}

SaveOutcome::~SaveOutcome()
{
    wipe(database);
}

ReloadOutcome::~ReloadOutcome()
{
    wipe(database);
}

static UnlockError unlockErrorForCode(kdbx::ErrorCode code)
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

CopyRead readCopy(const std::string& path, const std::vector<Keys>& keys, const KeyAccess* access, CopyLimit limit)
{
    CopyRead read;
    const vault::FileRead file = vault::readFile(path);
    if (!file) {
        read.error = UnlockError::UnreadableFile;
        return read;
    }
    for (const Keys& key : keys) {
        KeyFailure failure;
        kdbx::Result<model::Database> database = decrypt(file.bytes, key, access, &failure, limit);
        if (database) {
            read.database = std::move(*database.value);
            read.error.reset();
            return read;
        }
        // A key that did not answer says more than another key's mismatch.
        if (failure)
            read.error = failure;
        else if (isHeavierCopy(database.error))
            read.error = UnlockError::HeavierCopy;
        else if (!read.error || (!isHardwareKeyError(*read.error) && *read.error != UnlockError::HeavierCopy))
            read.error = unlockErrorForCode(database.error.code);
    }
    if (!read.error)
        read.error = UnlockError::WrongKey;
    return read;
}

static std::optional<UnlockError> addKeyFile(const std::string& path, kdbx::CompositeKey& key, std::string& detail)
{
    vault::FileRead keyFile = vault::readFile(path, vault::kMaxKeyFileSize);
    if (!keyFile) {
        detail = keyFile.detail;
        return UnlockError::UnreadableKeyFile;
    }
    const bool valid = key.setKeyFile(keyFile.bytes);
    wipe(keyFile.bytes);
    if (!valid) {
        detail = "Damaged key file " + path;
        return UnlockError::UnreadableKeyFile;
    }
    return std::nullopt;
}

// The composite key, or the reason the key file spoiled it.
static std::optional<UnlockError> compose(const Credentials& credentials, kdbx::CompositeKey& key, std::string& detail)
{
    if (credentials.password)
        key.setPassword(*credentials.password);
    if (!credentials.keyFilePath.empty())
        return addKeyFile(credentials.keyFilePath, key, detail);
    return std::nullopt;
}

// Other keys plugged in with the slot set up, as a backup key carries
// another serial number than the one remembered.
static void addOtherKeys(std::vector<std::optional<hardware::KeySlot>>& attempts, const hardware::KeySlot& remembered,
                         const KeyAccess& access)
{
    for (const hardware::KeyInfo& info : access.keys->list()) {
        if (info.slots[size_t(remembered.slot - 1)].challengeResponse
            && (remembered.serial == 0 || info.serial != remembered.serial))
            attempts.push_back(hardware::KeySlot{info.serial, remembered.slot});
    }
}

UnlockResult unlock(const std::string& path, const Credentials& credentials, const KeyAccess* access)
{
    UnlockResult result;
    vault::FileRead file = vault::readFile(path);
    if (!file) {
        result.error = UnlockError::UnreadableFile;
        result.detail = file.detail;
        return result;
    }
    auto composite = std::make_shared<kdbx::CompositeKey>();
    if (credentials.keptKey) {
        *composite = *credentials.keptKey;
        composite->clearChallengeResponse();
    } else if (const std::optional<UnlockError> error = compose(credentials, *composite, result.detail)) {
        result.error = error;
        return result;
    }
    const kdbx::Result<kdbx::KdfParameters> parameters = kdbx::readKdfParameters(file.bytes);
    if (!parameters) {
        result.error = unlockErrorForCode(parameters.error.code);
        result.detail = parameters.error.detail;
        return result;
    }

    // Without a hardware key one attempt; with one, an attempt per key that
    // answers, until one opens the file.
    std::vector<std::optional<hardware::KeySlot>> attempts;
    if (!credentials.hardwareKey) {
        attempts.push_back(std::nullopt);
    } else if (!access || !access->keys || !access->keys->isSupported()) {
        result.error = UnlockError::HardwareKeyUnsupported;
        return result;
    } else if (credentials.hardwareKey->serial != 0) {
        attempts.push_back(credentials.hardwareKey);
    } else {
        addOtherKeys(attempts, *credentials.hardwareKey, *access);
        // None listed: asking any key tells why (missing, refused, not set up).
        if (attempts.empty())
            attempts.push_back(credentials.hardwareKey);
    }

    std::optional<UnlockError> keyError;
    bool answered = false;
    for (size_t i = 0; i < attempts.size(); ++i) {
        kdbx::CompositeKey key = *composite;
        std::optional<hardware::KeySlot> used = attempts[i];
        if (used) {
            const hardware::Response response = access->keys->challenge(
                *used, kdbx::hardwareChallenge(*parameters.value), access->interaction);
            if (!response) {
                keyError = unlockErrorFor(response.error);
                if (response.error == hardware::Error::Cancelled)
                    break;
                if (response.error == hardware::Error::NoKey && i == 0 && used->serial != 0)
                    addOtherKeys(attempts, *used, *access);
                continue;
            }
            answered = true;
            used->serial = response.serial;
            key.setChallengeResponse(response.bytes);
        }
        kdbx::Result<kdbx::TransformedKey> derived = kdbx::deriveKey(key, *parameters.value);
        key.clear();
        if (!derived) {
            result.error = unlockErrorForCode(derived.error.code);
            result.detail = derived.error.detail;
            return result;
        }
        auto opened = std::make_unique<Opened>();
        opened->keys.transformed = *derived.value;
        opened->keys.composite = composite;
        opened->keys.hardware = used;
        opened->keys.verified = true;
        wipe(*derived.value);
        kdbx::Result<model::Database> database = kdbx::read(file.bytes, opened->keys.transformed);
        if (!database) {
            result.error = unlockErrorForCode(database.error.code);
            result.detail = database.error.detail;
            if (database.error.code == kdbx::ErrorCode::WrongKey)
                continue;
            return result;
        }
        opened->database = std::move(*database.value);
        opened->identity = file.identity;
        result.error.reset();
        result.opened = std::move(opened);
        return result;
    }
    // A key that answered and did not open the file says nothing of which
    // part was wrong: that is WrongKey, set above.
    if (credentials.hardwareKey && !answered)
        result.error = keyError.value_or(UnlockError::HardwareKeyMissing);
    return result;
}

KeyResult deriveKey(const Credentials& credentials, const kdbx::KdfParameters& parameters,
                    const KeyAccess* access)
{
    KeyResult result;
    auto composite = std::make_shared<kdbx::CompositeKey>();
    if (const std::optional<UnlockError> error = compose(credentials, *composite, result.detail)) {
        result.error = error;
        return result;
    }
    Keys base;
    base.composite = composite;
    KeyResult derived = rekey(base, credentials.hardwareKey, parameters, access);
    if (!derived.keys) {
        result.error = derived.error;
        result.detail = derived.detail;
        return result;
    }
    return derived;
}

KeyResult changeKey(const Keys& current, const KeyChange& change, const kdbx::KdfParameters& parameters,
                    const KeyAccess* access)
{
    KeyResult result;
    if (!current.composite) {
        result.error = UnlockError::WrongKey;
        return result;
    }
    auto composite = std::make_shared<kdbx::CompositeKey>(*current.composite);
    if (change.replacesPassword) {
        if (change.password)
            composite->setPassword(*change.password);
        else
            composite->clearPassword();
    }
    if (change.replacesKeyFile) {
        composite->clearKeyFile();
        if (!change.keyFilePath.empty()) {
            if (const std::optional<UnlockError> error = addKeyFile(change.keyFilePath, *composite, result.detail)) {
                result.error = error;
                return result;
            }
        }
    }
    return rekey(current, current.hardware, parameters, access, std::move(composite));
}

CreateResult create(const std::string& path, model::Database database, const Credentials& credentials,
                    const kdbx::KdfParameters& parameters, const KeyAccess* access)
{
    CreateResult result;
    KeyResult key = deriveKey(credentials, parameters, access);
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

std::string refusalText(vault::MergeRefusal refusal)
{
    switch (refusal) {
    case vault::MergeRefusal::None:
        break;
    case vault::MergeRefusal::RemoteUuids:
        return "an entry or group in it has no UUID or shares one";
    case vault::MergeRefusal::LocalUuids:
        return "an entry or group here has no UUID or shares one";
    case vault::MergeRefusal::RootKind:
        return "its root group is an entry here, or the other way round";
    }
    return {};
}

bool looksUnfinished(const kdbx::Error& error)
{
    return error.code == kdbx::ErrorCode::Corrupted || error.code == kdbx::ErrorCode::NotKdbx;
}

SaveOutcome save(SaveRequest& request)
{
    if (request.copyOnly)
        return keyChanged(request);

    if (request.rotate) {
        // Before anything is written: a new seed, and the key's answer to it.
        PreparedKeys prepared = request.access ? prepareKeys(request.keys, *request.access)
                                               : PreparedKeys{std::nullopt, UnlockError::HardwareKeyUnsupported, {}};
        if (!prepared.keys) {
            SaveOutcome outcome = failed(request, vault::StorageError::None,
                                         "The hardware key did not answer: " + prepared.detail);
            outcome.keyFailure = prepared.failure;
            return outcome;
        }
        request.currentKeys = std::move(request.keys);
        request.keys = std::move(*prepared.keys);
        request.rotate = false;
    }

    vault::SaveCondition condition = request.base ? vault::SaveCondition::matching(*request.base)
                                                  : vault::SaveCondition::absent();
    vault::SaveOptions options;
    options.backupDirectory = request.backupDirectory;
    options.backupsToKeep = request.backupsToKeep;
    options.writeInPlace = request.writeInPlace;
    options.writeOver = request.writeOver;
    const KeyAccess* access = request.access ? &*request.access : nullptr;
    const Keys& onDisk = request.previousKeys ? *request.previousKeys
                                              : request.currentKeys ? *request.currentKeys : request.keys;
    bool merged = false;
    for (int attempt = 0; attempt < kMaxSaveAttempts; ++attempt) {
        const vault::SaveResult saved = vault::saveDatabase(request.path, request.snapshot, request.keys.transformed,
                                                            condition, options);
        if (saved) {
            SaveOutcome outcome;
            outcome.kind = SaveOutcome::Kind::Saved;
            outcome.identity = saved.identity;
            outcome.merged = merged;
            outcome.fellBackToInPlace = saved.wroteInPlace && !request.writeInPlace;
            if (merged)
                outcome.database = std::move(request.snapshot);
            if (request.currentKeys)
                outcome.written = request.keys;
            return outcome;
        }
        if (saved.error != vault::StorageError::Changed) {
            SaveOutcome outcome = failed(request, saved.error, saved.detail);
            outcome.keptCopy = saved.keptCopy;
            return outcome;
        }

        vault::FileRead file = vault::readFile(request.path);
        if (file.error == vault::StorageError::NotFound) {
            condition = vault::SaveCondition::absent();
            continue;
        }
        if (!file)
            return failed(request, file.error, file.detail);
        KeyFailure keyFailure;
        kdbx::Result<model::Database> disk = decrypt(file.bytes, onDisk, access, &keyFailure, request.copyLimit);
        if (!disk && !keyFailure && disk.error.code == kdbx::ErrorCode::WrongKey && request.previousKeys)
            disk = decrypt(file.bytes, request.currentKeys ? *request.currentKeys : request.keys, access, &keyFailure,
                           request.copyLimit);
        if (keyFailure) {
            SaveOutcome outcome = failed(request, vault::StorageError::None,
                                         "Another program's version needs the hardware key");
            outcome.keyFailure = keyFailure;
            return outcome;
        }
        if (!disk) {
            if (disk.error.code == kdbx::ErrorCode::WrongKey)
                return keyChanged(request);
            if (isHeavierCopy(disk.error)) {
                SaveOutcome outcome = failed(request, vault::StorageError::Io, disk.error.detail);
                outcome.heavierCopy = true;
                return outcome;
            }
            if (looksUnfinished(disk.error)) {
                SaveOutcome outcome = failed(request, vault::StorageError::Changed,
                                             "The file on disk is still being written: " + disk.error.detail);
                outcome.notReady = true;
                return outcome;
            }
            return failed(request, vault::StorageError::Io, "The file on disk cannot be read: " + disk.error.detail);
        }
        const vault::MergeReport report = vault::merge(request.snapshot, *disk.value);
        wipe(*disk.value);
        if (report.refused != vault::MergeRefusal::None)
            return failed(request, vault::StorageError::Io,
                          "The file on disk cannot be merged: " + refusalText(report.refused));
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
                     const Keys& keys, const KeyAccess* access, CopyLimit limit)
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
    KeyFailure keyFailure;
    kdbx::Result<model::Database> database = decrypt(file.bytes, keys, access, &keyFailure, limit);
    if (keyFailure) {
        outcome.kind = ReloadOutcome::Kind::KeyNeeded;
        outcome.keyFailure = keyFailure;
        return outcome;
    }
    if (!database) {
        outcome.kind = database.error.code == kdbx::ErrorCode::WrongKey ? ReloadOutcome::Kind::KeyChanged
                       : isHeavierCopy(database.error)                  ? ReloadOutcome::Kind::HeavierCopy
                       : looksUnfinished(database.error)                ? ReloadOutcome::Kind::NotReady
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
