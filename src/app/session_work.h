// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "hardware/keys.h"
#include "kdbx/kdbx.h"
#include "model/model.h"
#include "vault/merge.h"
#include "vault/storage.h"

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The session's slow work, run on a pool thread. Each function owns what
// it is given and touches nothing else, so it may finish after the session
// that asked for it has gone. Whatever holds decrypted content wipes it in
// its destructor, so a result that is dropped (cancelled, or late) is
// wiped too.
namespace passwords::app {

// What unlocks a database. The password is wiped when this goes.
struct Credentials
{
    Credentials() = default;
    Credentials(std::optional<std::string> password, std::string keyFilePath);
    Credentials(Credentials&&) = default;
    // Wipes the password it held before taking the other's.
    Credentials& operator=(Credentials&& other) noexcept;
    ~Credentials();

    // Nullopt for a key file alone; an empty password counts as given.
    std::optional<std::string> password;
    // Empty for none.
    std::string keyFilePath;
    // The hardware key whose answer joins the password and key file;
    // nullopt for none. A serial number of 0, or of a key not plugged in,
    // lets any plugged-in key with that slot set up try.
    std::optional<hardware::KeySlot> hardwareKey;
    // In place of the password and key file: their part of the composite
    // key, kept from an earlier unlock. The hardware key is still asked.
    std::shared_ptr<const kdbx::CompositeKey> keptKey;
};

// A change of what opens the database, the hardware key aside: what it
// does not replace stays as it is. The passwords are wiped when this goes.
struct KeyChange
{
    KeyChange() = default;
    KeyChange(KeyChange&&) = default;
    // Wipes the passwords it held before taking the other's.
    KeyChange& operator=(KeyChange&& other) noexcept;
    ~KeyChange();

    // The password the database opens with now. While it has one, a change
    // without it, or with another, is refused (Session::changeKey()).
    std::optional<std::string> currentPassword;

    bool replacesPassword = false;
    // The new password; nullopt for none. An empty one counts as given.
    std::optional<std::string> password;
    bool replacesKeyFile = false;
    // The new key file; empty for none.
    std::string keyFilePath;
    // The key derivation takes the parameters a new database gets
    // (SessionEnvironment::newKdfParameters) in place of the current ones.
    bool replacesKdf = false;
};

enum class UnlockError {
    // The password, key file or hardware key does not open the database.
    // Also what a database looks like that other devices protect with a
    // hardware key when none was given: nothing in the file tells.
    WrongKey,
    // The database file cannot be read: missing, refused or failing.
    UnreadableFile,
    // The key file cannot be read, or is a damaged key file.
    UnreadableKeyFile,
    // Not a KDBX 4 file, or one using a cipher or KDF this does not know.
    UnsupportedFormat,
    // A database in an older version of the format, which its program
    // converts to version 4.
    OlderVersion,
    // KDBX 4 whose content fails its checks.
    Corrupted,
    // A hardware key is needed and none that answers is plugged in.
    HardwareKeyMissing,
    // The key has no challenge-response configuration in that slot.
    HardwareKeyNotSetUp,
    // The key waited for a touch that did not come.
    HardwareKeyNotTouched,
    // The wait for a touch was cancelled.
    HardwareKeyCancelled,
    // A key is plugged in but this user may not use it.
    HardwareKeyDenied,
    // Unplugged during the exchange, or the exchange went wrong.
    HardwareKeyFailed,
    // This build cannot use hardware keys.
    HardwareKeyUnsupported,
    // While unlocked: the key plugged in is not the database's.
    HardwareKeyOther,
    // Another copy of the open database asks for a key derivation far
    // heavier than the open database's (work::copyKdfAllowed()): locking
    // and unlocking by hand lets such a copy be read.
    HeavierCopy,
};

// True for the errors that say the hardware key, not the file or the
// password, kept the work from being done.
bool isHardwareKeyError(UnlockError error);
UnlockError unlockErrorFor(hardware::Error error);

namespace work {

// How work on the pool reaches the hardware key a database needs: the
// keys, and how a wait for a touch is told of and cancelled.
struct KeyAccess
{
    std::shared_ptr<hardware::HardwareKeys> keys;
    hardware::Interaction interaction;
};

// What a database is open with: the transformed key that encrypts and
// decrypts the file, and the composite key it was derived from. Another
// program saving the file may give it a new KDF seed (some do on every
// save), and the transformed key then no longer opens it: the composite
// key derives the new one. The composite key holds hashes of the password
// and key file, not the password, and never a hardware key's answer: that
// is only good for one seed, so it is asked for again for each new seed
// and is not kept. Wiped when the last copy goes.
struct Keys
{
    Keys() = default;
    Keys(const Keys&) = default;
    Keys& operator=(const Keys&) = default;
    Keys(Keys&&) = default;
    Keys& operator=(Keys&&) = default;
    ~Keys();

    kdbx::TransformedKey transformed;
    std::shared_ptr<const kdbx::CompositeKey> composite;
    // The slot whose answer joins the composite key, and the serial number
    // of the key that last gave one; nullopt without a hardware key.
    std::optional<hardware::KeySlot> hardware;
    // The key with that serial number has shown it holds the secret: its
    // answer opened the file or made these keys, and no key came or went
    // since. Otherwise a key is trusted for a new seed only once its answer
    // to the current seed derives these keys again: another key may carry
    // the same serial number.
    bool verified = false;
};

// What stopped work that needed the hardware key; nullopt when nothing did.
using KeyFailure = std::optional<UnlockError>;

// Derives `keys`' composite key, with the hardware key's answer to this
// seed when the keys have one, for `parameters`. Slow; may wait for a
// touch.
kdbx::Result<kdbx::TransformedKey> deriveFor(const Keys& keys, const kdbx::KdfParameters& parameters,
                                             const KeyAccess* access, KeyFailure& failure,
                                             uint32_t* serial = nullptr);

// The most a copy of the open database (a conflict copy, a sync download,
// the file rewritten by another program) may ask of the key derivation,
// against `open`, the open database's: at most 4 times its Argon2 memory
// and 8 times its work (memory times passes, or AES-KDF rounds), and never
// above kMaxCopyArgon2Memory, kMaxCopyArgon2Work or kMaxCopyAesKdfRounds.
// Opening a file by hand keeps the reader's own, wider limits: the user
// waits for that one and can stop it. CopyLimit::ReaderOnly keeps only
// those for a copy too, once the user has unlocked by hand after such a
// copy was refused.
inline constexpr uint64_t kMaxCopyArgon2Memory = 1ull << 30;
inline constexpr uint64_t kMaxCopyArgon2Work = 1ull << 35;
inline constexpr uint64_t kMaxCopyAesKdfRounds = 1ull << 28;
bool copyKdfAllowed(const kdbx::KdfParameters& copy, const kdbx::KdfParameters& open);

enum class CopyLimit {
    // copyKdfAllowed() against the open database's parameters.
    Relative,
    // Only the reader's own limits.
    ReaderOnly,
};

// Decrypts with the transformed key while the file's KDF parameters are
// those it was derived with; otherwise derives again from the composite
// key first, which is slow and, with a hardware key, asks it for the new
// seed's answer through `access`. With CopyLimit::Relative, parameters
// copyKdfAllowed() refuses are UnsupportedKdf before any derivation, and
// isHeavierCopy() tells them. When the key does not answer, the result has
// no value and `failure` says why.
kdbx::Result<model::Database> decrypt(std::string_view file, const Keys& keys, const KeyAccess* access = nullptr,
                                      KeyFailure* failure = nullptr, CopyLimit limit = CopyLimit::Relative);
bool isHeavierCopy(const kdbx::Error& error);

// Another copy of the database, read with the first of the keys that opens
// it; wiped when it goes.
struct CopyRead
{
    CopyRead() = default;
    CopyRead(CopyRead&&) = default;
    CopyRead& operator=(CopyRead&&) = default;
    ~CopyRead();

    std::optional<model::Database> database;
    // Why it did not open: the file, the keys, or the hardware key.
    std::optional<UnlockError> error;
};

// Reads the file at `path` and decrypts it with each of `keys` in turn, as
// decrypt() does: a copy saved with another seed is derived for again, and
// with a hardware key that asks the key. A copy no key opens is WrongKey,
// unless the hardware key did not answer; one refused for its key
// derivation is HeavierCopy.
CopyRead readCopy(const std::string& path, const std::vector<Keys>& keys, const KeyAccess* access = nullptr,
                  CopyLimit limit = CopyLimit::Relative);

// New keys for a save with a seed never written before: the same
// credentials, the hardware key's answer to the new seed. The key asked is
// the one that answered last; when that one is not plugged in, a key that
// answers the current seed as it did is taken instead (a backup key with
// the same secret), and any other is refused as HardwareKeyOther, so that
// a file is never written that the database's key cannot open. A key that
// answered without a touch is asked twice and must answer the same.
struct PreparedKeys
{
    std::optional<Keys> keys;
    KeyFailure failure;
    std::string detail;
};
PreparedKeys prepareKeys(const Keys& current, const KeyAccess& access);

// Checks that a plugged-in key answers for `current` (as prepareKeys()
// finds one): its slot, with the serial number of the key that did.
struct Identified
{
    std::optional<hardware::KeySlot> key;
    KeyFailure failure;
};
Identified identifyKey(const Keys& current, const KeyAccess& access);

// A decrypted database with its key and the identity of the file it came
// from; wiped when it goes.
struct Opened
{
    Opened() = default;
    Opened(Opened&&) = default;
    Opened& operator=(Opened&&) = default;
    ~Opened();

    model::Database database;
    Keys keys;
    vault::FileIdentity identity;
};

struct UnlockResult
{
    std::optional<UnlockError> error;
    std::string detail;
    std::unique_ptr<Opened> opened;
};

// Reads the file and the key file, asks the hardware key, derives the key
// and decrypts.
UnlockResult unlock(const std::string& path, const Credentials& credentials, const KeyAccess* access = nullptr);

struct KeyResult
{
    KeyResult() = default;
    KeyResult(KeyResult&&) = default;
    KeyResult& operator=(KeyResult&&) = default;
    ~KeyResult();

    std::optional<UnlockError> error;
    std::string detail;
    std::optional<Keys> keys;
};

// Reads the key file, asks the hardware key for the seed's answer, and
// derives with `parameters`.
KeyResult deriveKey(const Credentials& credentials, const kdbx::KdfParameters& parameters,
                    const KeyAccess* access = nullptr);

// The same credentials as `current` (password and key file), or those of
// `composite` when given, with another hardware key, or none, derived with
// `parameters`. A key on `current` must answer first; when `hardwareKey`
// is that key, the one that answered is asked for the new seed.
KeyResult rekey(const Keys& current, std::optional<hardware::KeySlot> hardwareKey,
                const kdbx::KdfParameters& parameters, const KeyAccess* access,
                std::shared_ptr<const kdbx::CompositeKey> composite = nullptr);

// `current` with the password or key file `change` replaces, reading the
// new key file, and the same hardware key; as rekey().
KeyResult changeKey(const Keys& current, const KeyChange& change, const kdbx::KdfParameters& parameters,
                    const KeyAccess* access);

struct CreateResult
{
    // Set when the key file could not be read.
    std::optional<UnlockError> keyError;
    vault::StorageError storageError = vault::StorageError::None;
    std::string detail;
    std::unique_ptr<Opened> opened;
};

// Derives, then writes the database as a new file; never over one.
CreateResult create(const std::string& path, model::Database database, const Credentials& credentials,
                    const kdbx::KdfParameters& parameters, const KeyAccess* access = nullptr);

struct SaveRequest
{
    SaveRequest() = default;
    SaveRequest(SaveRequest&&) = default;
    SaveRequest& operator=(SaveRequest&&) = default;
    ~SaveRequest();

    std::string path;
    model::Database snapshot;
    // What the file is written with.
    Keys keys;
    // What the file on disk is encrypted with when it is not `keys`: while
    // new credentials have not been saved yet.
    std::optional<Keys> previousKeys;
    // What the file on disk is encrypted with when `keys` are the same
    // credentials with a new seed, as each save with a hardware key takes.
    std::optional<Keys> currentKeys;
    // With a hardware key, for another program's version met on the way.
    std::optional<KeyAccess> access;
    // With a hardware key and no new seed prepared: the save takes one
    // first (prepareKeys()); a final save does not wait for a touch.
    bool rotate = false;
    // The file as last read or written; nullopt when it should not exist.
    std::optional<vault::FileIdentity> base;
    // For a conflict copy's name.
    model::Time now = 0;
    // Where the previous version goes; empty: beside the file.
    std::string backupDirectory;
    int backupsToKeep = 1;
    bool writeInPlace = false;
    std::function<bool(const std::string& target, std::string_view bytes)> writeOver;
    // For another program's version met on the way.
    CopyLimit copyLimit = CopyLimit::Relative;
    // Nobody is left to merge or retry: if the file cannot take the
    // snapshot, it goes to a conflict copy, or failing that comes back
    // encrypted in `unwritten`.
    bool final = false;
    // Only the conflict copy, the file being encrypted with another key.
    bool copyOnly = false;
};

struct SaveOutcome
{
    enum class Kind {
        Saved,
        // The file on disk no longer opens with the key.
        KeyChanged,
        Failed,
    };

    SaveOutcome() = default;
    SaveOutcome(SaveOutcome&&) = default;
    SaveOutcome& operator=(SaveOutcome&&) = default;
    ~SaveOutcome();

    Kind kind = Kind::Failed;
    // Of the file written.
    vault::FileIdentity identity;
    // The snapshot took in what another program had written; `merged`
    // then holds what was saved.
    bool merged = false;
    model::Database database;
    vault::StorageError error = vault::StorageError::None;
    std::string detail;
    // Where a final save put what the file could not take.
    std::string conflictCopy;
    // vault::SaveResult::keptCopy of a write in place that could not be undone.
    std::string keptCopy;
    // The version on disk was refused for its key derivation (isHeavierCopy()).
    bool heavierCopy = false;
    // A final save that could write neither: the snapshot, encrypted and
    // verified, for a later attempt. Holds no plain text.
    std::string unwritten;
    // Why a save that needed the hardware key did not get its answer.
    KeyFailure keyFailure;
    // What the file was written with, when the save took a new seed.
    std::optional<Keys> written;
    // Written over the file, though replacing it was asked for.
    bool fellBackToInPlace = false;
    // The file changed on disk and reads as cut short: another program is
    // still writing it. Nothing was written; try again a little later.
    bool notReady = false;
};

// Why vault::merge() refused, for a log, in English.
std::string refusalText(vault::MergeRefusal refusal);

// Bytes that fail to open for a reason a file still being written gives:
// cut short, or not a database yet.
bool looksUnfinished(const kdbx::Error& error);

// Saves the snapshot with a conditional save; when the file changed, reads
// it with the key, merges it into the snapshot and tries again.
SaveOutcome save(SaveRequest& request);

// Writes encrypted bytes kept by a failed final save as a conflict copy.
SaveOutcome saveUnwritten(const std::string& path, const std::string& bytes, model::Time now);

struct ReloadOutcome
{
    enum class Kind {
        // As far as a stat tells, the file is the one known.
        Unchanged,
        // Rewritten, but with the same bytes; `identity` is the new one.
        SameContent,
        Loaded,
        Missing,
        KeyChanged,
        // Unreadable for now: being written, refused, damaged.
        Unreadable,
        // Written with a new seed, and the hardware key did not answer it;
        // `keyFailure` says why.
        KeyNeeded,
        // Cut short or not a database yet: another program is still
        // writing it. Worth reading again a little later.
        NotReady,
        // Refused for its key derivation (isHeavierCopy()).
        HeavierCopy,
    };

    ReloadOutcome() = default;
    ReloadOutcome(ReloadOutcome&&) = default;
    ReloadOutcome& operator=(ReloadOutcome&&) = default;
    ~ReloadOutcome();

    Kind kind = Kind::Unreadable;
    vault::FileIdentity identity;
    model::Database database;
    std::string detail;
    KeyFailure keyFailure;
};

ReloadOutcome reload(const std::string& path, const std::optional<vault::FileIdentity>& known,
                     const Keys& keys, const KeyAccess* access = nullptr, CopyLimit limit = CopyLimit::Relative);

} // namespace work

} // namespace passwords::app
