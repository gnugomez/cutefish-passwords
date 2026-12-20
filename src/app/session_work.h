// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/kdbx.h"
#include "model/model.h"
#include "vault/storage.h"

#include <memory>
#include <optional>
#include <string>
#include <string_view>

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
    Credentials& operator=(Credentials&&) = default;
    ~Credentials();

    // Nullopt for a key file alone; an empty password counts as given.
    std::optional<std::string> password;
    // Empty for none.
    std::string keyFilePath;
};

enum class UnlockError {
    // The password or key file does not open the database. Also what a
    // database looks like that other devices protect with a hardware key's
    // challenge-response besides: nothing in the file tells the two apart.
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
};

namespace work {

// What a database is open with: the transformed key that encrypts and
// decrypts the file, and the composite key it was derived from. Another
// program saving the file may give it a new KDF seed (some do on every
// save), and the transformed key then no longer opens it: the composite
// key derives the new one. The composite key holds hashes of the password
// and key file, not the password. Wiped when the last copy goes.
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
};

// Decrypts with the transformed key while the file's KDF parameters are
// those it was derived with; otherwise derives again from the composite
// key first, which is slow.
kdbx::Result<model::Database> decrypt(std::string_view file, const Keys& keys);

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

// Reads the file and the key file, derives the key and decrypts.
UnlockResult unlock(const std::string& path, const Credentials& credentials);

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

// Reads the key file and derives with `parameters`.
KeyResult deriveKey(const Credentials& credentials, const kdbx::KdfParameters& parameters);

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
                    const kdbx::KdfParameters& parameters);

struct SaveRequest
{
    SaveRequest() = default;
    SaveRequest(SaveRequest&&) = default;
    SaveRequest& operator=(SaveRequest&&) = default;
    ~SaveRequest();

    std::string path;
    model::Database snapshot;
    Keys keys;
    // What the file on disk is encrypted with when it is not `keys`: while
    // new credentials have not been saved yet.
    std::optional<Keys> previousKeys;
    // The file as last read or written; nullopt when it should not exist.
    std::optional<vault::FileIdentity> base;
    // For a conflict copy's name.
    model::Time now = 0;
    // Where the previous version goes; empty: beside the file.
    std::string backupDirectory;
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
    // A final save that could write neither: the snapshot, encrypted and
    // verified, for a later attempt. Holds no plain text.
    std::string unwritten;
};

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
    };

    ReloadOutcome() = default;
    ReloadOutcome(ReloadOutcome&&) = default;
    ReloadOutcome& operator=(ReloadOutcome&&) = default;
    ~ReloadOutcome();

    Kind kind = Kind::Unreadable;
    vault::FileIdentity identity;
    model::Database database;
    std::string detail;
};

ReloadOutcome reload(const std::string& path, const std::optional<vault::FileIdentity>& known,
                     const Keys& keys);

} // namespace work

} // namespace passwords::app
