// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/kdbx.h"
#include "model/model.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

// The database file on disk. Every function blocks on the file system, so
// call it off the event loop, and takes every path as a parameter.
namespace passwords::vault {

// What a file was when it was read or written, so that "is the file on disk
// still the one I read?" can be asked later. The content hash decides; the
// rest lets statMatches() answer without reading.
struct FileIdentity
{
    bool operator==(const FileIdentity&) const = default;

    // Equal bytes, wherever and whenever they were written.
    bool sameContent(const FileIdentity& other) const { return size == other.size && sha256 == other.sha256; }

    uint64_t size = 0;
    int64_t modifiedSeconds = 0;
    int64_t modifiedNanoseconds = 0;
    uint64_t device = 0;
    uint64_t inode = 0;
    std::array<uint8_t, 32> sha256{};
};

enum class StorageError {
    None,
    // The file, or a directory on its path, does not exist.
    NotFound,
    // Refused by permissions or a read-only file system.
    PermissionDenied,
    // Larger than the limit given.
    TooLarge,
    // A directory or a device, not a file.
    NotRegularFile,
    // Any other failure of a read, write, sync or rename.
    Io,
    // A conditional save found the file on disk is no longer the expected one
    // (or is there when it should not be). Nothing was written.
    Changed,
    // The database could not be serialized.
    Serialization,
    // What was written did not read back as the database meant: the
    // original was left alone.
    Unverifiable,
};

// The default and largest size readFile() accepts for a database.
inline constexpr size_t kMaxDatabaseFileSize = 256u * 1024 * 1024;
// Key files of the "any file" kind are hashed whole; anything larger is
// surely a mistake.
inline constexpr size_t kMaxKeyFileSize = 64u * 1024 * 1024;

struct FileRead
{
    explicit operator bool() const { return error == StorageError::None; }

    std::string bytes;
    FileIdentity identity;
    StorageError error = StorageError::None;
    // errno of the failed call, or 0.
    int systemError = 0;
    // For a log, in English.
    std::string detail;
};

// The whole file, following symbolic links.
FileRead readFile(const std::string& path, size_t maxBytes = kMaxDatabaseFileSize);

// True when the file's size, modification time, device and inode are those
// of `identity`: a stat, no read. False is not proof of a change (another
// program may rewrite equal bytes), only a reason to read and compare.
bool statMatches(const std::string& path, const FileIdentity& identity);

// What a save requires of the file it replaces.
struct SaveCondition
{
    enum class Kind {
        // Replace whatever is there, or create it.
        Any,
        // Create it; Changed when a file is there.
        Absent,
        // Replace it only while its content is `expected`'s; Changed when it
        // differs or the file is gone.
        Matching,
    };

    static SaveCondition any() { return {}; }
    static SaveCondition absent() { return {Kind::Absent, {}}; }
    static SaveCondition matching(const FileIdentity& identity) { return {Kind::Matching, identity}; }

    Kind kind = Kind::Any;
    FileIdentity expected;
};

// Hooks for tests and for file systems that need them; the defaults are
// what the application uses.
struct SaveOptions
{
    // Replaces through an atomic exchange of the new and the old file where
    // the file system has one (see saveDatabase()). Off forces the plain
    // rename every file system has, which leaves a window open.
    bool useAtomicExchange = true;
    // Runs after the new file is written and verified, just before it
    // replaces the old one: lets a test change the file in that window.
    std::function<void()> beforeReplace;
    // Where the previous version is kept, instead of beside the file (a
    // synced folder would carry the backup to every device); created 0700
    // when missing. It may be on another file system. See backupPath().
    std::string backupDirectory;
};

struct SaveResult
{
    explicit operator bool() const { return error == StorageError::None; }

    StorageError error = StorageError::None;
    int systemError = 0;
    std::string detail;
    // The file written: the target of a symbolic link, or a conflict copy.
    std::string path;
    // Of what was written, for the next conditional save.
    FileIdentity identity;
};

// Serializes the database with kdbx::write() and puts it on disk:
//
// 1. A symbolic link is followed to the file it leads to (through every
//    hop), which is what gets replaced; the link stays.
// 2. A new file is created exclusively beside it, mode 0600, under an
//    unpredictable name ".<name>.<random>.tmp", written and fsync()ed, then
//    read back from the disk and decrypted with `key`; unless that gives the
//    database meant, the save fails as Unverifiable. When it replaces a file
//    it takes that file's permission bits.
// 3. The condition is checked, the new file takes the old one's name, the
//    previous version becomes the backup at backupPath() (mode 0600, one
//    backup, replaced by each save), and the directory is fsync()ed. A
//    backup failure does not fail the save.
//
// On any failure the original is untouched and the new file removed.
// Temporary files left by a crash are never touched: their names cannot
// collide with a later save's, and one may hold the only copy of something.
//
// The check and the replacement in step 3: where the file system has
// renameat2(RENAME_EXCHANGE) (ext4, btrfs, XFS, tmpfs and others) the new
// and the old file swap names in one step and the file swapped out is
// hashed afterwards. If it was not the expected one (another program
// replaced the file in the meantime), the swap is undone and the result is
// Changed, so the other program's write is never lost, only bounced back to
// its name. What remains is a writer that changes the old file in place
// through a descriptor it opened before the swap; it then writes into the
// backup. Where there is no exchange the check is a hash of the current
// file just before rename(2), and a replacement by another program between
// the two (microseconds) is overwritten; its bytes are not kept. A lock
// file would not narrow this: file-sync tools neither take nor honour one.
SaveResult saveDatabase(const std::string& path, const model::Database& database, const kdbx::TransformedKey& key,
                        const SaveCondition& condition = {}, const SaveOptions& options = {});

// Writes bytes already encrypted and checked by the caller, the same way
// but without the read-back decryption.
SaveResult saveEncrypted(const std::string& path, std::string_view bytes, const SaveCondition& condition = {},
                         const SaveOptions& options = {});

// For the file a symbolic link at `path` leads to: "<name>.bak" beside it,
// or with a backup directory "<dir>/<name>.<hash>.bak", the hash being 12
// hex digits of the SHA-256 of the file's absolute path, so that databases
// of one name in different places do not share a backup.
std::string backupPath(const std::string& path, const std::string& backupDirectory = {});

// "<dir>/<stem>.unmerged-<UTC date and time>[-<n>].kdbx" beside `path`,
// where the user finds it; `attempt` 0 has no number. Not "conflict":
// file-sync tools name their own conflict copies with that word and may
// resolve or remove a file they take for one.
std::string conflictCopyPath(const std::string& path, model::Time now, int attempt = 0);

// Writes the database as a new file beside `path`, never over an existing
// one, named by conflictCopyPath(); the result's path says where.
SaveResult saveConflictCopy(const std::string& path, const model::Database& database,
                            const kdbx::TransformedKey& key, model::Time now);
SaveResult saveEncryptedConflictCopy(const std::string& path, std::string_view bytes, model::Time now);

} // namespace passwords::vault
