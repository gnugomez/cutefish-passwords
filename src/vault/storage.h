// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "kdbx/kdbx.h"
#include "model/model.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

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
    // Written in place, the write failed and so did putting the previous
    // content back: the file may be damaged. SaveResult::keptCopy is a
    // whole copy of what it held, when one could be kept.
    NotRestored,
};

// The default and largest size readFile() accepts for a database; a save
// refuses to write more (TooLarge), as it could not be read back.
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
    // How many previous versions are kept: the newest at backupPath(), the
    // older ones with ".1", ".2"… after it, the oldest dropped first. 0
    // keeps none.
    int backupsToKeep = 1;
    // Writes over the file itself instead of replacing it (see
    // saveDatabase()), for folders where a new file cannot take the old
    // one's place.
    bool writeInPlace = false;
    // Writes in place by itself when the folder refuses the new file or
    // the replacement.
    bool fallBackToInPlace = true;
    // Runs after the bytes are written in place, before they are read
    // back: lets a test damage them.
    std::function<void(const std::string& target)> afterWriteInPlace;
    // Writes bytes over the file in place, the new ones and, on failure,
    // the previous ones, in place of the real write: lets a test make
    // either fail.
    std::function<bool(const std::string& target, std::string_view bytes)> writeOver;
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
    // Written over the file itself, asked for or because replacing it was
    // refused.
    bool wroteInPlace = false;
    // NotRestored: a whole copy of what the file held before, read back
    // and found equal; empty when none could be kept.
    std::string keptCopy;
};

// Serializes the database with kdbx::write() and puts it on disk:
//
// 1. A symbolic link is followed to the file it leads to (through every
//    hop), which is what gets replaced; the link stays.
// 2. A new file is created exclusively beside it, mode 0600, under an
//    unpredictable name ".~<name>.<random>.tmp" (a hidden name the common
//    file-sync clients skip as a temporary file), written and fsync()ed, then
//    read back from the disk and decrypted with `key`; unless that gives the
//    database meant, the save fails as Unverifiable. When it replaces a file
//    it takes that file's permission bits.
// 3. The condition is checked, the new file takes the old one's name, the
//    previous version becomes the backup at backupPath() (mode 0600; the
//    older backups move down, see SaveOptions::backupsToKeep), and the
//    directory is fsync()ed. A backup failure does not fail the save.
//
// On any failure the original is untouched and the new file removed.
// Temporary files left by a crash are not touched here: their names cannot
// collide with a later save's. See cleanStaleTemporaryFiles().
//
// Written in place (SaveOptions::writeInPlace, or when the folder refuses
// a new file or the rename, as some network and FUSE mounts do), the file
// keeps its inode, owner and permissions: the condition is checked, the
// current content is copied to the backup (or, with backups off, to a
// temporary safety copy in the backup directory or beside the file), the
// new bytes are written over it, truncated, fsync()ed, read back through a
// new descriptor and decrypted. If anything fails after the first byte is
// written, the previous content is written back and read back. Should that
// fail too, the save fails as NotRestored and the safety copy is never
// removed: it is renamed "<stem>.previous-<UTC date and time>.kdbx" beside
// the file (0600), or kept in the backup directory when the folder refuses
// it, and its path is SaveResult::keptCopy (the backup's when one was kept
// and reads back whole). A reader may see the file half written meanwhile,
// and a crash in that window leaves the backup or the safety copy as the
// only whole copy.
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

// Temporary files of an earlier save of the database at `path` that never
// finished (a crash): only names this code gives (".~<name>.<16 hex
// digits>.tmp"), regular files owned by this user, starting with the KDBX
// signature and untouched for `minimumAge`. One holding the same bytes as
// the database or its backup is removed; any other moves into the backup
// directory as "<backup name>.unfinished-<hex>.kdbx" (left in place
// without one). Returns how many were handled.
int cleanStaleTemporaryFiles(const std::string& path, const std::string& backupDirectory,
                             std::chrono::seconds minimumAge = std::chrono::hours(1));

// For the file a symbolic link at `path` leads to: "<name>.bak" beside it,
// or with a backup directory "<dir>/<name>.<hash>.bak", the hash being 12
// hex digits of the SHA-256 of the file's absolute path, so that databases
// of one name in different places do not share a backup.
std::string backupPath(const std::string& path, const std::string& backupDirectory = {});

// The previous versions saves have kept of the file at `path` that are
// there now, regular files only: backupPath() and its numbered older ones
// ("<backup>.1", "<backup>.2", ...), in the backup directory and beside the
// file, where they were kept before one was chosen. Newest first in each.
std::vector<std::string> existingBackups(const std::string& path, const std::string& backupDirectory);
// Removes those of `backups` that are still regular files; the paths that
// could not be removed.
std::vector<std::string> removeBackups(const std::vector<std::string>& backups);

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
