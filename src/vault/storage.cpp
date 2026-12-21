// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "vault/storage.h"

#include "vault/generator.h"

#include <botan/hash.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <memory>
#include <optional>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace passwords::vault {

namespace {

// Symbolic links followed before giving up, as the kernel's own limit.
constexpr int kMaxLinkHops = 40;
constexpr int kMaxTemporaryNameAttempts = 16;
constexpr int kMaxConflictCopyAttempts = 100;
// Hidden, and skipped as temporary by the common file-sync clients.
constexpr std::string_view kTemporaryPrefix = ".~";

class Descriptor
{
public:
    explicit Descriptor(int fd = -1) : m_fd(fd) {}
    ~Descriptor() { reset(); }

    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;

    int get() const { return m_fd; }
    explicit operator bool() const { return m_fd >= 0; }
    void reset()
    {
        if (m_fd >= 0)
            ::close(m_fd);
        m_fd = -1;
    }

private:
    int m_fd;
};

StorageError errorFor(int error)
{
    switch (error) {
    case ENOENT:
    case ENOTDIR:
        return StorageError::NotFound;
    case EACCES:
    case EPERM:
    case EROFS:
        return StorageError::PermissionDenied;
    default:
        return StorageError::Io;
    }
}

std::string describe(const std::string& what, int error)
{
    return what + ": " + std::strerror(error);
}

std::array<uint8_t, 32> sha256(std::string_view bytes)
{
    const auto hash = Botan::HashFunction::create_or_throw("SHA-256");
    hash->update(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    std::array<uint8_t, 32> digest{};
    hash->final(digest.data());
    return digest;
}

FileIdentity identityOf(const struct stat& status, std::string_view bytes)
{
    FileIdentity identity;
    identity.size = uint64_t(status.st_size);
    identity.modifiedSeconds = int64_t(status.st_mtim.tv_sec);
    identity.modifiedNanoseconds = int64_t(status.st_mtim.tv_nsec);
    identity.device = uint64_t(status.st_dev);
    identity.inode = uint64_t(status.st_ino);
    identity.sha256 = sha256(bytes);
    return identity;
}

// Reads from the start; false with errno set, or with `tooLarge` set when
// the file holds more than `maxBytes`.
bool readAll(int fd, size_t maxBytes, std::string& out, bool& tooLarge)
{
    out.clear();
    tooLarge = false;
    char buffer[64 * 1024];
    off_t offset = 0;
    for (;;) {
        const ssize_t count = ::pread(fd, buffer, sizeof buffer, offset);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (count == 0)
            return true;
        if (out.size() + size_t(count) > maxBytes) {
            tooLarge = true;
            return false;
        }
        out.append(buffer, size_t(count));
        offset += count;
    }
}

bool writeAll(int fd, std::string_view bytes)
{
    size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t count = ::write(fd, bytes.data() + done, bytes.size() - done);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        done += size_t(count);
    }
    return true;
}

std::string directoryOf(const std::string& path)
{
    const size_t slash = path.rfind('/');
    if (slash == std::string::npos)
        return ".";
    if (slash == 0)
        return "/";
    return path.substr(0, slash);
}

std::string nameOf(const std::string& path)
{
    const size_t slash = path.rfind('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

// The file a chain of symbolic links ends at, whether or not it exists. A
// broken link resolves to the path it names, which a save then creates.
std::string resolveLinks(const std::string& path, int& error)
{
    error = 0;
    std::string current = path;
    for (int hop = 0; hop < kMaxLinkHops; ++hop) {
        struct stat status{};
        if (::lstat(current.c_str(), &status) != 0) {
            if (errno == ENOENT)
                return current;
            error = errno;
            return current;
        }
        if (!S_ISLNK(status.st_mode))
            return current;
        std::string target(size_t(status.st_size > 0 ? status.st_size : 4096) + 1, '\0');
        const ssize_t length = ::readlink(current.c_str(), target.data(), target.size());
        if (length < 0) {
            error = errno;
            return current;
        }
        target.resize(size_t(length));
        current = target.starts_with('/') ? target : directoryOf(current) + "/" + target;
    }
    error = ELOOP;
    return current;
}

std::string randomHex(size_t bytes)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string random(bytes, '\0');
    systemRandom()(reinterpret_cast<uint8_t*>(random.data()), random.size());
    std::string out;
    for (const char byte : random) {
        out.push_back(digits[uint8_t(byte) >> 4]);
        out.push_back(digits[uint8_t(byte) & 0x0F]);
    }
    return out;
}

SaveResult failure(StorageError error, const std::string& what, int systemError = 0)
{
    SaveResult result;
    result.error = error;
    result.systemError = systemError;
    result.detail = systemError ? describe(what, systemError) : what;
    return result;
}

SaveResult systemFailure(const std::string& what)
{
    const int error = errno;
    return failure(errorFor(error), what, error);
}

bool syncDirectory(const std::string& directory)
{
    const Descriptor fd(::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    return fd && ::fsync(fd.get()) == 0;
}

bool isUnsupported(int error)
{
    return error == EINVAL || error == ENOSYS || error == EOPNOTSUPP || error == ENOTTY;
}

// A file of ours created exclusively in a directory, removed when this goes
// unless it was handed on.
class TemporaryFile
{
public:
    TemporaryFile(const std::string& directory, const std::string& name)
    {
        for (int attempt = 0; attempt < kMaxTemporaryNameAttempts; ++attempt) {
            std::string path = directory + "/" + std::string(kTemporaryPrefix) + name + "." + randomHex(8) + ".tmp";
            const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
            if (fd >= 0) {
                m_fd = std::make_unique<Descriptor>(fd);
                m_path = std::move(path);
                return;
            }
            if (errno != EEXIST)
                break;
        }
        m_error = errno;
    }
    ~TemporaryFile()
    {
        if (!m_path.empty())
            ::unlink(m_path.c_str());
    }

    TemporaryFile(const TemporaryFile&) = delete;
    TemporaryFile& operator=(const TemporaryFile&) = delete;

    bool isValid() const { return !m_path.empty(); }
    int error() const { return m_error; }
    int fd() const { return m_fd->get(); }
    const std::string& path() const { return m_path; }
    // The name now belongs to something else: never unlink it.
    void release()
    {
        m_path.clear();
        m_fd.reset();
    }

private:
    std::unique_ptr<Descriptor> m_fd;
    std::string m_path;
    int m_error = 0;
};

using Verify = std::function<bool(std::string_view bytes)>;

// Creates the directory and any missing parent, each 0700; true when it is
// there afterwards.
bool ensureDirectory(const std::string& directory)
{
    struct stat status{};
    if (::stat(directory.c_str(), &status) == 0)
        return S_ISDIR(status.st_mode);
    if (errno != ENOENT)
        return false;
    const std::string parent = directoryOf(directory);
    if (parent != directory && !ensureDirectory(parent))
        return false;
    return ::mkdir(directory.c_str(), 0700) == 0 || errno == EEXIST;
}

// "<name>.<12 hex digits of the SHA-256 of the file's absolute path>.bak":
// two databases of one name in different places keep apart.
std::string backupName(const std::string& target)
{
    std::error_code error;
    std::filesystem::path absolute = std::filesystem::weakly_canonical(target, error);
    if (error)
        absolute = std::filesystem::absolute(target, error).lexically_normal();
    const std::array<uint8_t, 32> digest = sha256(absolute.string());
    static constexpr char digits[] = "0123456789abcdef";
    std::string hash;
    for (size_t i = 0; i < 6; ++i) {
        hash.push_back(digits[digest[i] >> 4]);
        hash.push_back(digits[digest[i] & 0x0F]);
    }
    return nameOf(target) + "." + hash + ".bak";
}

std::string backupFor(const std::string& target, const std::string& backupDirectory)
{
    if (backupDirectory.empty())
        return target + ".bak";
    std::string directory = backupDirectory;
    while (directory.size() > 1 && directory.back() == '/')
        directory.pop_back();
    return directory + "/" + backupName(target);
}

// Writes a 0600 copy of `bytes` as the backup, through a temporary file of
// its own beside it, so a reader never sees half of it.
bool writeBackupCopy(const std::string& backup, std::string_view bytes)
{
    const std::string directory = directoryOf(backup);
    if (!ensureDirectory(directory))
        return false;
    TemporaryFile file(directory, nameOf(backup));
    if (!file.isValid() || !writeAll(file.fd(), bytes) || ::fsync(file.fd()) != 0)
        return false;
    if (::rename(file.path().c_str(), backup.c_str()) != 0)
        return false;
    file.release();
    return true;
}

// Moves the backups down one place to make room at `backup`, dropping the
// oldest; false with `keep` 0, when there is to be no backup at all.
bool makeRoomForBackup(const std::string& backup, int keep)
{
    if (keep <= 0)
        return false;
    const auto numbered = [&backup](int n) { return backup + "." + std::to_string(n); };
    ::unlink(numbered(keep - 1).c_str());
    for (int n = keep - 2; n >= 1; --n)
        ::rename(numbered(n).c_str(), numbered(n + 1).c_str());
    if (keep > 1)
        ::rename(backup.c_str(), numbered(1).c_str());
    return true;
}

bool keepBackup(const std::string& backup, std::string_view bytes, int keep)
{
    if (keep <= 0 || !ensureDirectory(directoryOf(backup)))
        return false;
    makeRoomForBackup(backup, keep);
    return writeBackupCopy(backup, bytes);
}

bool overwrite(const std::string& target, std::string_view bytes)
{
    const Descriptor fd(::open(target.c_str(), O_WRONLY | O_CLOEXEC));
    if (!fd)
        return false;
    size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t count = ::pwrite(fd.get(), bytes.data() + done, bytes.size() - done, off_t(done));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        done += size_t(count);
    }
    return ::ftruncate(fd.get(), off_t(bytes.size())) == 0 && ::fsync(fd.get()) == 0;
}

// Errors of a folder that will not take a new file or a rename, though the
// file itself may still be written.
bool refusesReplacement(int error)
{
    return error == EACCES || error == EPERM || error == EXDEV || error == EBUSY || isUnsupported(error);
}

// The content of the current file as a FileRead, for the checks below.
FileRead readCurrent(const std::string& target)
{
    return readFile(target, kMaxDatabaseFileSize);
}

// "<dir>/<stem>.previous-<UTC date and time>[-<n>].kdbx" beside the
// target, made exclusively.
std::string previousCopyName(const std::string& directory, const std::string& target, int attempt)
{
    std::string stem = nameOf(target);
    if (const size_t dot = stem.rfind('.'); dot != std::string::npos && dot > 0)
        stem.resize(dot);
    const time_t seconds = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&seconds, &utc);
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y-%m-%dT%H%M%SZ", &utc);
    std::string name = stem + ".previous-" + stamp;
    if (attempt > 0)
        name += "-" + std::to_string(attempt + 1);
    return directory + "/" + name + ".kdbx";
}

bool holds(const std::string& path, std::string_view bytes)
{
    const FileRead read = readFile(path, kMaxDatabaseFileSize);
    return read && read.bytes == bytes;
}

// Gives the safety copy a name the user recognizes, beside the target when
// its folder takes one, else in the folder it is in; the path it ends up
// at, read back whole, or empty.
std::string keepSafetyCopy(TemporaryFile& safety, const std::string& target, std::string_view bytes)
{
    for (const std::string& directory : {directoryOf(target), directoryOf(safety.path())}) {
        for (int attempt = 0; attempt < kMaxConflictCopyAttempts; ++attempt) {
            const std::string name = previousCopyName(directory, target, attempt);
            if (::renameat2(AT_FDCWD, safety.path().c_str(), AT_FDCWD, name.c_str(), RENAME_NOREPLACE) == 0) {
                safety.release();
                ::chmod(name.c_str(), 0600);
                return holds(name, bytes) ? name : std::string();
            }
            if (errno != EEXIST)
                break;
        }
    }
    // Not renamed: it stays under its own name, never removed.
    const std::string path = safety.path();
    safety.release();
    return holds(path, bytes) ? path : std::string();
}

SaveResult writeInPlace(const std::string& target, std::string_view bytes, const Verify& verify,
                        const SaveCondition& condition, const SaveOptions& options)
{
    const FileRead before = readCurrent(target);
    if (before.error == StorageError::NotFound)
        return condition.kind == SaveCondition::Kind::Matching ? failure(StorageError::Changed, target + " is gone")
                                                               : failure(StorageError::NotFound, target + " is gone");
    if (!before)
        return failure(before.error, before.detail, before.systemError);
    if (::access(target.c_str(), W_OK) != 0)
        return systemFailure("Cannot write over " + target);
    if (condition.kind == SaveCondition::Kind::Absent)
        return failure(StorageError::Changed, target + " exists");
    if (condition.kind == SaveCondition::Kind::Matching && !before.identity.sameContent(condition.expected))
        return failure(StorageError::Changed, target + " changed on disk");

    // Nothing is written over the only copy.
    const std::string backup = backupFor(target, options.backupDirectory);
    std::optional<TemporaryFile> safety;
    if (!keepBackup(backup, before.bytes, options.backupsToKeep)) {
        const std::string directory = options.backupDirectory.empty() ? directoryOf(target) : options.backupDirectory;
        if (!ensureDirectory(directory))
            return failure(StorageError::Io, "Cannot keep a copy of " + target + " before writing over it");
        safety.emplace(directory, nameOf(target));
        if (!safety->isValid() || !writeAll(safety->fd(), before.bytes) || ::fsync(safety->fd()) != 0)
            return failure(StorageError::Io, "Cannot keep a copy of " + target + " before writing over it");
    }

    const auto writeOver = [&options](const std::string& file, std::string_view content) {
        return options.writeOver ? options.writeOver(file, content) : overwrite(file, content);
    };
    // Puts the previous content back. Unless it reads back whole, the copy
    // kept of it stays on disk, under a name the error gives.
    const auto putBack = [&](StorageError error, const std::string& what, int systemError) {
        writeOver(target, before.bytes);
        if (holds(target, before.bytes))
            return failure(error, what, systemError);
        SaveResult result = failure(StorageError::NotRestored, what, systemError);
        result.keptCopy = safety ? keepSafetyCopy(*safety, target, before.bytes)
                                 : holds(backup, before.bytes) ? backup : std::string();
        if (result.keptCopy.empty() && !safety) {
            safety.emplace(directoryOf(target), nameOf(target));
            if (safety->isValid() && writeAll(safety->fd(), before.bytes) && ::fsync(safety->fd()) == 0)
                result.keptCopy = keepSafetyCopy(*safety, target, before.bytes);
        }
        result.detail += "; putting back what " + target + " held failed too, ";
        result.detail += result.keptCopy.empty() ? "and no whole copy of it could be kept"
                                                 : "and a whole copy of it is kept at " + result.keptCopy;
        return result;
    };

    if (options.beforeReplace)
        options.beforeReplace();
    if (!writeOver(target, bytes)) {
        const int error = errno;
        return putBack(errorFor(error), "Cannot write over " + target, error);
    }
    if (options.afterWriteInPlace)
        options.afterWriteInPlace(target);
    const FileRead after = readCurrent(target);
    if (!after || after.bytes != bytes || (verify && !verify(after.bytes)))
        return putBack(StorageError::Unverifiable, "What was written over " + target + " does not read back", 0);
    SaveResult result;
    result.path = target;
    result.identity = after.identity;
    result.wroteInPlace = true;
    return result;
}

SaveResult replaceFile(const std::string& path, std::string_view bytes, const Verify& verify,
                       const SaveCondition& condition, const SaveOptions& options)
{
    if (bytes.size() > kMaxDatabaseFileSize)
        return failure(StorageError::TooLarge, "The database is larger than a file this application reads back ("
                                                   + std::to_string(kMaxDatabaseFileSize / (1024 * 1024)) + " MiB)");
    int linkError = 0;
    const std::string target = resolveLinks(path, linkError);
    if (linkError)
        return failure(errorFor(linkError), "Cannot follow " + path, linkError);
    const std::string directory = directoryOf(target);
    const std::string name = nameOf(target);
    const std::string backup = backupFor(target, options.backupDirectory);

    struct stat original{};
    bool exists = true;
    if (::stat(target.c_str(), &original) != 0) {
        if (errno != ENOENT)
            return systemFailure("Cannot inspect " + target);
        exists = false;
    }
    if (exists && !S_ISREG(original.st_mode))
        return failure(StorageError::NotRegularFile, target + " is not a regular file");
    if (condition.kind == SaveCondition::Kind::Absent && exists)
        return failure(StorageError::Changed, target + " exists");
    const bool mayWriteInPlace = exists && condition.kind != SaveCondition::Kind::Absent;
    if (options.writeInPlace && mayWriteInPlace)
        return writeInPlace(target, bytes, verify, condition, options);
    const auto fallBack = [&](int error) {
        return options.fallBackToInPlace && mayWriteInPlace && refusesReplacement(error);
    };
    if (condition.kind == SaveCondition::Kind::Matching) {
        if (!exists)
            return failure(StorageError::Changed, target + " is gone");
        const FileRead current = readCurrent(target);
        if (current.error == StorageError::NotFound)
            return failure(StorageError::Changed, target + " is gone");
        if (!current)
            return failure(current.error, current.detail, current.systemError);
        if (!current.identity.sameContent(condition.expected))
            return failure(StorageError::Changed, target + " changed on disk");
    }

    TemporaryFile file(directory, name);
    if (!file.isValid()) {
        if (fallBack(file.error()))
            return writeInPlace(target, bytes, verify, condition, options);
        return failure(errorFor(file.error()), "Cannot create a file in " + directory, file.error());
    }
    if (exists && ::fchmod(file.fd(), original.st_mode & 07777) != 0)
        return systemFailure("Cannot set the permissions of " + file.path());
    if (!writeAll(file.fd(), bytes))
        return systemFailure("Cannot write " + file.path());
    if (::fsync(file.fd()) != 0)
        return systemFailure("Cannot sync " + file.path());

    std::string readBack;
    bool tooLarge = false;
    if (!readAll(file.fd(), bytes.size(), readBack, tooLarge) || readBack != bytes)
        return failure(StorageError::Unverifiable, "What was written to " + file.path() + " does not read back");
    if (verify && !verify(readBack))
        return failure(StorageError::Unverifiable, "What was written to " + file.path() + " does not decrypt as meant");
    struct stat written{};
    if (::fstat(file.fd(), &written) != 0)
        return systemFailure("Cannot inspect " + file.path());

    if (options.beforeReplace)
        options.beforeReplace();

    bool replaced = false;
    if (condition.kind == SaveCondition::Kind::Absent) {
        if (::renameat2(AT_FDCWD, file.path().c_str(), AT_FDCWD, target.c_str(), RENAME_NOREPLACE) == 0) {
            file.release();
            replaced = true;
        } else if (errno == EEXIST) {
            return failure(StorageError::Changed, target + " exists");
        } else if (!isUnsupported(errno)) {
            return systemFailure("Cannot create " + target);
        } else if (::link(file.path().c_str(), target.c_str()) == 0) {
            replaced = true;
        } else if (errno == EEXIST) {
            return failure(StorageError::Changed, target + " exists");
        } else {
            return systemFailure("Cannot create " + target);
        }
        // A link leaves the temporary name behind, which the file's
        // destructor unlinks.
    } else if (options.useAtomicExchange
               && ::renameat2(AT_FDCWD, file.path().c_str(), AT_FDCWD, target.c_str(), RENAME_EXCHANGE) == 0) {
        // The new file has the target's name; the temporary name holds what
        // was swapped out.
        const FileRead displaced = readFile(file.path(), kMaxDatabaseFileSize);
        const bool expected = condition.kind != SaveCondition::Kind::Matching
            || (displaced && displaced.identity.sameContent(condition.expected));
        if (!expected) {
            if (::renameat2(AT_FDCWD, file.path().c_str(), AT_FDCWD, target.c_str(), RENAME_EXCHANGE) == 0) {
                struct stat now{};
                // Only our own file is removed; anything else that came
                // to hold the name in the meantime stays where it is.
                if (::lstat(file.path().c_str(), &now) != 0 || now.st_ino != written.st_ino || now.st_dev != written.st_dev)
                    file.release();
            } else {
                file.release();
            }
            return failure(StorageError::Changed, target + " changed on disk while saving");
        }
        // With no backup kept, the swapped-out file goes with the
        // temporary name.
        if (options.backupsToKeep <= 0) {
        } else if (options.backupDirectory.empty()) {
            ::chmod(file.path().c_str(), 0600);
            makeRoomForBackup(backup, options.backupsToKeep);
            if (::rename(file.path().c_str(), backup.c_str()) == 0)
                file.release();
        } else if (displaced) {
            // The backup directory may be on another file system, where a
            // rename cannot reach: a copy goes there, and the swapped-out
            // file under the temporary name is removed with it.
            keepBackup(backup, displaced.bytes, options.backupsToKeep);
        } else if (ensureDirectory(directoryOf(backup))) {
            makeRoomForBackup(backup, options.backupsToKeep);
            if (::rename(file.path().c_str(), backup.c_str()) == 0)
                file.release();
        }
        replaced = true;
    } else if (options.useAtomicExchange && errno != ENOENT && !isUnsupported(errno)) {
        if (fallBack(errno))
            return writeInPlace(target, bytes, verify, condition, options);
        return systemFailure("Cannot replace " + target);
    }

    if (!replaced) {
        if (condition.kind == SaveCondition::Kind::Matching) {
            const FileRead current = readCurrent(target);
            if (current.error == StorageError::NotFound || (current && !current.identity.sameContent(condition.expected)))
                return failure(StorageError::Changed, target + " changed on disk while saving");
            if (!current)
                return failure(current.error, current.detail, current.systemError);
            keepBackup(backup, current.bytes, options.backupsToKeep);
        } else if (const FileRead current = readCurrent(target)) {
            keepBackup(backup, current.bytes, options.backupsToKeep);
        }
        if (::rename(file.path().c_str(), target.c_str()) != 0) {
            if (fallBack(errno))
                return writeInPlace(target, bytes, verify, condition, options);
            return systemFailure("Cannot replace " + target);
        }
        file.release();
    }

    syncDirectory(directory);
    SaveResult result;
    result.path = target;
    result.identity = identityOf(written, bytes);
    return result;
}

bool sameDatabase(const model::Database& written, model::Database read)
{
    // A 4.0 file is raised to 4.1 when something in it needs 4.1.
    if (read.formatMinorVersion >= written.formatMinorVersion)
        read.formatMinorVersion = written.formatMinorVersion;
    return read == written;
}

template<typename Write>
SaveResult writeConflictCopy(const std::string& path, model::Time now, Write write)
{
    int linkError = 0;
    const std::string target = resolveLinks(path, linkError);
    SaveResult result;
    for (int attempt = 0; attempt < kMaxConflictCopyAttempts; ++attempt) {
        result = write(conflictCopyPath(target, now, attempt));
        if (result.error != StorageError::Changed)
            return result;
    }
    return result;
}

} // namespace

FileRead readFile(const std::string& path, size_t maxBytes)
{
    FileRead result;
    const auto fail = [&result, &path](StorageError error, int systemError, const std::string& what) {
        result.bytes.clear();
        result.error = error;
        result.systemError = systemError;
        result.detail = systemError ? describe(what + " " + path, systemError) : what + " " + path;
        return std::move(result);
    };

    const Descriptor fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd)
        return fail(errorFor(errno), errno, "Cannot open");
    struct stat status{};
    if (::fstat(fd.get(), &status) != 0)
        return fail(errorFor(errno), errno, "Cannot inspect");
    if (!S_ISREG(status.st_mode))
        return fail(StorageError::NotRegularFile, 0, "Not a regular file:");
    if (uint64_t(status.st_size) > maxBytes)
        return fail(StorageError::TooLarge, 0, "Too large:");
    result.bytes.reserve(size_t(status.st_size));
    bool tooLarge = false;
    if (!readAll(fd.get(), maxBytes, result.bytes, tooLarge)) {
        if (tooLarge)
            return fail(StorageError::TooLarge, 0, "Too large:");
        return fail(errorFor(errno), errno, "Cannot read");
    }
    // After the read, so the times are those of the bytes held or later.
    if (::fstat(fd.get(), &status) != 0)
        return fail(errorFor(errno), errno, "Cannot inspect");
    result.identity = identityOf(status, result.bytes);
    // A file that changed size while being read is still being written.
    result.identity.size = result.bytes.size();
    return result;
}

bool statMatches(const std::string& path, const FileIdentity& identity)
{
    struct stat status{};
    if (::stat(path.c_str(), &status) != 0)
        return false;
    return uint64_t(status.st_size) == identity.size && int64_t(status.st_mtim.tv_sec) == identity.modifiedSeconds
        && int64_t(status.st_mtim.tv_nsec) == identity.modifiedNanoseconds && uint64_t(status.st_dev) == identity.device
        && uint64_t(status.st_ino) == identity.inode;
}

SaveResult saveDatabase(const std::string& path, const model::Database& database, const kdbx::TransformedKey& key,
                        const SaveCondition& condition, const SaveOptions& options)
{
    const kdbx::Result<std::string> bytes = kdbx::write(database, key);
    if (!bytes)
        return failure(StorageError::Serialization, "Cannot serialize: " + bytes.error.detail);
    const Verify verify = [&database, &key](std::string_view written) {
        kdbx::Result<model::Database> read = kdbx::read(written, key);
        return read && sameDatabase(database, std::move(*read.value));
    };
    return replaceFile(path, *bytes.value, verify, condition, options);
}

SaveResult saveEncrypted(const std::string& path, std::string_view bytes, const SaveCondition& condition,
                         const SaveOptions& options)
{
    return replaceFile(path, bytes, {}, condition, options);
}

int cleanStaleTemporaryFiles(const std::string& path, const std::string& backupDirectory,
                             std::chrono::seconds minimumAge)
{
    int error = 0;
    const std::string target = resolveLinks(path, error);
    if (error)
        return 0;
    const std::string directory = directoryOf(target);
    const std::string prefix = std::string(kTemporaryPrefix) + nameOf(target) + ".";
    const std::string backup = backupFor(target, backupDirectory);
    const time_t now = std::time(nullptr);
    std::optional<FileRead> database;
    std::optional<FileRead> backupRead;
    int handled = 0;
    std::error_code iterating;
    for (const auto& entry : std::filesystem::directory_iterator(directory, iterating)) {
        const std::string name = entry.path().filename().string();
        // ".~<name>.<16 hex digits>.tmp", as TemporaryFile names them.
        if (name.size() != prefix.size() + 16 + 4 || !name.starts_with(prefix) || !name.ends_with(".tmp"))
            continue;
        const std::string_view random = std::string_view(name).substr(prefix.size(), 16);
        if (random.find_first_not_of("0123456789abcdef") != std::string_view::npos)
            continue;
        const std::string candidate = directory + "/" + name;
        struct stat status{};
        if (::lstat(candidate.c_str(), &status) != 0 || !S_ISREG(status.st_mode) || status.st_uid != ::getuid()
            || now - status.st_mtim.tv_sec < minimumAge.count())
            continue;
        const FileRead stale = readFile(candidate);
        static constexpr std::string_view kSignature = "\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5";
        if (!stale || !stale.bytes.starts_with(kSignature))
            continue;
        if (!database)
            database = readFile(target);
        if (!backupRead)
            backupRead = readFile(backup);
        const bool redundant = (*database && database->identity.sameContent(stale.identity))
            || (*backupRead && backupRead->identity.sameContent(stale.identity));
        if (redundant) {
            if (::unlink(candidate.c_str()) == 0)
                ++handled;
            continue;
        }
        if (backupDirectory.empty())
            continue;
        const std::string kept = backup + ".unfinished-" + std::string(random) + ".kdbx";
        if (::rename(candidate.c_str(), kept.c_str()) == 0
            || (writeBackupCopy(kept, stale.bytes) && ::unlink(candidate.c_str()) == 0))
            ++handled;
    }
    return handled;
}

std::string backupPath(const std::string& path, const std::string& backupDirectory)
{
    int error = 0;
    return backupFor(resolveLinks(path, error), backupDirectory);
}

// More than any count of backups to keep offered: older numbers left from
// a larger count are found too.
constexpr int kMostBackupsLooked = 100;

static bool isBackupFile(const std::string& path)
{
    struct stat status{};
    return ::lstat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode);
}

std::vector<std::string> existingBackups(const std::string& path, const std::string& backupDirectory)
{
    int error = 0;
    const std::string target = resolveLinks(path, error);
    std::vector<std::string> bases;
    if (!backupDirectory.empty())
        bases.push_back(backupFor(target, backupDirectory));
    bases.push_back(backupFor(target, {}));
    std::vector<std::string> found;
    for (const std::string& base : bases) {
        if (isBackupFile(base))
            found.push_back(base);
        for (int n = 1; n <= kMostBackupsLooked; ++n) {
            const std::string numbered = base + "." + std::to_string(n);
            if (isBackupFile(numbered))
                found.push_back(numbered);
        }
    }
    return found;
}

std::vector<std::string> removeBackups(const std::vector<std::string>& backups)
{
    std::vector<std::string> failed;
    for (const std::string& backup : backups) {
        if (isBackupFile(backup) && ::unlink(backup.c_str()) != 0 && errno != ENOENT)
            failed.push_back(backup);
    }
    return failed;
}

std::string conflictCopyPath(const std::string& path, model::Time now, int attempt)
{
    const std::string directory = directoryOf(path);
    std::string stem = nameOf(path);
    if (const size_t dot = stem.rfind('.'); dot != std::string::npos && dot > 0)
        stem.resize(dot);
    const time_t seconds = time_t(now);
    std::tm utc{};
    gmtime_r(&seconds, &utc);
    char stamp[32];
    std::strftime(stamp, sizeof stamp, "%Y-%m-%dT%H%M%SZ", &utc);
    std::string name = stem + ".unmerged-" + stamp;
    if (attempt > 0)
        name += "-" + std::to_string(attempt + 1);
    return directory + "/" + name + ".kdbx";
}

SaveResult saveConflictCopy(const std::string& path, const model::Database& database,
                            const kdbx::TransformedKey& key, model::Time now)
{
    return writeConflictCopy(path, now, [&](const std::string& copy) {
        return saveDatabase(copy, database, key, SaveCondition::absent());
    });
}

SaveResult saveEncryptedConflictCopy(const std::string& path, std::string_view bytes, model::Time now)
{
    return writeConflictCopy(path, now, [&](const std::string& copy) {
        return saveEncrypted(copy, bytes, SaveCondition::absent());
    });
}

} // namespace passwords::vault
