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
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace passwords::vault {

namespace {

// Symbolic links followed before giving up, as the kernel's own limit.
constexpr int kMaxLinkHops = 40;
constexpr int kMaxTemporaryNameAttempts = 16;
constexpr int kMaxConflictCopyAttempts = 100;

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
            std::string path = directory + "/." + name + "." + randomHex(8) + ".tmp";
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

// The content of the current file as a FileRead, for the checks below.
FileRead readCurrent(const std::string& target)
{
    return readFile(target, kMaxDatabaseFileSize);
}

SaveResult replaceFile(const std::string& path, std::string_view bytes, const Verify& verify,
                       const SaveCondition& condition, const SaveOptions& options)
{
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
    if (!file.isValid())
        return failure(errorFor(file.error()), "Cannot create a file in " + directory, file.error());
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
        if (options.backupDirectory.empty()) {
            ::chmod(file.path().c_str(), 0600);
            if (::rename(file.path().c_str(), backup.c_str()) == 0)
                file.release();
        } else if (displaced) {
            // The backup directory may be on another file system, where a
            // rename cannot reach: a copy goes there, and the swapped-out
            // file under the temporary name is removed with it.
            writeBackupCopy(backup, displaced.bytes);
        } else if (ensureDirectory(directoryOf(backup)) && ::rename(file.path().c_str(), backup.c_str()) == 0) {
            file.release();
        }
        replaced = true;
    } else if (options.useAtomicExchange && errno != ENOENT && !isUnsupported(errno)) {
        return systemFailure("Cannot replace " + target);
    }

    if (!replaced) {
        if (condition.kind == SaveCondition::Kind::Matching) {
            const FileRead current = readCurrent(target);
            if (current.error == StorageError::NotFound || (current && !current.identity.sameContent(condition.expected)))
                return failure(StorageError::Changed, target + " changed on disk while saving");
            if (!current)
                return failure(current.error, current.detail, current.systemError);
            writeBackupCopy(backup, current.bytes);
        } else if (const FileRead current = readCurrent(target)) {
            writeBackupCopy(backup, current.bytes);
        }
        if (::rename(file.path().c_str(), target.c_str()) != 0)
            return systemFailure("Cannot replace " + target);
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

std::string backupPath(const std::string& path, const std::string& backupDirectory)
{
    int error = 0;
    return backupFor(resolveLinks(path, error), backupDirectory);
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
