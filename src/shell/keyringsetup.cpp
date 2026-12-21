// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/keyringsetup.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string_view>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

namespace passwords::shell {

namespace fs = std::filesystem;

std::string baseName(const std::string& path)
{
    return fs::path(path).filename().string();
}

std::string activationFilePath(const std::string& dataHome, const std::string& busName)
{
    if (dataHome.empty())
        return {};
    return dataHome + "/dbus-1/services/" + busName + ".service";
}

constexpr std::string_view kMarker = "# Written by Cutefish Passwords while it keeps other apps' secrets.";

// The directory a path is in, opened without following a link at its last
// element; -1 when that is not a directory.
static int openParent(const std::string& path)
{
    return ::open(fs::path(path).parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

class Descriptor
{
public:
    explicit Descriptor(int fd) : m_fd(fd) {}
    ~Descriptor()
    {
        if (m_fd >= 0)
            ::close(m_fd);
    }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;

    int get() const { return m_fd; }

private:
    int m_fd;
};

// A regular file's text, read without following a link at its name.
static std::optional<std::string> readRegular(int directory, const std::string& name)
{
    const Descriptor file(::openat(directory, name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat status{};
    if (file.get() < 0 || ::fstat(file.get(), &status) != 0 || !S_ISREG(status.st_mode) || status.st_size > 65536)
        return std::nullopt;
    std::string text;
    char buffer[4096];
    while (true) {
        const ssize_t count = ::read(file.get(), buffer, sizeof buffer);
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0)
            return std::nullopt;
        if (count == 0)
            return text;
        text.append(buffer, size_t(count));
    }
}

// The program an Exec line starts, unquoted.
static std::string execProgram(const std::string& text)
{
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        if (line.rfind("Exec=", 0) != 0)
            continue;
        std::string value = line.substr(5);
        const size_t start = value.find_first_not_of(" \t");
        if (start == std::string::npos)
            return {};
        value = value.substr(start);
        if (value.front() == '\'' || value.front() == '"') {
            const size_t end = value.find(value.front(), 1);
            return end == std::string::npos ? value.substr(1) : value.substr(1, end - 1);
        }
        return value.substr(0, value.find_first_of(" \t"));
    }
    return {};
}

static ActivationFile stateIn(int directory, const std::string& name, const std::string& executable)
{
    struct stat status{};
    if (::fstatat(directory, name.c_str(), &status, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT ? ActivationFile::Missing : ActivationFile::Another;
    // A link, even to a file of ours, is someone else's arrangement.
    const std::optional<std::string> text = readRegular(directory, name);
    if (!text)
        return ActivationFile::Another;
    const std::string firstLine = text->substr(0, text->find('\n'));
    if (firstLine == kMarker || (!executable.empty() && execProgram(*text) == executable))
        return ActivationFile::Ours;
    return ActivationFile::Another;
}

ActivationFile activationFileState(const std::string& path, const std::string& executable)
{
    if (path.empty())
        return ActivationFile::Missing;
    const Descriptor directory(openParent(path));
    if (directory.get() < 0) {
        std::error_code error;
        return fs::exists(fs::symlink_status(fs::path(path).parent_path(), error)) ? ActivationFile::Another
                                                                                   : ActivationFile::Missing;
    }
    return stateIn(directory.get(), baseName(path), executable);
}

static bool needsQuotes(const std::string& argument)
{
    if (argument.empty())
        return true;
    return std::any_of(argument.begin(), argument.end(), [](unsigned char c) {
        return !(std::isalnum(c) || c == '/' || c == '.' || c == '_' || c == '-' || c == '+' || c == '=' || c == ',');
    });
}

std::string activationFileText(const std::string& busName, const std::string& executable,
                               const std::vector<std::string>& arguments)
{
    std::string exec;
    std::vector<std::string> words{executable};
    words.insert(words.end(), arguments.begin(), arguments.end());
    for (const std::string& word : words) {
        if (word.find_first_of("'\n\r") != std::string::npos)
            return {};
        if (!exec.empty())
            exec += ' ';
        exec += needsQuotes(word) ? "'" + word + "'" : word;
    }
    return std::string(kMarker) + "\n"
           "[D-BUS Service]\n"
           "Name=" + busName + "\n"
           "Exec=" + exec + "\n";
}

static bool writeAll(int fd, const std::string& bytes)
{
    size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t count = ::write(fd, bytes.data() + written, bytes.size() - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return false;
        written += size_t(count);
    }
    return true;
}

static std::string temporaryName(const std::string& name)
{
    uint64_t random = 0;
    if (::getrandom(&random, sizeof random, 0) != ssize_t(sizeof random))
        random = uint64_t(::getpid()) << 32 ^ uint64_t(::time(nullptr));
    char hex[17];
    std::snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(random));
    return ".~" + name + "." + hex + ".tmp";
}

FileResult installActivationFile(const std::string& path, const std::string& busName, const std::string& executable,
                                 const std::vector<std::string>& arguments)
{
    if (path.empty())
        return FileResult::Failed;
    const std::string text = activationFileText(busName, executable, arguments);
    if (text.empty())
        return FileResult::Failed;
    std::error_code error;
    fs::create_directories(fs::path(path).parent_path(), error);
    const Descriptor directory(openParent(path));
    if (directory.get() < 0)
        return FileResult::Failed;
    const std::string name = baseName(path);
    const ActivationFile state = stateIn(directory.get(), name, executable);
    switch (state) {
    case ActivationFile::Another:
        return FileResult::OwnedByAnother;
    case ActivationFile::Ours:
        if (readRegular(directory.get(), name) == text)
            return FileResult::Unchanged;
        break;
    case ActivationFile::Missing:
        break;
    }

    // A name of its own, made here and never followed, then renamed into
    // place in one step: the bus watches the directory for that.
    const std::string temporary = temporaryName(name);
    const int fd = ::openat(directory.get(), temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                            0644);
    if (fd < 0)
        return FileResult::Failed;
    bool ok = ::fchmod(fd, 0644) == 0 && writeAll(fd, text) && ::fsync(fd) == 0;
    if (::close(fd) != 0)
        ok = false;
    if (ok) {
        // Where there was no file, one another program puts there meanwhile
        // is not replaced.
        const unsigned flags = state == ActivationFile::Missing ? RENAME_NOREPLACE : 0;
        ok = ::renameat2(directory.get(), temporary.c_str(), directory.get(), name.c_str(), flags) == 0;
        if (!ok && errno == EEXIST) {
            ::unlinkat(directory.get(), temporary.c_str(), 0);
            return stateIn(directory.get(), name, executable) == ActivationFile::Ours ? FileResult::Unchanged
                                                                                     : FileResult::OwnedByAnother;
        }
    }
    if (!ok) {
        ::unlinkat(directory.get(), temporary.c_str(), 0);
        return FileResult::Failed;
    }
    ::fsync(directory.get());
    return FileResult::Done;
}

FileResult removeActivationFile(const std::string& path, const std::string& executable)
{
    if (path.empty())
        return FileResult::Unchanged;
    const Descriptor directory(openParent(path));
    if (directory.get() < 0)
        return activationFileState(path, executable) == ActivationFile::Missing ? FileResult::Unchanged
                                                                                : FileResult::OwnedByAnother;
    const std::string name = baseName(path);
    switch (stateIn(directory.get(), name, executable)) {
    case ActivationFile::Missing:
        return FileResult::Unchanged;
    case ActivationFile::Another:
        return FileResult::OwnedByAnother;
    case ActivationFile::Ours:
        break;
    }
    return ::unlinkat(directory.get(), name.c_str(), 0) == 0 ? FileResult::Done : FileResult::Failed;
}

std::vector<std::string> loginStartLines(const std::string& directory)
{
    std::vector<std::string> found;
    std::error_code error;
    if (directory.empty() || !fs::is_directory(directory, error))
        return found;
    std::vector<fs::path> files;
    for (const fs::directory_entry& entry : fs::directory_iterator(directory, error)) {
        if (entry.is_regular_file(error))
            files.push_back(entry.path());
    }
    std::sort(files.begin(), files.end());
    for (const fs::path& file : files) {
        std::ifstream in(file);
        std::string line;
        int number = 0;
        while (std::getline(in, line)) {
            ++number;
            const size_t start = line.find_first_not_of(" \t");
            if (start == std::string::npos || line[start] == '#')
                continue;
            std::istringstream words(line);
            std::string word;
            bool starts = false;
            while (words >> word)
                starts = starts || word == "auto_start";
            if (starts)
                found.push_back(file.string() + ":" + std::to_string(number) + ": " + line.substr(start));
        }
    }
    return found;
}

static std::string joined(const std::vector<std::string>& words)
{
    std::string text;
    for (const std::string& word : words) {
        if (!text.empty())
            text += ' ';
        text += word;
    }
    return text;
}

HandOverSteps handOverSteps(const ProviderInfo& provider)
{
    HandOverSteps steps;
    if (provider.units.empty())
        return steps;
    steps.commands.push_back("systemctl --user mask --now " + joined(provider.units));
    steps.backCommands.push_back("systemctl --user unmask " + joined(provider.units));
    // What starts the service on demand comes back first; it starts the rest.
    std::vector<std::string> starters;
    for (const std::string& unit : provider.units) {
        if (!unit.ends_with(".service"))
            starters.push_back(unit);
    }
    steps.backCommands.push_back("systemctl --user start " + joined(starters.empty() ? provider.units : starters));
    return steps;
}

} // namespace passwords::shell
