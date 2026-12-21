// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "secrets/program.h"

#include "secrets/compat.h"

#include <algorithm>
#include <cctype>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace passwords::secrets {

namespace {

// How far up the walk goes before it gives up.
constexpr int kMaxDepth = 16;

constexpr std::string_view kDeleted = " (deleted)";

struct KindName
{
    Program::Kind kind;
    std::string_view name;
};

// A service's line, written before units were for showing only, reads as
// unknown.
constexpr KindName kKindNames[] = {
    {Program::Kind::Executable, "exe"}, {Program::Kind::Script, "script"},     {Program::Kind::Terminal, "terminal"},
    {Program::Kind::App, "app"},        {Program::Kind::Sandboxed, "sandbox"},
};

// Larger than any sandbox's information file.
constexpr size_t kMaxInfoSize = 64 * 1024;

std::string escapeField(std::string_view text)
{
    std::string escaped;
    for (const char c : text) {
        if (c == '%' || c == '\t' || c == '\n' || c == '\r') {
            static constexpr char kHex[] = "0123456789ABCDEF";
            escaped += '%';
            escaped += kHex[(unsigned char)c >> 4];
            escaped += kHex[(unsigned char)c & 15];
        } else {
            escaped += c;
        }
    }
    return escaped;
}

std::optional<std::string> unescapeField(std::string_view text)
{
    std::string plain;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '%') {
            plain += text[i];
            continue;
        }
        if (i + 2 >= text.size())
            return std::nullopt;
        const auto digit = [](char c) -> int {
            if (c >= '0' && c <= '9')
                return c - '0';
            if (c >= 'A' && c <= 'F')
                return c - 'A' + 10;
            if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
            return -1;
        };
        const int high = digit(text[i + 1]);
        const int low = digit(text[i + 2]);
        if (high < 0 || low < 0)
            return std::nullopt;
        plain += char(high * 16 + low);
        i += 2;
    }
    return plain;
}

std::vector<std::string_view> splitTabs(std::string_view line)
{
    std::vector<std::string_view> fields;
    size_t start = 0;
    while (true) {
        const size_t tab = line.find('\t', start);
        fields.push_back(line.substr(start, tab == std::string_view::npos ? std::string_view::npos : tab - start));
        if (tab == std::string_view::npos)
            break;
        start = tab + 1;
    }
    return fields;
}

std::string baseNameOf(std::string_view path)
{
    const size_t slash = path.rfind('/');
    return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

// "name3.12" -> "name".
std::string withoutVersion(std::string name)
{
    while (!name.empty() && (std::isdigit((unsigned char)name.back()) || name.back() == '.'))
        name.pop_back();
    return name;
}

bool contains(const std::vector<std::string>& names, const std::string& name)
{
    return std::find(names.begin(), names.end(), name) != names.end();
}

std::string readLink(const std::string& path, bool* deleted = nullptr)
{
    char buffer[4096];
    const ssize_t length = ::readlink(path.c_str(), buffer, sizeof(buffer) - 1);
    if (length <= 0)
        return {};
    std::string target(buffer, size_t(length));
    // A program replaced by an update while it runs: still the same path.
    const bool replaced = target.ends_with(kDeleted);
    if (replaced)
        target.resize(target.size() - kDeleted.size());
    if (deleted)
        *deleted = replaced;
    return target;
}

std::string readFile(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    std::stringstream text;
    text << file.rdbuf();
    return text.str();
}

struct Stat
{
    uint32_t parent = 0;
    uint32_t sessionId = 0;
    bool hasTerminal = false;
    uint64_t startTime = 0;
};

std::optional<Stat> readStat(uint32_t pid)
{
    const std::string text = readFile("/proc/" + std::to_string(pid) + "/stat");
    // The command name in parentheses may hold anything, ')' included.
    const size_t close = text.rfind(')');
    if (close == std::string::npos)
        return std::nullopt;
    std::istringstream rest(text.substr(close + 1));
    std::string state;
    long parent = 0;
    long group = 0;
    long session = 0;
    long terminal = 0;
    if (!(rest >> state >> parent >> group >> session >> terminal))
        return std::nullopt;
    // Fields 8 to 21 of proc(5), then the start time.
    std::string skipped;
    for (int field = 8; field <= 21; ++field) {
        if (!(rest >> skipped))
            return std::nullopt;
    }
    uint64_t startTime = 0;
    if (!(rest >> startTime))
        return std::nullopt;
    return Stat{uint32_t(std::max(0L, parent)), uint32_t(std::max(0L, session)), terminal != 0, startTime};
}

// The process a process descriptor refers to; -1 once it exited, nullopt
// when that cannot be read.
std::optional<long> pidOfDescriptor(int fd)
{
    std::ifstream info("/proc/self/fdinfo/" + std::to_string(fd));
    std::string line;
    while (std::getline(info, line)) {
        if (line.rfind("Pid:", 0) == 0) {
            try {
                return std::stol(line.substr(4));
            } catch (...) {
                return std::nullopt;
            }
        }
    }
    return std::nullopt;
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

struct Script
{
    enum class Kind {
        // No script: code given inline, a module, or nothing that is a
        // file. The interpreter runs for its parent.
        None,
        // `path` is the script.
        File,
        // An option came before anything else: it may make the
        // interpreter run other code than a file named after it.
        Refused,
    };

    Kind kind = Kind::None;
    std::string path;
};

// The script an interpreter was given: its first argument, when that is a
// file. Code given inline or a module is none; any other option first is
// refused.
Script scriptOf(const ProcessInfo& process)
{
    if (process.arguments.size() < 2)
        return {};
    const std::string& argument = process.arguments[1];
    if (argument == "-c" || argument == "-e" || argument == "-E" || argument == "-m" || argument == "--eval"
        || argument == "-")
        return {};
    if (argument.starts_with("-"))
        return Script{Script::Kind::Refused, {}};
    std::filesystem::path path(argument);
    if (path.is_relative()) {
        if (process.workingDirectory.empty())
            return {};
        path = std::filesystem::path(process.workingDirectory) / path;
    }
    std::error_code error;
    if (!std::filesystem::is_regular_file(path, error))
        return {};
    const std::filesystem::path canonical = std::filesystem::weakly_canonical(path, error);
    return Script{Script::Kind::File, error ? path.lexically_normal().string() : canonical.string()};
}

bool isAppId(std::string_view id)
{
    if (id.empty() || id.size() > 255 || id.front() == '.' || id.find('.') == std::string_view::npos)
        return false;
    return std::all_of(id.begin(), id.end(), [](char c) {
        return std::isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-';
    });
}

// The app id in a sandbox's information file: "name" in its group
// "Application"; "" when there is none.
std::string appIdOf(std::string_view info)
{
    const std::string group = "[" + std::string(compat::SandboxInfoGroup) + "]";
    bool inGroup = false;
    size_t start = 0;
    while (start < info.size()) {
        size_t end = info.find('\n', start);
        if (end == std::string_view::npos)
            end = info.size();
        std::string_view line = info.substr(start, end - start);
        start = end + 1;
        while (!line.empty() && std::isspace((unsigned char)line.back()))
            line.remove_suffix(1);
        if (line.starts_with("[")) {
            inGroup = line == group;
            continue;
        }
        if (!inGroup)
            continue;
        const size_t equals = line.find('=');
        if (equals == std::string_view::npos)
            continue;
        std::string_view key = line.substr(0, equals);
        while (!key.empty() && std::isspace((unsigned char)key.back()))
            key.remove_suffix(1);
        if (key != compat::SandboxInfoKey)
            continue;
        std::string_view value = line.substr(equals + 1);
        while (!value.empty() && std::isspace((unsigned char)value.front()))
            value.remove_prefix(1);
        return isAppId(value) ? std::string(value) : std::string();
    }
    return {};
}

// The sandbox's information file in the process's root, through the
// process's own view of its file system; nullopt when there is none.
std::optional<std::string> readSandboxInfo(const std::string& base)
{
    const std::string path = base + "/root/" + std::string(compat::SandboxInfoFile);
    // Not a pipe or a device to wait on.
    const Descriptor file(::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC));
    if (file.get() < 0)
        return std::nullopt;
    struct stat status{};
    if (::fstat(file.get(), &status) != 0 || !S_ISREG(status.st_mode) || status.st_size > off_t(kMaxInfoSize))
        return std::string();
    std::string content(size_t(status.st_size), '\0');
    size_t done = 0;
    while (done < content.size()) {
        const ssize_t count = ::read(file.get(), content.data() + done, content.size() - done);
        if (count <= 0)
            break;
        done += size_t(count);
    }
    content.resize(done);
    return content;
}

// Whether the executable the process runs is the file its path names in
// this process's mount namespace.
bool isVerified(const std::string& base, const std::string& executable, bool replaced)
{
    const std::string ours = readLink("/proc/self/ns/mnt");
    if (ours.empty() || readLink(base + "/ns/mnt") != ours)
        return false;
    // A program replaced by an update is no longer at its path; the path
    // stays its name (see readLink).
    if (replaced)
        return true;
    struct stat running{};
    struct stat named{};
    if (::stat((base + "/exe").c_str(), &running) != 0 || ::stat(executable.c_str(), &named) != 0)
        return false;
    return running.st_dev == named.st_dev && running.st_ino == named.st_ino;
}

enum class Role {
    Program,
    Shell,
    Interpreter,
    Helper,
    Runtime,
    Manager,
};

class Classifier
{
public:
    explicit Classifier(const ProgramRules& rules) : m_rules(rules)
    {
        if (!rules.shellsFile.empty()) {
            std::istringstream lines(readFile(rules.shellsFile));
            std::string line;
            while (std::getline(lines, line)) {
                if (!line.empty() && line.front() == '/')
                    m_shells.push_back(baseNameOf(line));
            }
        }
        for (const std::string& shell : rules.shells)
            m_shells.push_back(shell);
    }

    Role roleOf(const ProcessInfo& process) const
    {
        if (process.pid == 1)
            return Role::Manager;
        const std::string name = baseNameOf(process.executable);
        if (contains(m_rules.managers, name))
            return Role::Manager;
        if (contains(m_rules.helpers, name))
            return Role::Helper;
        if (contains(m_rules.runtimes, name) || contains(m_rules.runtimes, withoutVersion(name)))
            return Role::Runtime;
        if (contains(m_shells, name) || contains(m_shells, withoutVersion(name)))
            return Role::Shell;
        if (contains(m_rules.interpreters, name) || contains(m_rules.interpreters, withoutVersion(name)))
            return Role::Interpreter;
        return Role::Program;
    }

private:
    const ProgramRules& m_rules;
    std::vector<std::string> m_shells;
};

bool isInteractiveShell(const ProcessInfo& process, Role role)
{
    return role == Role::Shell && process.hasTerminal && process.pid == process.sessionId;
}

} // namespace

std::string programKey(const Program& program)
{
    if (program.kind == Program::Kind::Unknown || program.kind == Program::Kind::Service || program.path.empty())
        return {};
    std::string_view name;
    for (const KindName& entry : kKindNames) {
        if (entry.kind == program.kind)
            name = entry.name;
    }
    std::string key = std::string(name) + '\t' + escapeField(program.path);
    if (!program.helper.empty())
        key += '\t' + escapeField(program.helper);
    return key;
}

Program programFromKey(std::string_view key)
{
    const std::vector<std::string_view> fields = splitTabs(key);
    if (fields.size() < 2 || fields.size() > 3)
        return {};
    Program program;
    for (const KindName& entry : kKindNames) {
        if (entry.name == fields[0])
            program.kind = entry.kind;
    }
    const std::optional<std::string> path = unescapeField(fields[1]);
    const std::optional<std::string> helper = fields.size() == 3 ? unescapeField(fields[2]) : std::string();
    if (program.kind == Program::Kind::Unknown || !path || path->empty() || !helper)
        return {};
    if ((program.kind == Program::Kind::Terminal || program.kind == Program::Kind::Service) && helper->empty())
        return {};
    program.path = *path;
    program.helper = *helper;
    return program;
}

std::optional<ProcessInfo> readProcess(uint32_t pid, int processFd)
{
    if (pid == 0)
        return std::nullopt;
    if (processFd >= 0 && pidOfDescriptor(processFd) != long(pid))
        return std::nullopt;
    const std::string base = "/proc/" + std::to_string(pid);
    const std::optional<Stat> stat = readStat(pid);
    if (!stat)
        return std::nullopt;
    ProcessInfo process;
    process.pid = pid;
    process.parent = stat->parent;
    process.sessionId = stat->sessionId;
    process.hasTerminal = stat->hasTerminal;
    process.startTime = stat->startTime;
    bool replaced = false;
    process.executable = readLink(base + "/exe", &replaced);
    process.workingDirectory = readLink(base + "/cwd");
    const std::string commandLine = readFile(base + "/cmdline");
    size_t start = 0;
    while (start < commandLine.size()) {
        size_t end = commandLine.find('\0', start);
        if (end == std::string::npos)
            end = commandLine.size();
        process.arguments.push_back(commandLine.substr(start, end - start));
        start = end + 1;
    }
    std::istringstream groups(readFile(base + "/cgroup"));
    std::string line;
    while (std::getline(groups, line)) {
        if (line.rfind("0::", 0) == 0)
            process.unit = baseNameOf(line.substr(3));
    }
    if (const std::optional<std::string> info = readSandboxInfo(base)) {
        process.sandboxed = true;
        process.appId = appIdOf(*info);
    }
    for (const std::string_view prefix : compat::SandboxScopePrefixes) {
        if (process.unit.starts_with(prefix))
            process.sandboxed = true;
    }
    if (!process.sandboxed && !process.executable.empty())
        process.verified = isVerified(base, process.executable, replaced);
    // Read before the check, so a process that exits in between is caught.
    if (processFd >= 0 && pidOfDescriptor(processFd) != long(pid))
        return std::nullopt;
    if (process.executable.empty())
        return std::nullopt;
    return process;
}

ProcessReader systemProcesses()
{
    return [](uint32_t pid, const ProcessInfo* child) -> std::optional<ProcessInfo> {
        const Descriptor pinned(int(::syscall(SYS_pidfd_open, pid_t(pid), 0)));
        if (pinned.get() < 0)
            return std::nullopt;
        // With the parent pinned, the child must still be its child: else
        // the descriptor may be of another process that took the id.
        if (child) {
            const std::optional<Stat> current = readStat(child->pid);
            if (!current || current->parent != pid)
                return std::nullopt;
        }
        return readProcess(pid, pinned.get());
    };
}

std::optional<uint64_t> processStartTime(uint32_t pid)
{
    const std::optional<Stat> stat = readStat(pid);
    if (!stat)
        return std::nullopt;
    return stat->startTime;
}

std::string executableLink(uint32_t pid)
{
    return readLink("/proc/" + std::to_string(pid) + "/exe");
}

ProgramRules ProgramRules::standard()
{
    ProgramRules rules;
    rules.shellsFile = "/etc/shells";
    rules.shells.assign(compat::Shells.begin(), compat::Shells.end());
    rules.interpreters.assign(compat::Interpreters.begin(), compat::Interpreters.end());
    rules.helpers.assign(compat::Helpers.begin(), compat::Helpers.end());
    rules.runtimes.assign(compat::Runtimes.begin(), compat::Runtimes.end());
    rules.managers.assign(compat::ServiceManagers.begin(), compat::ServiceManagers.end());
    return rules;
}

Program identifyProgram(const ProcessInfo& caller, const ProcessReader& processes, const ProgramRules& rules)
{
    if (caller.executable.empty())
        return {};
    if (caller.sandboxed) {
        if (caller.appId.empty())
            return Program{Program::Kind::Unknown, {}, caller.executable};
        return Program{Program::Kind::Sandboxed, caller.appId, {}};
    }
    const Classifier classifier(rules);
    const Role role = classifier.roleOf(caller);
    const std::string helper = caller.executable;
    const Program unknown{Program::Kind::Unknown, {}, helper};
    if (!caller.verified)
        return role == Role::Program ? Program{} : unknown;
    if (role == Role::Program)
        return Program{Program::Kind::Executable, caller.executable, {}};
    if (role == Role::Manager || role == Role::Runtime)
        return unknown;
    if (role == Role::Interpreter) {
        Script script = scriptOf(caller);
        if (script.kind == Script::Kind::Refused)
            return unknown;
        if (script.kind == Script::Kind::File)
            return Program{Program::Kind::Script, std::move(script.path), helper};
    }

    ProcessInfo child = caller;
    Role childRole = role;
    for (int depth = 0; depth < kMaxDepth; ++depth) {
        if (child.parent == 0)
            return unknown;
        const std::optional<ProcessInfo> parent = processes ? processes(child.parent, &child) : std::nullopt;
        if (isInteractiveShell(child, childRole)) {
            // Typed by the user: the terminal the shell runs in.
            if (parent && parent->verified && !parent->sandboxed && classifier.roleOf(*parent) != Role::Manager)
                return Program{Program::Kind::Terminal, parent->executable, helper};
            if (!child.verified)
                return unknown;
            return Program{Program::Kind::Terminal, child.executable, helper};
        }
        if (!parent || !parent->verified || parent->sandboxed)
            return unknown;
        const Role parentRole = classifier.roleOf(*parent);
        const bool leader = child.pid == child.sessionId;
        if (parentRole == Role::Manager) {
            if (leader && child.unit.ends_with(".service"))
                return Program{Program::Kind::Service, child.unit, helper};
            return unknown;
        }
        // Handed to a process that kept its children after the parent exited.
        if (!leader && child.sessionId != parent->sessionId)
            return unknown;
        if (parentRole == Role::Program)
            return Program{Program::Kind::Executable, parent->executable, helper};
        if (parentRole == Role::Runtime)
            return unknown;
        if (parentRole == Role::Interpreter) {
            Script script = scriptOf(*parent);
            if (script.kind == Script::Kind::Refused)
                return unknown;
            if (script.kind == Script::Kind::File)
                return Program{Program::Kind::Script, std::move(script.path), helper};
        }
        child = *parent;
        childRole = parentRole;
    }
    return unknown;
}

} // namespace passwords::secrets
