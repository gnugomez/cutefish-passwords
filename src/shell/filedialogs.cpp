// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/filedialogs.h"

#include "base/event_loop.h"
#include "base/i18n.h"
#include "ui/window.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <spawn.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

using cutefish::i18n::tr;

namespace passwords::shell {

namespace {

// How long a helper told to end gets before SIGKILL.
constexpr std::chrono::milliseconds kTerminateGrace{2000};

std::vector<filedialog::Filter> databaseFilters()
{
    return {{std::string(tr("Password databases")), {"*.kdbx"}}, {std::string(tr("All files")), {"*"}}};
}

std::vector<filedialog::Filter> importFilters()
{
    return {{std::string(tr("Exports and databases")), {"*.csv", "*.kdbx"}}, {std::string(tr("All files")), {"*"}}};
}

filedialog::Answer failed(std::string detail)
{
    filedialog::Answer answer;
    answer.kind = filedialog::Answer::Kind::Failed;
    answer.detail = std::move(detail);
    return answer;
}

class Spawn
{
public:
    Spawn()
    {
        posix_spawn_file_actions_init(&actions);
        posix_spawnattr_init(&attributes);
    }
    ~Spawn()
    {
        posix_spawn_file_actions_destroy(&actions);
        posix_spawnattr_destroy(&attributes);
    }

    Spawn(const Spawn&) = delete;
    Spawn& operator=(const Spawn&) = delete;

    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
};

} // namespace

filedialog::Request helperRequest(const FileDialogs::Request& request)
{
    using filedialog::Mode;
    filedialog::Request helper;
    switch (request.purpose) {
    case FileDialogs::Purpose::OpenDatabase:
        helper.mode = Mode::OpenFile;
        helper.title = tr("Open Database");
        helper.acceptLabel = tr("Open");
        helper.filters = databaseFilters();
        break;
    case FileDialogs::Purpose::CreateDatabase:
        helper.mode = Mode::SaveFile;
        helper.title = tr("New Database");
        helper.acceptLabel = tr("Create");
        helper.filters = databaseFilters();
        helper.currentName = request.suggestedName;
        break;
    case FileDialogs::Purpose::KeyFile:
        helper.mode = Mode::OpenFile;
        helper.title = tr("Choose Key File");
        helper.acceptLabel = tr("Choose");
        break;
    case FileDialogs::Purpose::CreateKeyFile:
        helper.mode = Mode::SaveFile;
        helper.title = tr("New Key File");
        helper.acceptLabel = tr("Create");
        helper.currentName = request.suggestedName;
        break;
    case FileDialogs::Purpose::SaveAttachment:
        helper.mode = Mode::SaveFile;
        helper.title = tr("Save Attachment");
        helper.acceptLabel = tr("Save");
        helper.currentName = request.suggestedName;
        break;
    case FileDialogs::Purpose::BackupFolder:
        helper.mode = Mode::OpenFolder;
        helper.title = tr("Choose Backup Folder");
        helper.acceptLabel = tr("Choose");
        break;
    case FileDialogs::Purpose::ImportFile:
        helper.mode = Mode::OpenFile;
        helper.title = tr("Import Passwords");
        helper.acceptLabel = tr("Import");
        helper.filters = importFilters();
        break;
    case FileDialogs::Purpose::SaveCopy:
        helper.mode = Mode::SaveFile;
        helper.title = tr("Save a Copy");
        helper.acceptLabel = tr("Save");
        helper.filters = databaseFilters();
        helper.currentName = request.suggestedName;
        break;
    }
    return helper;
}

struct HelperFileDialogs::Helper
{
    pid_t pid = 0;
    // The read end of its standard output; -1 once closed.
    int output = -1;
    int outputWatch = 0;
    int process = -1;
    int processWatch = 0;
    std::string received;
    // Empty once nobody waits for the answer.
    std::function<void(filedialog::Answer)> done;
    std::unique_ptr<app::Timer> grace;
    bool ending = false;
};

HelperFileDialogs::HelperFileDialogs(Options options)
    : m_options(std::move(options))
    , m_loop(cutefish::base::EventLoop::current())
{
    if (!m_options.exportWindow) {
        m_options.exportWindow = [](cutefish::ui::Window* window, std::function<void(const std::string&)> done) {
            window->exportHandle(std::move(done));
        };
    }
}

HelperFileDialogs::~HelperFileDialogs()
{
    for (const std::unique_ptr<Helper>& helper : m_helpers) {
        ::kill(-helper->pid, SIGKILL);
        int status = 0;
        while (::waitpid(helper->pid, &status, 0) < 0 && errno == EINTR) {
        }
        if (helper->outputWatch)
            m_loop->unwatch(helper->outputWatch);
        if (helper->output >= 0)
            ::close(helper->output);
        m_loop->unwatch(helper->processWatch);
        ::close(helper->process);
    }
}

void HelperFileDialogs::choose(const Request& request, std::function<void(std::optional<std::string> path)> done)
{
    ask(helperRequest(request), request.parent, [done = std::move(done)](filedialog::Answer answer) {
        if (answer.kind == filedialog::Answer::Kind::Failed)
            std::fprintf(stderr, "cutefish-passwords: file dialog: %s\n", answer.detail.c_str());
        if (answer.kind == filedialog::Answer::Kind::Chosen)
            done(answer.paths.front());
        else
            done(std::nullopt);
    });
}

void HelperFileDialogs::cancel()
{
    ++m_request;
    for (const std::unique_ptr<Helper>& helper : m_helpers) {
        helper->done = nullptr;
        end(*helper);
    }
}

void HelperFileDialogs::ask(filedialog::Request request, cutefish::ui::Window* parent,
                            std::function<void(filedialog::Answer)> done)
{
    cancel();
    request.parentProcess = int(::getpid());
    if (!parent) {
        start(request, std::move(done));
        return;
    }
    const uint64_t id = m_request;
    std::weak_ptr<char> alive = m_alive;
    auto exported = [this, alive, id, request, done = std::move(done)](const std::string& handle) mutable {
        if (!alive.lock() || id != m_request)
            return;
        request.parentWindow = handle;
        start(request, std::move(done));
    };
    m_options.exportWindow(parent, std::move(exported));
}

void HelperFileDialogs::start(const filedialog::Request& request, std::function<void(filedialog::Answer)> done)
{
    int pipe[2];
    if (::pipe2(pipe, O_CLOEXEC) != 0) {
        done(failed(std::strerror(errno)));
        return;
    }
    ::fcntl(pipe[0], F_SETFL, O_NONBLOCK);

    Spawn spawn;
    posix_spawn_file_actions_addopen(&spawn.actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&spawn.actions, pipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclosefrom_np(&spawn.actions, STDERR_FILENO + 1);
    // The application blocks its termination signals in every thread and
    // ignores SIGPIPE: the helper starts with neither.
    sigset_t none;
    sigemptyset(&none);
    sigset_t all;
    sigfillset(&all);
    posix_spawnattr_setsigmask(&spawn.attributes, &none);
    posix_spawnattr_setsigdefault(&spawn.attributes, &all);
    posix_spawnattr_setpgroup(&spawn.attributes, 0);
    posix_spawnattr_setflags(&spawn.attributes, POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);

    std::vector<std::string> arguments = filedialog::toArguments(request);
    arguments.insert(arguments.begin(), m_options.helperPath);
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (std::string& argument : arguments)
        argv.push_back(argument.data());
    argv.push_back(nullptr);
    pid_t pid = 0;
    const int spawned = ::posix_spawn(&pid, m_options.helperPath.c_str(), &spawn.actions, &spawn.attributes,
                                      argv.data(), environ);
    ::close(pipe[1]);
    if (spawned != 0) {
        ::close(pipe[0]);
        done(failed(m_options.helperPath + ": " + std::strerror(spawned)));
        return;
    }
    // A child not collected yet still has a descriptor of its own.
    const int process = int(::syscall(SYS_pidfd_open, pid, 0));
    if (process < 0) {
        const int error = errno;
        ::kill(-pid, SIGKILL);
        while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {
        }
        ::close(pipe[0]);
        done(failed(std::string("no process descriptor: ") + std::strerror(error)));
        return;
    }

    auto helper = std::make_unique<Helper>();
    helper->pid = pid;
    helper->output = pipe[0];
    helper->process = process;
    helper->done = std::move(done);
    Helper* started = helper.get();
    helper->outputWatch = m_loop->watch(helper->output, EPOLLIN, [this, started](uint32_t) { read(*started); });
    helper->processWatch = m_loop->watch(process, EPOLLIN, [this, started](uint32_t) { exited(*started); });
    m_helpers.push_back(std::move(helper));
}

void HelperFileDialogs::read(Helper& helper)
{
    char buffer[16384];
    for (;;) {
        const ssize_t n = ::read(helper.output, buffer, sizeof buffer);
        if (n > 0) {
            if (helper.received.size() + size_t(n) > kMaxOutput) {
                std::function<void(filedialog::Answer)> done = std::move(helper.done);
                helper.done = nullptr;
                end(helper);
                if (done)
                    done(failed("the helper wrote too much"));
                return;
            }
            helper.received.append(buffer, size_t(n));
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && errno == EAGAIN)
            return;
        // The end of its output; its exit comes on its own.
        m_loop->unwatch(helper.outputWatch);
        helper.outputWatch = 0;
        ::close(helper.output);
        helper.output = -1;
        return;
    }
}

void HelperFileDialogs::exited(Helper& helper)
{
    // What it wrote last, before its end.
    if (helper.output >= 0)
        read(helper);
    int status = 0;
    pid_t reaped = 0;
    while ((reaped = ::waitpid(helper.pid, &status, WNOHANG)) < 0 && errno == EINTR) {
    }
    if (reaped == 0)
        return;

    std::function<void(filedialog::Answer)> done = std::move(helper.done);
    filedialog::Answer answer;
    if (reaped < 0 || !WIFEXITED(status)) {
        answer = failed(reaped < 0          ? std::string("the helper was collected elsewhere")
                        : WIFSIGNALED(status) ? std::string("the helper ended with signal ")
                                                  + std::to_string(WTERMSIG(status))
                                              : std::string("the helper ended"));
    } else if (std::optional<filedialog::Answer> decoded = filedialog::decodeAnswer(helper.received)) {
        answer = std::move(*decoded);
    } else {
        answer = failed("the helper answered nothing usable (exit status " + std::to_string(WEXITSTATUS(status))
                        + ")");
    }

    if (helper.outputWatch)
        m_loop->unwatch(helper.outputWatch);
    if (helper.output >= 0)
        ::close(helper.output);
    m_loop->unwatch(helper.processWatch);
    ::close(helper.process);
    std::erase_if(m_helpers, [&helper](const std::unique_ptr<Helper>& item) { return item.get() == &helper; });
    if (done)
        done(std::move(answer));
}

void HelperFileDialogs::end(Helper& helper)
{
    if (helper.ending)
        return;
    helper.ending = true;
    // Its group: the helper starts nothing, but it may not be alone in it.
    ::kill(-helper.pid, SIGTERM);
    if (helper.outputWatch) {
        m_loop->unwatch(helper.outputWatch);
        helper.outputWatch = 0;
    }
    if (helper.output >= 0) {
        ::close(helper.output);
        helper.output = -1;
    }
    helper.grace = m_options.timers();
    const pid_t pid = helper.pid;
    helper.grace->onTimeout = [pid] { ::kill(-pid, SIGKILL); };
    helper.grace->start(kTerminateGrace);
}

} // namespace passwords::shell
