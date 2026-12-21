// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "app/authorization.h"
#include "app/clipboard_guard.h"
#include "app/commands.h"
#include "app/kept_key.h"
#include "app/preferences.h"
#include "app/service.h"
#include "app/session.h"
#include "app/system_events.h"
#include "app/toolkit_clipboard.h"
#include "browser/host.h"
#include "browser/manifest.h"
#include "browser/public_suffix.h"
#include "browser/socket_location.h"
#include "hardening.h"
#include "hardware/keys.h"
#include "shell/desktopservices.h"
#include "shell/filedialogs.h"
#include "shell/services.h"
#include "shell/shell.h"

#include "base/command_line.h"
#include "base/dbus.h"
#include "base/event_loop.h"
#include "base/i18n.h"
#include "base/paths.h"
#include "base/thread_pool.h"
#include "ui/application.h"

#include <csignal>
#include <cstdio>
#include <filesystem>
#include <string_view>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <unistd.h>

using namespace cutefish;
using namespace passwords;

static_assert(std::string_view(app::Service::kName) == passwords::browser::kApplicationService,
              "the host activates the application by its bus name");

// The application's themed icon: a padlock, as the theme has no other
// icon for keeping secrets.
static constexpr const char* kIcon = "cutefish-passwords";

int main(int argc, char** argv)
{
    // Before anything runs that could hold a secret; the file dialogs, which
    // the portal would refuse from this process, run in a helper.
    hardening::refuseTracing();
    // A peer that closes its end (a sandboxed app's secret pipe, a client's
    // socket) must fail that write, not end the application.
    std::signal(SIGPIPE, SIG_IGN);

    base::CommandLineParser parser;
    parser.setApplicationDescription("Cutefish Passwords");
    parser.setApplicationVersion(PASSWORDS_VERSION);
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addOption(base::CommandLineOption(
        "background", "Start without a window, to answer browsers and other apps; as the session bus starts it."));
    parser.addOption(base::CommandLineOption(
        "config", "Use this settings file instead of the user's, as an instance of its own.", "file"));
    parser.process(argc, argv);

    // Termination becomes a quit through the session, which writes what is
    // left first; blocked before any thread starts, so every thread has it
    // blocked and the descriptor alone receives it.
    sigset_t terminate;
    sigemptyset(&terminate);
    sigaddset(&terminate, SIGTERM);
    sigaddset(&terminate, SIGINT);
    sigaddset(&terminate, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &terminate, nullptr);

    cutefish::ui::Application application(argc, argv);
    application.setApplicationId("cutefish-passwords");
    i18n::setDomain("cutefish-passwords");

    std::string configPath;
    if (parser.isSet("config"))
        configPath = std::filesystem::absolute(parser.value("config")).lexically_normal().string();
    const std::string serviceName = shell::instanceServiceName(configPath);
    const bool background = parser.isSet("background");

    base::dbus::Connection* bus = application.sessionBus();
    app::Service service(serviceName);
    if (bus && service.publish(bus) && !service.claim()) {
        // Already running, it answers browsers itself.
        if (background)
            return 0;
        if (app::handOffToRunningInstance(bus, application.arguments(), application.takeActivationToken(),
                                          std::chrono::seconds(3), serviceName))
            return 0;
        std::fprintf(stderr, "cutefish-passwords: %s is taken but does not answer; running anyway\n",
                     serviceName.c_str());
    }

    const std::string preferencesPath = configPath.empty() ? base::paths::cutefishConfig("passwords") : configPath;
    app::makePreferencesPrivate(preferencesPath);
    app::Preferences preferences(preferencesPath);
    app::BusSystemEvents systemEvents(bus, base::dbus::Connection::system(&application.loop()));
    systemEvents.mayHibernate = [] { return app::hibernationPossible("/sys/power/state", "/proc/swaps"); };
    // Another settings file is another instance, with its own backups and
    // its own socket, so that it never answers the user's browsers.
    const std::string instance = shell::instanceSuffix(configPath);
    const std::string backups = configPath.empty()
                                    ? base::paths::stateHome() + "/cutefish-passwords/backups"
                                    : std::filesystem::path(configPath).parent_path().string() + "/backups";
    app::SessionEnvironment environment;
    environment.pool = &base::ThreadPool::global();
    environment.systemEvents = &systemEvents;
    environment.backupDirectory = backups;
    environment.hardwareKeys = hardware::systemKeys();
    environment.keptKeys = app::kernelKeyringStore();
    environment.authorizer = app::busAuthorizer(base::dbus::Connection::system(&application.loop()));
    app::Session session(std::move(environment));
    app::ToolkitClipboard clipboard;
    app::ClipboardGuard guard(clipboard, app::loopTimers());
    auto resumed = systemEvents.resumed.connect([&guard] { guard.resumed(); });
    shell::HelperFileDialogs::Options fileDialogs;
    fileDialogs.helperPath = PASSWORDS_FILE_DIALOG_PATH;
    shell::HelperFileDialogs files(std::move(fileDialogs));
    shell::DesktopUrlOpener urls;
    shell::Services services{session, preferences, guard, files, urls, app::systemClock(), app::loopTimers()};

    shell::ShellOptions options;
    options.restoresSize = true;
    options.iconSource = kIcon;
    options.exit = [&application] { application.quit(); };
    options.backupDirectory = backups;
    if (configPath.empty())
        options.trashDirectory = base::paths::dataHome() + "/Trash";
    const std::string runtime = base::paths::runtimeDirectory();
    options.browser.available = !runtime.empty();
    options.browser.socketPath = instance.empty()
                                     ? browser::socketPath(runtime)
                                     : browser::socketDirectory(runtime) + "/browser-" + instance + ".socket";
    options.browser.publicSuffixListPath = std::string(browser::kSystemPublicSuffixList);
    options.browser.home = base::paths::home();
    options.browser.hostPath = browser::installedHostPath();
    options.browser.stateDirectory = configPath.empty() ? base::paths::stateHome() + "/cutefish-passwords"
                                                        : std::filesystem::path(configPath).parent_path().string();
    options.keyring.available = bus != nullptr;
    options.keyring.bus = bus;
    // Only the default instance is the one the bus starts for the keyring:
    // another settings file is another instance, which serves while it runs.
    if (configPath.empty())
        options.keyring.dataHome = base::paths::dataHome();
    options.keyring.executable = PASSWORDS_EXECUTABLE_PATH;
    options.keyring.loginConfigDirectory = "/etc/pam.d";
    options.sync.runner = app::systemCommandRunner();
    options.sync.pool = &base::ThreadPool::global();
    // Downloads of the database, encrypted as it is, kept out of the
    // backups and gone at logout when there is a runtime directory.
    if (!configPath.empty())
        options.sync.directory = std::filesystem::path(configPath).parent_path().string() + "/sync";
    else if (!runtime.empty())
        options.sync.directory = runtime + "/cutefish-passwords/sync";
    else
        options.sync.directory = base::paths::stateHome() + "/cutefish-passwords/sync";
    shell::Shell shell(services, std::move(options));

    auto activate = service.activateRequested.connect([&shell](const std::string& token) { shell.activate(token); });
    auto lock = service.lockRequested.connect([&shell] { shell.lock(); });
    auto quit = service.quitRequested.connect([&shell] { shell.quit(); });

    const int signals = signalfd(-1, &terminate, SFD_CLOEXEC | SFD_NONBLOCK);
    int signalWatch = 0;
    if (signals >= 0) {
        signalWatch = application.loop().watch(signals, EPOLLIN, [signals, &shell](uint32_t) {
            signalfd_siginfo info;
            while (read(signals, &info, sizeof info) == sizeof info) {
            }
            shell.quit();
        });
    }

    const std::string token = application.takeActivationToken();
    if (background)
        shell.startInBackground();
    else
        shell.activate(token);
    const int code = application.run();

    if (signals >= 0) {
        application.loop().unwatch(signalWatch);
        close(signals);
    }
    return code;
}
