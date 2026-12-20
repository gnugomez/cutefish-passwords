// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// Renders the fully wired application headless, from a real database in a
// scratch folder of its own, each state as a PNG beside its layout dump:
//   passwords-shell-capture DIR [SCALE [dark]]
// Nothing of the user's is read or written: the preferences, the database
// and the window's size live in the scratch folder or nowhere.
#include "sample.h"
#include "support.h"

#include "app/clipboard_guard.h"
#include "app/preferences.h"
#include "shell/services.h"
#include "shell/settingscontroller.h"
#include "shell/shell.h"
#include "ui/entrylist.h"
#include "ui/passwordswindow.h"
#include "ui/preferencesdialog.h"
#include "ui/quickaccess.h"

#include "ui/application.h"
#include "ui/keys.h"
#include "ui/test_driver.h"
#include "ui/test_input.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

using namespace passwords;
using namespace passwords::app::test;
using cutefish::ui::TestDriver;

namespace {

class NoFiles final : public shell::FileDialogs
{
public:
    void choose(const Request&, std::function<void(std::optional<std::string>)> done) override
    {
        if (!answer.empty())
            done(answer);
        answer.clear();
    }

    std::string answer;
};

class NoBrowser final : public shell::UrlOpener
{
public:
    void open(const std::string&) override {}
};

void report(const std::string& message)
{
    std::fprintf(stderr, "capture: %s\n", message.c_str());
}

struct Saver
{
    void save(cutefish::ui::Window& window, const std::string& state)
    {
        TestDriver(window, report).layout();
        window.grab().savePng(prefix + "-" + state + ".png");
        std::ofstream(prefix + "-" + state + ".txt") << window.layoutDump();
    }

    std::string prefix;
};

std::unique_ptr<TestDriver> driverFor(cutefish::ui::Window& window)
{
    auto driver = std::make_unique<TestDriver>(window, report);
    driver->setKeyboardFocus(true);
    driver->setActive(true);
    driver->layout();
    return driver;
}

void hover(TestDriver& driver, const std::string& name)
{
    const cutefish::ui::RectF frame = driver.frame(name);
    cutefish::ui::TestInput::movePointer(driver.window(), {frame.x + frame.width / 2, frame.y + frame.height / 2});
    driver.layout();
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s DIR [SCALE [dark]]\n", argv[0]);
        return 1;
    }
    const std::string directory = argv[1];
    const double scale = argc > 2 ? std::atof(argv[2]) : 1;
    const bool dark = argc > 3 && std::string(argv[3]) == "dark";
    std::filesystem::create_directories(directory);

    cutefish::ui::Application application(argc, argv, cutefish::ui::Application::Platform::Headless);
    cutefish::ui::Theme::setCurrent(dark ? cutefish::ui::Theme::dark() : cutefish::ui::Theme::light());
    Saver saver{directory + "/shell" + (dark ? "-dark" : "") + "@" + std::to_string(int(scale * 100))};

    ScratchDir scratch;
    const std::string password = "correct horse";
    model::Time now = 1'800'000'000;
    const std::string path = scratch.file("Household.kdbx");
    if (!shell::test::writeSampleDatabase(path, password, now))
        return 1;

    cutefish::base::ThreadPool pool(1);
    FakeTimers sessionTimers;
    FakeTimers clipboardTimers;
    FakeTimers uiTimers;
    FakeWatches watches;
    FakeClipboard clipboard;
    app::ClipboardGuard guard(clipboard, clipboardTimers.factory());
    app::Preferences preferences(scratch.file("passwords.conf"));
    app::SessionEnvironment environment;
    environment.pool = &pool;
    environment.clock = [&now] { return now; };
    environment.timers = sessionTimers.factory();
    environment.watches = watches.factory();
    environment.newKdfParameters = &fastKdf;
    int result = 0;
    {
        app::Session session(std::move(environment));
        NoFiles files;
        NoBrowser urls;
        shell::Services services{session, preferences, guard, files, urls, [&now] { return now; }, uiTimers.factory()};
        shell::ShellOptions options;
        options.statusItems = true;
        options.iconSource = "system-lock-screen";
        shell::Shell shell(services, options);
        shell.activate();
        ui::PasswordsWindow& window = *shell.window();
        window.window().setScale(scale);
        std::unique_ptr<TestDriver> driver = driverFor(window.window());
        saver.save(window.window(), "welcome");

        files.answer = scratch.file("Personal");
        driver->click("welcome:create");
        if (cutefish::ui::Window* sheet = driver->dialog()) {
            std::unique_ptr<TestDriver> dialog = driverFor(*sheet);
            dialog->typeText("a passphrase");
            dialog->focus("newDatabase:confirm");
            dialog->typeText("a passphrase");
            saver.save(*sheet, "new-database");
            dialog->click("newDatabase:cancel");
            TestDriver::waitFor([&driver] { return driver->dialog() == nullptr; });
        }

        preferences.setDatabasePath(path);
        driver->layout();
        saver.save(window.window(), "unlock");
        driver->focus("unlock:password");
        driver->typeText("wrong");
        driver->typeKey(cutefish::ui::key::Return);
        TestDriver::waitFor([&session] { return session.state() == app::State::Locked && !session.isBusy(); },
                            std::chrono::seconds(20));
        saver.save(window.window(), "unlock-error");
        driver->focus("unlock:password");
        driver->typeText(password);
        driver->typeKey(cutefish::ui::key::Return);
        if (!TestDriver::waitFor([&session] { return session.state() == app::State::Unlocked; },
                                 std::chrono::seconds(20))) {
            report("the database did not unlock");
            result = 1;
        }

        for (const ui::EntryRow& row : window.entryList().rows()) {
            if (row.title == "Bank")
                window.entryList().selectByUser(row.uuid);
        }
        driver->layout();
        saver.save(window.window(), "browser");
        hover(*driver, "detail:field:Password");
        saver.save(window.window(), "browser-hover");
        driver->click("detail:field:Password");
        driver->choosePopupItem("Copy Password");
        saver.save(window.window(), "browser-copied");

        driver->click("header:add");
        driver->focus("editor:input:Title");
        driver->typeText("Forum");
        saver.save(window.window(), "editor-new");
        driver->typeKey(cutefish::ui::key::Escape);
        if (driver->dialog()) {
            std::unique_ptr<TestDriver> alert = driverFor(*driver->dialog());
            alert->clickText("Discard");
            TestDriver::waitFor([&driver] { return driver->dialog() == nullptr; });
        }

        shell.settings()->open();
        if (cutefish::ui::Window* dialog = shell.settings()->dialog().window())
            saver.save(*dialog, "settings");
        shell.settings()->dialog().close();
        TestDriver::waitFor([&driver] { return driver->dialog() == nullptr; });

        shell.showQuickAccess();
        if (cutefish::ui::Window* popup = shell.quickAccess().window()) {
            std::unique_ptr<TestDriver> quick = driverFor(*popup);
            quick->typeText("a");
            saver.save(*popup, "quick");
        }
        shell.quickAccess().close();

        session.lock();
        driver->layout();
        saver.save(window.window(), "locked");
        shell.showQuickAccess();
        if (cutefish::ui::Window* popup = shell.quickAccess().window())
            saver.save(*popup, "quick-locked");
        shell.quickAccess().close();
        TestDriver::waitFor([] { return false; }, std::chrono::milliseconds(50));
    }
    bool done = false;
    cutefish::base::Job marker = pool.run([] {}, [&done] { done = true; });
    TestDriver::waitFor([&done] { return done; }, std::chrono::seconds(20));
    return result;
}
