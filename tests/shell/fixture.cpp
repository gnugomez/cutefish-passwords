// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "app/clipboard_guard.h"
#include "shell/settingscontroller.h"
#include "ui/currentpassworddialog.h"
#include "ui/entrylist.h"
#include "ui/settingswindow.h"
#include "vault/editing.h"
#include "vault/search.h"

#include "ui/application.h"
#include "ui/keys.h"
#include "ui/test_input.h"
#include "ui/window.h"

#include <filesystem>
#include <fstream>

#include <sys/stat.h>

namespace passwords::shell::test {

using cutefish::ui::TestDriver;
namespace key = cutefish::ui::key;

static void reportFailure(const std::string& message)
{
    ADD_FAILURE() << message;
}

ShellTest::ShellTest()
{
    databasePath = scratch.file("db.kdbx");
    preferencesPath = scratch.file("passwords.conf");
    guard = std::make_unique<app::ClipboardGuard>(clipboard, clipboardTimers.factory());
    preferences = std::make_unique<app::Preferences>(preferencesPath);
    app::SessionEnvironment environment;
    environment.pool = &pool;
    environment.clock = [this] { return now; };
    environment.timers = sessionTimers.factory();
    environment.watches = watches.factory();
    environment.systemEvents = &systemEvents;
    environment.newKdfParameters = &app::test::fastKdf;
    environment.backupDirectory = scratch.file("backups");
    environment.hardwareKeys = hardwareKeys;
    environment.deviceWatches = deviceWatches.factory();
    environment.keptKeys = keptKeys;
    environment.authorizer = authorizer;
    environment.elapsed = elapsed.clock();
    environment.writeOver = [failing = writesInPlaceFail](const std::string& target, std::string_view bytes) {
        std::ofstream stream(target, std::ios::binary | std::ios::trunc);
        stream << (*failing ? bytes.substr(0, bytes.size() / 2) : bytes);
        stream.flush();
        return !*failing && bool(stream);
    };
    session = std::make_unique<app::Session>(std::move(environment));
    services = std::make_unique<Services>(
        Services{*session, *preferences, *guard, files, urls, [this] { return now; }, uiTimers.factory()});
}

ShellTest::~ShellTest()
{
    m_driver.reset();
    shell.reset();
    session.reset();
    bool done = false;
    cutefish::base::Job marker = pool.run([] {}, [&done] { done = true; });
    TestDriver::waitFor([&done] { return done; }, std::chrono::seconds(20));
}

void ShellTest::writeDatabase(const std::string& path,
                              const std::vector<std::pair<std::string, std::vector<EntrySpec>>>& groups,
                              const std::map<std::string, EntryExtras>& extras)
{
    ASSERT_TRUE(test::writeDatabase(path, kPassword, now, groups, extras));
}

void ShellTest::writeSampleDatabase(const std::string& path)
{
    ASSERT_TRUE(test::writeSampleDatabase(path, kPassword, now));
}

static ShellOptions shellOptions(int& exits, const BrowserOptions& browser, const KeyringOptions& keyring,
                                const SyncOptions& sync, const std::string& backups)
{
    ShellOptions options;
    options.iconSource = "cutefish-passwords";
    options.exit = [&exits] { ++exits; };
    options.browser = browser;
    options.keyring = keyring;
    options.sync = sync;
    options.backupDirectory = backups;
    options.trashDirectory = std::filesystem::path(backups).parent_path().string() + "/Trash";
    return options;
}

void ShellTest::start()
{
    shell = std::make_unique<Shell>(
        *services, shellOptions(exits, browserOptions, keyringOptions, syncOptions, scratch.file("backups")));
    shell->activate();
    driver();
}

void ShellTest::startInBackground()
{
    shell = std::make_unique<Shell>(
        *services, shellOptions(exits, browserOptions, keyringOptions, syncOptions, scratch.file("backups")));
    shell->startInBackground();
}

void ShellTest::keepRunningForBrowsers()
{
    ::mkdir(scratch.file("run").c_str(), 0700);
    browserOptions.available = true;
    browserOptions.socketPath = scratch.file("run/browser.socket");
    browserOptions.home = scratch.file("home");
    browserOptions.hostPath = scratch.file("host");
    preferences->setBrowserIntegration(true);
}

void ShellTest::startUnlocked()
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    ASSERT_EQ(session->state(), app::State::Unlocked);
}

TestDriver& ShellTest::driver()
{
    ui::PasswordsWindow* current = shell ? shell->window() : nullptr;
    if (current != m_driven || !m_driver) {
        m_driver.reset();
        m_driven = current;
        if (current) {
            m_driver = std::make_unique<TestDriver>(current->window(), reportFailure);
            m_driver->setKeyboardFocus(true);
            m_driver->setActive(true);
        }
    }
    if (m_driver)
        m_driver->layout();
    return *m_driver;
}

std::unique_ptr<TestDriver> ShellTest::dialogDriver()
{
    cutefish::ui::Window* dialog = driver().dialog();
    if (!dialog)
        return nullptr;
    auto result = std::make_unique<TestDriver>(*dialog, reportFailure);
    result->setKeyboardFocus(true);
    result->setActive(true);
    result->layout();
    return result;
}

std::unique_ptr<TestDriver> ShellTest::openSettings(ui::SettingsSection section)
{
    shell->settings()->open();
    ui::SettingsWindow& settings = shell->settings()->settingsWindow();
    settings.setSection(section);
    if (!settings.window())
        return nullptr;
    auto result = std::make_unique<TestDriver>(*settings.window(), reportFailure);
    result->setKeyboardFocus(true);
    result->setActive(true);
    result->layout();
    return result;
}

void ShellTest::scrollTo(TestDriver& settings, const std::string& page, const std::string& name)
{
    const double end = settings.frame(page).bottom() - 24;
    const double bottom = settings.frame(name).bottom();
    if (bottom <= end)
        return;
    cutefish::ui::ScrollEvent event;
    event.deltaY = bottom - end;
    event.precise = true;
    settings.scroll(page, event);
    event.deltaY = 0;
    event.stop = true;
    settings.scroll(page, event);
    settings.layout();
}

std::unique_ptr<TestDriver> ShellTest::openDatabaseSettings(ui::SettingsSection section)
{
    shell->settings()->openDatabaseSettings();
    ui::SettingsWindow& settings = shell->settings()->databaseSettingsWindow();
    settings.setSection(section);
    if (!settings.window())
        return nullptr;
    auto result = std::make_unique<TestDriver>(*settings.window(), reportFailure);
    result->setKeyboardFocus(true);
    result->setActive(true);
    result->layout();
    return result;
}

bool ShellTest::giveCurrentPassword(const std::string& password)
{
    ui::CurrentPasswordDialog* dialog = shell->settings()->currentPasswordDialog();
    if (!dialog || !dialog->window())
        return false;
    TestDriver form(*dialog->window(), reportFailure);
    form.setKeyboardFocus(true);
    form.setActive(true);
    form.layout();
    form.typeText(password);
    form.typeKey(cutefish::ui::key::Return);
    return true;
}

void ShellTest::answerAlert(const std::string& button)
{
    std::unique_ptr<TestDriver> alert = dialogDriver();
    ASSERT_NE(alert, nullptr);
    EXPECT_TRUE(alert->clickText(button));
    EXPECT_TRUE(TestDriver::waitFor([this] { return driver().dialog() == nullptr; }));
    driver().layout();
}

void ShellTest::unlockWith(const std::string& password)
{
    driver().focus("unlock:password");
    driver().typeText(password);
    driver().typeKey(key::Return);
    TestDriver::waitFor([this] { return session->state() != app::State::Unlocking; }, std::chrono::seconds(20));
    driver().layout();
}

bool ShellTest::waitForState(app::State state)
{
    return TestDriver::waitFor([this, state] { return session->state() == state; }, std::chrono::seconds(20));
}

void ShellTest::saveNow()
{
    if (saveTimer().isActive())
        saveTimer().fire();
    ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20)));
}

std::optional<model::Database> ShellTest::readBack(const std::string& password) const
{
    return app::test::OtherProgram(databasePath, password).open();
}

std::vector<std::string> ShellTest::listedTitles()
{
    std::vector<std::string> titles;
    for (const ui::EntryRow& row : window().entryList().rows())
        titles.push_back(row.title);
    return titles;
}

model::Uuid ShellTest::uuidOf(const std::string& title)
{
    model::Uuid found;
    vault::forEachEntry(session->database(), [&](const model::Entry& entry, auto) {
        if (entry.value(model::fields::Title) == title)
            found = entry.uuid;
    });
    EXPECT_FALSE(found.isNull()) << title;
    return found;
}

void ShellTest::selectTitle(const std::string& title)
{
    window().entryList().selectByUser(uuidOf(title));
    driver().layout();
}

bool ShellTest::clickInRow(const std::string& row, const std::string& action)
{
    const cutefish::ui::RectF frame = driver().frame(row);
    cutefish::ui::TestInput::movePointer(window().window(),
                                         {frame.x + frame.width / 2, frame.y + frame.height / 2});
    driver().layout();
    return driver().click(action);
}

bool ShellTest::chooseForField(const std::string& key, const std::string& item)
{
    return driver().click("detail:field:" + key) && driver().choosePopupItem(item);
}

std::string ShellTest::unlockPath()
{
    const cutefish::ui::View* path = driver().find<cutefish::ui::View>("unlock:path");
    return path ? path->toolTip() : std::string();
}

FakeTimer* ShellTest::ticker()
{
    return uiTimers.size() ? &uiTimers.at(uiTimers.size() - 1) : nullptr;
}

} // namespace passwords::shell::test
