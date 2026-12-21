// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The keyring over the whole application: the fixture its tests share.
#pragma once

#include "fixture.h"

#include "../secrets/fake_provider.h"
#include "../secrets/support.h"

#include "app/clipboard_guard.h"
#include "kdbx/kdbx.h"
#include "secrets/access.h"
#include "secrets/compat.h"
#include "secrets/importer.h"
#include "secrets/server.h"
#include "shell/keyringprompter.h"
#include "shell/keyringsetup.h"
#include "shell/settingscontroller.h"
#include "shell/unlockprompt.h"
#include "ui/browserprompt.h"
#include "ui/keyringview.h"
#include "ui/settingswindow.h"
#include "vault/editing.h"
#include "vault/storage.h"

#include "ui/application.h"
#include "ui/keys.h"
#include "ui/window.h"

#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <set>
#include <spawn.h>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace passwords::shell::test {

using cutefish::ui::TestDriver;
namespace dbus = cutefish::base::dbus;
namespace protocol = passwords::secrets::protocol;
using passwords::secrets::test::FakeProvider;


inline void reportFailure(const std::string& message)
{
    ADD_FAILURE() << message;
}

inline std::string readText(const std::string& path)
{
    std::ifstream file(path);
    std::stringstream text;
    text << file.rdbuf();
    return text.str();
}

constexpr uint32_t kSerial = 7654321;
const std::string kKeySecret = "0123456789abcdefghij";

inline hardware::SoftwareKeys::Key softwareKey(bool touch)
{
    return {kSerial, 2, kKeySecret, true, touch};
}

// The user's service manager, as small as the hand-over needs: every
// process runs in one unit that a socket starts.
class FakeServiceManager
{
public:
    explicit FakeServiceManager(cutefish::base::EventLoop& loop)
        : m_bus(dbus::Connection::open(dbus::Connection::Bus::Session, &loop))
    {
        m_manager = std::make_unique<dbus::Object>(m_bus.get(), "/org/freedesktop/systemd1",
                                                   "org.freedesktop.systemd1.Manager");
        m_manager->addMethod("GetUnitByPID", [this](uint32_t pid) {
            asked.push_back(pid);
            return dbus::ObjectPath{"/org/freedesktop/systemd1/unit/old_2dkeyring_2eservice"};
        });
        m_unit = std::make_unique<dbus::Object>(m_bus.get(), "/org/freedesktop/systemd1/unit/old_2dkeyring_2eservice",
                                                "org.freedesktop.systemd1.Unit");
        m_unit->addProperty("Id", [] { return std::string("old-keyring.service"); });
        m_unit->addProperty("TriggeredBy", [] { return std::vector<std::string>{"old-keyring.socket"}; });
        m_unit->addProperty("Transient", [] { return false; });
    }

    bool start()
    {
        return m_manager->publish() && m_unit->publish() && m_bus->requestName("org.freedesktop.systemd1");
    }

    std::vector<uint32_t> asked;

private:
    std::unique_ptr<dbus::Connection> m_bus;
    std::unique_ptr<dbus::Object> m_manager;
    std::unique_ptr<dbus::Object> m_unit;
};

inline std::vector<FakeProvider::Collection> oldKeyring()
{
    FakeProvider::Collection login;
    login.id = "login";
    login.label = "Login";
    login.items = {
        {"1", "Mail", {{"xdg:schema", "org.example.Mail"}, {"user", "alice"}}, "hunter2", "text/plain", 1'600'000'000,
         1'650'000'000},
        {"2", "Chat token", {{"service", "chat"}}, "t0k3n", "text/plain", 1'610'000'000, 1'660'000'000},
        {"3", "Application key for org.example.Notes", {{"app_id", "org.example.Notes"}},
         std::string("\x01\x02\xff\x00\x10", 5), "application/octet-stream", 1'620'000'000, 1'620'000'000},
    };
    return {login};
}

// A program run as the user runs it, on the tests' bus, its output kept.
struct Program
{
    pid_t pid = -1;
    int output = -1;
    int status = -1;
    std::string text;

    bool start(const std::vector<std::string>& arguments, const std::string& input = {})
    {
        int out[2];
        int in[2];
        if (::pipe2(out, O_CLOEXEC) != 0 || ::pipe2(in, O_CLOEXEC) != 0)
            return false;
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, in[0], 0);
        posix_spawn_file_actions_adddup2(&actions, out[1], 1);
        std::vector<char*> argv;
        for (const std::string& argument : arguments)
            argv.push_back(const_cast<char*>(argument.c_str()));
        argv.push_back(nullptr);
        const int spawned = posix_spawn(&pid, argv[0], &actions, nullptr, argv.data(), environ);
        posix_spawn_file_actions_destroy(&actions);
        ::close(in[0]);
        ::close(out[1]);
        if (!input.empty())
            [[maybe_unused]] const ssize_t written = ::write(in[1], input.data(), input.size());
        ::close(in[1]);
        output = out[0];
        ::fcntl(output, F_SETFL, O_NONBLOCK);
        return spawned == 0;
    }

    bool finished()
    {
        char buffer[512];
        ssize_t count = 0;
        while ((count = ::read(output, buffer, sizeof buffer)) > 0)
            text.append(buffer, size_t(count));
        if (status >= 0)
            return true;
        int raw = 0;
        if (::waitpid(pid, &raw, WNOHANG) == pid)
            status = WIFEXITED(raw) ? WEXITSTATUS(raw) : 128;
        return status >= 0;
    }

    ~Program()
    {
        if (pid > 0 && status < 0) {
            ::kill(pid, SIGTERM);
            ::waitpid(pid, nullptr, 0);
        }
        if (output >= 0)
            ::close(output);
    }
};

class KeyringTest : public ShellTest
{
protected:
    void SetUp() override
    {
        const std::string problem = secrets::test::privateBusProblem();
        ASSERT_TRUE(problem.empty()) << problem;
        bus = dbus::Connection::open(dbus::Connection::Bus::Session, &loop());
        ASSERT_TRUE(bus);
        keyringOptions.available = true;
        keyringOptions.bus = bus.get();
        keyringOptions.dataHome = scratch.file("data");
        keyringOptions.executable = scratch.file("bin/cutefish-passwords");
        keyringOptions.loginConfigDirectory = scratch.file("pam");
    }

    void TearDown() override
    {
        prompt.reset();
        shell.reset();
    }

    static cutefish::base::EventLoop& loop() { return cutefish::ui::Application::instance()->loop(); }

    std::string owner()
    {
        dbus::Proxy driver(bus.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus");
        return driver.call("GetNameOwner", std::string(protocol::BusName)).value<std::string>().value_or("");
    }

    std::string activationFile() const
    {
        return keyringOptions.dataHome + "/dbus-1/services/org.freedesktop.secrets.service";
    }

    // The card that asks to unlock, once it shows, with a driver.
    ui::PromptDialog* waitForCard()
    {
        TestDriver::waitFor([this] { return shell->unlockPrompt().isOpen(); });
        ui::PromptDialog* dialog = shell->unlockPrompt().prompt();
        if (!dialog || !dialog->window())
            return nullptr;
        prompt = std::make_unique<TestDriver>(*dialog->window(), reportFailure);
        prompt->setKeyboardFocus(true);
        prompt->setActive(true);
        prompt->layout();
        return dialog;
    }

    void typeIntoCard(const std::string& password)
    {
        ASSERT_TRUE(prompt);
        prompt->focus("prompt:password");
        prompt->typeText(password);
        ASSERT_TRUE(prompt->click("prompt:confirm"));
    }

    // The user is in another program, not in this window.
    void leaveWindow()
    {
        if (shell->window())
            driver().setActive(false);
    }

    // Settings open on the Keyring page.
    ui::SettingsWindow& keyringPage()
    {
        shell->settings()->open();
        ui::SettingsWindow& settings = shell->settings()->settingsWindow();
        settingsDriver = dialogDriver();
        EXPECT_TRUE(settingsDriver && settingsDriver->click("settings:section:keyring"));
        settingsDriver->layout();
        EXPECT_NE(settings.keyringView(), nullptr);
        return settings;
    }

    // The page scrolled as far as the view named shows whole.
    void scrollTo(const std::string& name)
    {
        const double end = settingsDriver->frame("page:keyring").bottom() - 24;
        const double bottom = settingsDriver->frame(name).bottom();
        if (bottom <= end)
            return;
        cutefish::ui::ScrollEvent event;
        event.deltaY = bottom - end;
        event.precise = true;
        settingsDriver->scroll("page:keyring", event);
        event.deltaY = 0;
        event.stop = true;
        settingsDriver->scroll("page:keyring", event);
        settingsDriver->layout();
    }

    const ui::KeyringData& shownKeyring()
    {
        return shell->settings()->settingsWindow().data().keyring;
    }

    const model::Group* keyringGroup() const
    {
        for (const model::Group& group : session->database().root.groups) {
            if (group.name == "Keyring")
                return &group;
        }
        return nullptr;
    }

    const model::Entry* keyringEntry(const std::string& title) const
    {
        const model::Group* group = keyringGroup();
        if (!group)
            return nullptr;
        for (const model::Entry& entry : group->entries) {
            if (entry.value(model::fields::Title) == title)
                return &entry;
        }
        return nullptr;
    }

    void writeProtectedDatabase()
    {
        model::Database database = vault::createDatabase("Sample", now);
        const kdbx::KdfParameters parameters = app::test::fastKdf();
        kdbx::CompositeKey key;
        key.setPassword(kPassword);
        key.setChallengeResponse(hardware::SoftwareKeys::respond(softwareKey(false), parameters.seed));
        const kdbx::Result<kdbx::TransformedKey> transformed = kdbx::deriveKey(key, parameters);
        ASSERT_TRUE(transformed);
        ASSERT_TRUE(vault::saveDatabase(databasePath, database, *transformed.value));
        preferences->setDatabasePath(databasePath);
        preferences->setHardwareKey(databasePath, hardware::KeySlot{kSerial, 2});
    }

    // A database whose Keyring group holds items no program stored, as
    // after an import; the keyring on, unlocked, the user in another
    // program.
    void startWithKeyringItems()
    {
        writeDatabase(databasePath, {{"", {{"Bank", "", "bank secret", "", "", {}}}},
                                     {"Keyring", {{"Mail", "sam", "hunter2", "", "", {}},
                                                  {"Chat", "", "t0k3n", "", "", {}}}}});
        preferences->setDatabasePath(databasePath);
        preferences->setKeyring(true);
        start();
        unlockWith(kPassword);
        ASSERT_EQ(session->state(), app::State::Unlocked);
        leaveWindow();
        ASSERT_TRUE(shell->keyring().isServing());
    }

    std::string itemPath(const std::string& title)
    {
        const model::Entry* entry = keyringEntry(title);
        return entry ? shell->keyring().server()->collectionPath() + "/" + protocol::uuidToHex(entry->uuid)
                     : std::string();
    }

    // The prompts' guard time passes.
    void passGuard() { uiTimers.fire(ui::PromptDialog::kInputGuard); }

    // The access card, once it shows, with a driver; past its guard time
    // unless `guarded`.
    ui::PromptDialog* waitForAccessCard(bool guarded = false)
    {
        if (!TestDriver::waitFor([this] { return shell->keyringPrompter().accessPrompt() != nullptr; }))
            return nullptr;
        ui::PromptDialog* dialog = shell->keyringPrompter().accessPrompt();
        if (!dialog->window())
            return nullptr;
        prompt = std::make_unique<TestDriver>(*dialog->window(), reportFailure);
        prompt->setKeyboardFocus(true);
        prompt->setActive(true);
        if (!guarded)
            passGuard();
        prompt->layout();
        return dialog;
    }

    std::string secretOf(secrets::test::Client& client, const std::optional<dbus::Reply>& reply)
    {
        protocol::Secret secret;
        if (!reply || !reply->read(secret))
            return reply ? "error " + reply->error().name : "no reply";
        return client.reveal(secret).value_or("undecodable");
    }

    static std::string self() { return std::filesystem::read_symlink("/proc/self/exe").string(); }

    std::unique_ptr<dbus::Connection> bus;
    std::unique_ptr<TestDriver> prompt;
    std::unique_ptr<TestDriver> settingsDriver;
};


} // namespace passwords::shell::test
