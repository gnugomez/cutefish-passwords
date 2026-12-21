// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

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
#include <sys/wait.h>
#include <unistd.h>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using cutefish::ui::TestDriver;
namespace dbus = cutefish::base::dbus;
namespace protocol = passwords::secrets::protocol;
using passwords::secrets::test::FakeProvider;

extern char** environ;

namespace {

void reportFailure(const std::string& message)
{
    ADD_FAILURE() << message;
}

std::string readText(const std::string& path)
{
    std::ifstream file(path);
    std::stringstream text;
    text << file.rdbuf();
    return text.str();
}

constexpr uint32_t kSerial = 7654321;
const std::string kKeySecret = "0123456789abcdefghij";

hardware::SoftwareKeys::Key softwareKey(bool touch)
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

std::vector<FakeProvider::Collection> oldKeyring()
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

    // The access card, once it shows, with a driver.
    ui::PromptDialog* waitForAccessCard()
    {
        if (!TestDriver::waitFor([this] { return shell->keyringPrompter().accessPrompt() != nullptr; }))
            return nullptr;
        ui::PromptDialog* dialog = shell->keyringPrompter().accessPrompt();
        if (!dialog->window())
            return nullptr;
        prompt = std::make_unique<TestDriver>(*dialog->window(), reportFailure);
        prompt->setKeyboardFocus(true);
        prompt->setActive(true);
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

} // namespace

TEST_F(KeyringTest, OnItServesAndClaimsOffItReleasesAndRemovesOnlyItsFile)
{
    preferences->setKeyring(true);
    startUnlocked();
    EXPECT_TRUE(shell->keyring().isServing());
    EXPECT_EQ(owner(), bus->uniqueName());
    const std::string text = readText(activationFile());
    EXPECT_NE(text.find("Name=org.freedesktop.secrets\n"), std::string::npos) << text;
    EXPECT_NE(text.find("Exec=" + keyringOptions.executable + " --background\n"), std::string::npos) << text;
    EXPECT_TRUE(shell->keepsRunning());

    preferences->setKeyring(false);
    EXPECT_EQ(shell->keyring().status().state, KeyringStatus::State::Off);
    EXPECT_EQ(owner(), "");
    EXPECT_FALSE(std::filesystem::exists(activationFile()));
    EXPECT_FALSE(shell->keepsRunning());

    // Another program's file stays where it is, on and off.
    const std::string foreign = "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/another-keyring\n";
    { std::ofstream(activationFile()) << foreign; }
    preferences->setKeyring(true);
    EXPECT_TRUE(shell->keyring().isServing());
    EXPECT_TRUE(shell->keyring().status().activationFileTaken);
    EXPECT_EQ(readText(activationFile()), foreign);
    preferences->setKeyring(false);
    EXPECT_EQ(readText(activationFile()), foreign);
}

TEST_F(KeyringTest, ANameTakenShowsItsOwnerAndTheStepsAndIsClaimedWhenFreed)
{
    FakeServiceManager manager(loop());
    ASSERT_TRUE(manager.start());
    auto provider = std::make_unique<FakeProvider>(loop(), oldKeyring());
    ASSERT_TRUE(provider->start(protocol::BusName));
    ::mkdir(scratch.file("pam").c_str(), 0700);
    { std::ofstream(scratch.file("pam/display-manager")) << "auth include login\n"
                                                           "#session optional pam_old.so auto_start\n"
                                                           "session optional pam_old.so auto_start\n"; }

    preferences->setKeyring(true);
    startUnlocked();
    ASSERT_TRUE(TestDriver::waitFor([this] { return !shell->keyring().status().provider.units.empty(); }));
    const KeyringStatus& status = shell->keyring().status();
    EXPECT_EQ(status.state, KeyringStatus::State::Taken);
    EXPECT_EQ(status.provider.executable, std::filesystem::read_symlink("/proc/self/exe").string());
    EXPECT_EQ(status.provider.units, (std::vector<std::string>{"old-keyring.socket", "old-keyring.service"}));
    EXPECT_EQ(manager.asked, std::vector<uint32_t>{uint32_t(::getpid())});
    // The bus starts this application for the name from now on.
    EXPECT_TRUE(std::filesystem::exists(activationFile()));

    keyringPage();
    const ui::KeyringData& data = shownKeyring();
    EXPECT_EQ(data.status, ui::KeyringData::Status::Taken);
    EXPECT_EQ(data.owner, "passwords-shell-keyring-tests");
    EXPECT_EQ(data.handOverCommands,
              std::vector<std::string>{"systemctl --user mask --now old-keyring.socket old-keyring.service"});
    EXPECT_EQ(data.backCommands, (std::vector<std::string>{"systemctl --user unmask old-keyring.socket old-keyring.service",
                                                           "systemctl --user start old-keyring.socket"}));
    ASSERT_EQ(data.loginLines.size(), 1u);
    EXPECT_EQ(data.loginLines[0], scratch.file("pam/display-manager") + ":3: session optional pam_old.so auto_start");
    EXPECT_TRUE(settingsDriver->shows("keyring:handOver"));
    scrollTo("keyring:handOver");
    ASSERT_TRUE(settingsDriver->click("keyring:handOver"));
    settingsDriver->layout();
    EXPECT_EQ(shell->settings()->settingsWindow().keyringView()->page(), ui::KeyringView::Page::HandOver);
    EXPECT_EQ(settingsDriver->text("keyring:commands"),
              "systemctl --user mask --now old-keyring.socket old-keyring.service");
    ASSERT_TRUE(settingsDriver->click("keyring:copyCommands"));
    EXPECT_EQ(clipboard.text, "systemctl --user mask --now old-keyring.socket old-keyring.service");

    // The other program stops: the name is taken at once.
    provider.reset();
    ASSERT_TRUE(TestDriver::waitFor([this] { return shell->keyring().isServing(); }));
    EXPECT_EQ(owner(), bus->uniqueName());
    EXPECT_EQ(shownKeyring().status, ui::KeyringData::Status::Serving);
}

TEST_F(KeyringTest, ImportThroughSettingsBeforeTakingOverAndAgain)
{
    auto provider = std::make_unique<FakeProvider>(loop(), oldKeyring());
    ASSERT_TRUE(provider->start(protocol::BusName));
    startUnlocked();
    // The switch is off: importing is the first step.
    keyringPage();
    EXPECT_TRUE(settingsDriver->shows("keyring:import"));
    EXPECT_FALSE(settingsDriver->shows("keyring:report"));

    std::vector<std::string> progress;
    auto watched = shell->keyring().changed.connect([this, &progress] {
        if (shell->keyring().isImporting() && shell->keyring().importProgress())
            progress.push_back(std::to_string(shell->keyring().importProgress()->itemIndex));
    });
    ASSERT_TRUE(settingsDriver->click("keyring:import"));
    EXPECT_TRUE(shownKeyring().importing);
    ASSERT_TRUE(TestDriver::waitFor([this] { return !shell->keyring().isImporting(); }));
    EXPECT_EQ(progress.back(), "3");
    settingsDriver->layout();
    const ui::KeyringData::Report& report = shownKeyring().report;
    EXPECT_TRUE(report.error.empty()) << report.error;
    EXPECT_EQ(report.imported, 3u);
    EXPECT_EQ(report.failed, 0u);

    // The source's times are kept.
    const model::Entry* mail = keyringEntry("Mail");
    ASSERT_NE(mail, nullptr);
    EXPECT_EQ(mail->value(model::fields::Password), "hunter2");
    EXPECT_EQ(mail->times.creation, 1'600'000'000);
    EXPECT_EQ(mail->times.lastModification, 1'650'000'000);

    scrollTo("keyring:report");
    ASSERT_TRUE(settingsDriver->click("keyring:report"));
    settingsDriver->layout();
    EXPECT_EQ(settingsDriver->text("keyring:imported"), "3");
    EXPECT_EQ(settingsDriver->text("keyring:failed"), "0");

    // Again: nothing changes.
    shell->settings()->settingsWindow().back();
    settingsDriver->layout();
    ASSERT_TRUE(settingsDriver->click("keyring:import"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return !shell->keyring().isImporting(); }));
    EXPECT_EQ(shownKeyring().report.unchanged, 3u);
    EXPECT_EQ(shownKeyring().report.imported, 0u);
    EXPECT_EQ(keyringGroup()->entries.size(), 3u);
}

TEST_F(KeyringTest, AnImportCanBeCancelled)
{
    std::vector<FakeProvider::Collection> collections = oldKeyring();
    collections[0].locked = true;
    collections[0].holdUnlock = true;
    auto provider = std::make_unique<FakeProvider>(loop(), collections);
    ASSERT_TRUE(provider->start(protocol::BusName));
    startUnlocked();
    keyringPage();
    ASSERT_TRUE(settingsDriver->click("keyring:import"));
    ASSERT_TRUE(TestDriver::waitFor([&provider] { return provider->prompts == 1; }));
    settingsDriver->layout();
    EXPECT_TRUE(shownKeyring().importing);
    ASSERT_TRUE(settingsDriver->click("keyring:import"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return !shell->keyring().isImporting(); }));
    EXPECT_EQ(shownKeyring().report.error, "Canceled");
    EXPECT_EQ(keyringGroup(), nullptr);
}

TEST_F(KeyringTest, AClientWaitsForTheCardWhichNamesIt)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    preferences->setKeyring(true);
    start();
    leaveWindow();
    ASSERT_TRUE(shell->keyring().isServing());

    secrets::test::Client client(loop());
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = client.start(reply, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{{"service", "chat"}});
    ui::PromptDialog* card = waitForCard();
    ASSERT_NE(card, nullptr);
    EXPECT_EQ(prompt->text("prompt:title"), "Unlock for an App");
    EXPECT_EQ(prompt->text("prompt:client"), "Asked by “passwords-shell-keyring-tests”");
    // Its full path too: a name alone is easy to borrow.
    char self[4096] = {};
    ASSERT_GT(::readlink("/proc/self/exe", self, sizeof self - 1), 0);
    EXPECT_EQ(card->content().notes, (std::vector<std::string>{self}));
    EXPECT_FALSE(reply.has_value());

    // A wrong password stays in the card.
    typeIntoCard("wrong");
    ASSERT_TRUE(TestDriver::waitFor([this] { return session->state() == app::State::Locked && !session->isBusy(); }));
    prompt->layout();
    EXPECT_TRUE(shell->unlockPrompt().isOpen());
    EXPECT_FALSE(prompt->text("prompt:error").empty());
    EXPECT_FALSE(reply.has_value());

    typeIntoCard(kPassword);
    ASSERT_TRUE(TestDriver::waitFor([&reply] { return reply.has_value(); }));
    protocol::Paths unlocked;
    protocol::Paths locked;
    EXPECT_TRUE(reply->read(unlocked, locked)) << reply->error().name;
    EXPECT_EQ(session->state(), app::State::Unlocked);
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
}

TEST_F(KeyringTest, CancellingTheCardAnswersLocked)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    preferences->setKeyring(true);
    start();
    leaveWindow();

    secrets::test::Client client(loop());
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = client.start(reply, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{});
    ASSERT_NE(waitForCard(), nullptr);
    ASSERT_TRUE(prompt->click("prompt:cancel"));
    ASSERT_TRUE(TestDriver::waitFor([&reply] { return reply.has_value(); }));
    EXPECT_EQ(reply->error().name, protocol::errors::IsLocked);
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
    EXPECT_EQ(session->state(), app::State::Locked);
}

TEST_F(KeyringTest, TheWindowInFrontIsWhereToUnlockAndTheClientIsAnswered)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    preferences->setKeyring(true);
    start();

    secrets::test::Client client(loop());
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = client.start(reply, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{});
    ASSERT_TRUE(TestDriver::waitFor([this] { return shell->keyring().server()->isAskingToUnlock(); }));
    TestDriver::waitFor([] { return false; }, std::chrono::milliseconds(100));
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
    EXPECT_FALSE(reply.has_value());
    unlockWith(kPassword);
    ASSERT_TRUE(TestDriver::waitFor([&reply] { return reply.has_value(); }));
    EXPECT_FALSE(reply->isError()) << reply->error().name;
}

TEST_F(KeyringTest, AHardwareKeyIsWaitedForInTheCard)
{
    writeProtectedDatabase();
    hardwareKeys->plug(softwareKey(true));
    preferences->setKeyring(true);
    start();
    leaveWindow();

    secrets::test::Client client(loop());
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = client.start(reply, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{});
    ASSERT_NE(waitForCard(), nullptr);
    typeIntoCard(kPassword);
    ASSERT_TRUE(TestDriver::waitFor([this] { return session->isWaitingForTouch(); }));
    prompt->layout();
    EXPECT_EQ(prompt->text("prompt:error"), "Touch your hardware key.");
    EXPECT_FALSE(reply.has_value());
    hardwareKeys->touch();
    ASSERT_TRUE(TestDriver::waitFor([&reply] { return reply.has_value(); }));
    EXPECT_FALSE(reply->isError()) << reply->error().name;
    EXPECT_EQ(session->state(), app::State::Unlocked);
}

TEST_F(KeyringTest, ThePortalNamesTheAppAndAnswersAfterTheUnlock)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    preferences->setKeyring(true);
    start();
    leaveWindow();

    secrets::test::Client portal(loop());
    ASSERT_TRUE(portal.own(protocol::PortalFrontendName));
    int ends[2];
    ASSERT_EQ(::pipe2(ends, O_CLOEXEC), 0);
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = portal.start(reply, protocol::PortalPath, protocol::PortalSecretInterface,
                                          "RetrieveSecret",
                                          dbus::ObjectPath{"/org/freedesktop/portal/desktop/request/1_9/t"},
                                          std::string("org.example.Notes"), dbus::UnixFd::adopt(ends[1]),
                                          dbus::VariantMap{});
    ASSERT_NE(waitForCard(), nullptr);
    EXPECT_EQ(prompt->text("prompt:client"), "Asked by “org.example.Notes”");
    typeIntoCard(kPassword);
    // Handed out once it is written.
    ASSERT_TRUE(TestDriver::waitFor([this] { return keyringGroup() != nullptr; }));
    EXPECT_FALSE(reply.has_value());
    saveNow();
    ASSERT_TRUE(TestDriver::waitFor([&reply] { return reply.has_value(); }));
    uint32_t response = 99;
    dbus::VariantMap results;
    ASSERT_TRUE(reply->read(response, results)) << reply->error().name;
    EXPECT_EQ(response, 0u);
    char buffer[128];
    const ssize_t count = ::read(ends[0], buffer, sizeof buffer);
    ::close(ends[0]);
    EXPECT_EQ(count, 64);
    ASSERT_NE(keyringEntry("Application key for org.example.Notes"), nullptr);
}

TEST_F(KeyringTest, QuittingWithTheCardOpenAnswersAndReleases)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    preferences->setKeyring(true);
    start();
    leaveWindow();

    secrets::test::Client client(loop());
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = client.start(reply, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                          protocol::Attributes{});
    ASSERT_NE(waitForCard(), nullptr);
    prompt.reset();
    shell->quit();
    EXPECT_FALSE(shell->unlockPrompt().isOpen());
    ASSERT_TRUE(TestDriver::waitFor([&reply] { return reply.has_value(); }));
    EXPECT_TRUE(reply->isError());
    EXPECT_EQ(owner(), "");
    ASSERT_TRUE(TestDriver::waitFor([this] { return exits == 1; }));
    // The next start is still the bus's to make.
    EXPECT_TRUE(std::filesystem::exists(activationFile()));
}

TEST_F(KeyringTest, AnotherAppIsAskedAndAlwaysAllowListsItInTheDetail)
{
    startWithKeyringItems();
    secrets::test::Client client(loop());
    const std::string session = client.openPlain();
    const std::string item = itemPath("Mail");
    ASSERT_FALSE(item.empty());

    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = client.start(reply, item, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{session});
    ASSERT_NE(waitForAccessCard(), nullptr);
    const std::string name = std::filesystem::path(self()).filename().string();
    EXPECT_EQ(prompt->text("prompt:title"), name + " wants to use “Mail”");
    EXPECT_EQ(prompt->text("prompt:note:0"), self());
    EXPECT_FALSE(prompt->shows("prompt:items"));
    EXPECT_EQ(prompt->text("prompt:alternative"), "Always Allow");
    EXPECT_EQ(prompt->text("prompt:cancel"), "Deny");
    EXPECT_EQ(prompt->text("prompt:confirm"), "Allow Once");
    EXPECT_FALSE(reply.has_value());
    ASSERT_TRUE(prompt->click("prompt:alternative"));
    ASSERT_TRUE(TestDriver::waitFor([&reply] { return reply.has_value(); }));
    EXPECT_EQ(secretOf(client, reply), "hunter2");
    const std::vector<secrets::Program> listed = secrets::accessListOf(*keyringEntry("Mail")).programs;
    ASSERT_EQ(listed.size(), 1u);
    EXPECT_EQ(listed[0], (secrets::Program{secrets::Program::Kind::Executable, self(), ""}));

    // The detail lists it, and takes it away.
    shell->activate();
    selectTitle("Mail");
    driver().layout();
    EXPECT_EQ(driver().texts("detail:app:0"), (std::vector<std::string>{name, self()}));
    ASSERT_TRUE(driver().click("detail:app:0:remove"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return secrets::accessListOf(*keyringEntry("Mail")).programs.empty(); }));
    driver().layout();
    EXPECT_FALSE(driver().shows("detail:app:0"));
    EXPECT_EQ(driver().text("detail:appsNote"), "Every app asks before it uses this item.");
    // An entry outside the group has no such section.
    selectTitle("Bank");
    driver().layout();
    EXPECT_FALSE(driver().shows("detail:appsNote"));

    // Taken away: asked again, and denied.
    leaveWindow();
    std::optional<dbus::Reply> again;
    dbus::PendingCall second = client.start(again, item, protocol::ItemInterface, "GetSecret",
                                            dbus::ObjectPath{client.openPlain()});
    ASSERT_NE(waitForAccessCard(), nullptr);
    ASSERT_TRUE(prompt->click("prompt:cancel"));
    ASSERT_TRUE(TestDriver::waitFor([&again] { return again.has_value(); }));
    EXPECT_EQ(again->error().name, protocol::errors::IsLocked);
}

TEST_F(KeyringTest, ABatchIsOneCardListingItsItems)
{
    startWithKeyringItems();
    secrets::test::Client client(loop());
    const std::string session = client.openPlain();
    std::optional<dbus::Reply> reply;
    dbus::PendingCall call = client.start(reply, protocol::ServicePath, protocol::ServiceInterface, "GetSecrets",
                                          protocol::Paths{dbus::ObjectPath{itemPath("Mail")},
                                                          dbus::ObjectPath{itemPath("Chat")}},
                                          dbus::ObjectPath{session});
    ASSERT_NE(waitForAccessCard(), nullptr);
    const std::string name = std::filesystem::path(self()).filename().string();
    EXPECT_EQ(prompt->text("prompt:title"), name + " wants to use 2 items");
    EXPECT_TRUE(prompt->shows("prompt:items"));
    const std::set<std::string> listed{prompt->text("prompt:item:0"), prompt->text("prompt:item:1")};
    EXPECT_EQ(listed, (std::set<std::string>{"Mail", "Chat"}));
    // Return is Allow Once.
    prompt->typeKey(cutefish::ui::key::Return);
    ASSERT_TRUE(TestDriver::waitFor([&reply] { return reply.has_value(); }));
    std::map<dbus::ObjectPath, protocol::Secret> secrets;
    ASSERT_TRUE(reply->read(secrets)) << reply->error().name;
    EXPECT_EQ(secrets.size(), 2u);
    EXPECT_TRUE(secrets::accessListOf(*keyringEntry("Mail")).programs.empty());
}

TEST_F(KeyringTest, AlwaysAllowIsSavedAndOutlivesLockingAndReopening)
{
    startWithKeyringItems();
    {
        secrets::test::Client client(loop());
        std::optional<dbus::Reply> reply;
        dbus::PendingCall call = client.start(reply, itemPath("Mail"), protocol::ItemInterface, "GetSecret",
                                              dbus::ObjectPath{client.openPlain()});
        ASSERT_NE(waitForAccessCard(), nullptr);
        ASSERT_TRUE(prompt->click("prompt:alternative"));
        ASSERT_TRUE(TestDriver::waitFor([&reply] { return reply.has_value(); }));
    }
    saveNow();
    const std::optional<model::Database> written = readBack();
    ASSERT_TRUE(written);
    bool found = false;
    for (const model::Group& group : written->root.groups) {
        for (const model::Entry& entry : group.entries)
            found = found || (entry.value(model::fields::Title) == "Mail" && !secrets::accessListOf(entry).programs.empty());
    }
    EXPECT_TRUE(found);
    // Its history is unchanged: an access change is no edit of the item.
    EXPECT_TRUE(keyringEntry("Mail")->history.empty());

    session->lock();
    ASSERT_TRUE(waitForState(app::State::Locked));
    shell->activate();
    unlockWith(kPassword);
    ASSERT_EQ(session->state(), app::State::Unlocked);
    leaveWindow();
    secrets::test::Client later(loop());
    const dbus::Reply reply = later.call(itemPath("Mail"), protocol::ItemInterface, "GetSecret",
                                         dbus::ObjectPath{later.openPlain()});
    protocol::Secret secret;
    ASSERT_TRUE(reply.read(secret)) << reply.error().name;
    EXPECT_EQ(later.reveal(secret), "hunter2");
    EXPECT_EQ(shell->keyringPrompter().accessPrompt(), nullptr);
}

// Locked: the unlock card first, then, through the specification's
// prompt, the access card.
TEST_F(KeyringTest, LockedTheUnlockCardComesFirstThenTheAccessCard)
{
    startWithKeyringItems();
    const std::string item = itemPath("Mail");
    session->lock();
    ASSERT_TRUE(waitForState(app::State::Locked));
    secrets::test::Client client(loop());
    std::optional<dbus::Reply> found;
    dbus::PendingCall search = client.start(found, protocol::ServicePath, protocol::ServiceInterface, "SearchItems",
                                            protocol::Attributes{{"Title", "Mail"}});
    ASSERT_NE(waitForCard(), nullptr);
    EXPECT_EQ(shell->keyringPrompter().accessPrompt(), nullptr);
    typeIntoCard(kPassword);
    ASSERT_TRUE(TestDriver::waitFor([&found] { return found.has_value(); }));
    protocol::Paths unlocked;
    protocol::Paths locked;
    ASSERT_TRUE(found->read(unlocked, locked)) << found->error().name;
    ASSERT_EQ(locked.size(), 1u);
    EXPECT_EQ(locked[0].path, item);

    const dbus::Reply unlockReply = client.call(protocol::ServicePath, protocol::ServiceInterface, "Unlock", locked);
    protocol::Paths open;
    dbus::ObjectPath promptPath;
    ASSERT_TRUE(unlockReply.read(open, promptPath)) << unlockReply.error().name;
    ASSERT_NE(promptPath.path, "/");
    EXPECT_FALSE(client.call(promptPath.path, protocol::PromptInterface, "Prompt", std::string()).isError());
    ASSERT_NE(waitForAccessCard(), nullptr);
    ASSERT_TRUE(prompt->click("prompt:confirm"));
    const dbus::Reply read = client.call(item, protocol::ItemInterface, "GetSecret", dbus::ObjectPath{client.openPlain()});
    protocol::Secret secret;
    ASSERT_TRUE(read.read(secret)) << read.error().name;
    EXPECT_EQ(client.reveal(secret), "hunter2");
}

TEST_F(KeyringTest, TheSettingsSwitchTurnsAskingOff)
{
    startWithKeyringItems();
    EXPECT_TRUE(preferences->keyringAsksBeforeAccess());
    shell->activate();
    keyringPage();
    ASSERT_TRUE(settingsDriver);
    EXPECT_TRUE(shownKeyring().askBeforeAccess);
    const std::string before = settingsDriver->text("keyring:askNote");
    ASSERT_TRUE(settingsDriver->click("keyring:ask"));
    EXPECT_FALSE(preferences->keyringAsksBeforeAccess());
    settingsDriver->layout();
    EXPECT_NE(settingsDriver->text("keyring:askNote"), before);
    leaveWindow();

    secrets::test::Client client(loop());
    const dbus::Reply reply = client.call(itemPath("Mail"), protocol::ItemInterface, "GetSecret",
                                          dbus::ObjectPath{client.openPlain()});
    protocol::Secret secret;
    ASSERT_TRUE(reply.read(secret)) << reply.error().name;
    EXPECT_EQ(client.reveal(secret), "hunter2");
    EXPECT_EQ(shell->keyringPrompter().accessPrompt(), nullptr);
}

// Started in the background: what keeps the process without a window.
struct Services2
{
    bool browsers;
    bool keyring;
    bool stays;
};

class KeyringLifetimeTest : public KeyringTest, public testing::WithParamInterface<Services2>
{
};

TEST_P(KeyringLifetimeTest, StaysWhileABackgroundServiceIsOn)
{
    const Services2 wanted = GetParam();
    if (wanted.browsers)
        keepRunningForBrowsers();
    preferences->setKeyring(wanted.keyring);
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    const size_t timers = uiTimers.size();
    startInBackground();
    EXPECT_EQ(shell->window(), nullptr);
    EXPECT_EQ(shell->keepsRunning(), wanted.stays);
    // With the keyring on, the name is there before the loop has run.
    EXPECT_EQ(owner(), wanted.keyring ? bus->uniqueName() : std::string());
    if (uiTimers.size() > timers)
        uiTimers.at(timers).fire();
    EXPECT_EQ(shell->isQuitting(), !wanted.stays);

    if (wanted.stays) {
        // A window shown and closed again leaves it running.
        shell->activate();
        shell->closeWindow();
        EXPECT_FALSE(shell->isQuitting());
        // Turning the last service off ends it.
        preferences->setBrowserIntegration(false);
        preferences->setKeyring(false);
        EXPECT_TRUE(shell->isQuitting());
    }
    ASSERT_TRUE(TestDriver::waitFor([this] { return exits == 1; }));
}

INSTANTIATE_TEST_SUITE_P(Combinations, KeyringLifetimeTest,
                         testing::Values(Services2{false, false, false}, Services2{true, false, true},
                                         Services2{false, true, true}, Services2{true, true, true}));

#ifdef PASSWORDS_TEST_SECRET_CLIENT
TEST_F(KeyringTest, TheRealClientStoresAndLooksUpThroughTheCard)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    preferences->setKeyring(true);
    start();
    leaveWindow();

    // Locked: the store waits for the card.
    Program store;
    ASSERT_TRUE(store.start({PASSWORDS_TEST_SECRET_CLIENT, "store", "--label=Test secret", "purpose", "test"},
                            "harmless value"));
    ASSERT_NE(waitForCard(), nullptr);
    typeIntoCard(kPassword);
    ASSERT_TRUE(TestDriver::waitFor([this] { return keyringEntry("Test secret") != nullptr; }, std::chrono::seconds(30)));
    saveNow();
    ASSERT_TRUE(TestDriver::waitFor([&store] { return store.finished(); }, std::chrono::seconds(30)));
    EXPECT_EQ(store.status, 0);
    const model::Entry* stored = keyringEntry("Test secret");
    ASSERT_NE(stored, nullptr);
    EXPECT_EQ(stored->value(model::fields::Password), "harmless value");

    Program lookup;
    ASSERT_TRUE(lookup.start({PASSWORDS_TEST_SECRET_CLIENT, "lookup", "purpose", "test"}));
    ASSERT_TRUE(TestDriver::waitFor([&lookup] { return lookup.finished(); }, std::chrono::seconds(30)));
    EXPECT_EQ(lookup.status, 0);
    EXPECT_EQ(lookup.text, "harmless value");

    // Locked again: the lookup asks through the card, and a dismissal is
    // no answer rather than a wrong one.
    session->lock();
    Program locked;
    ASSERT_TRUE(locked.start({PASSWORDS_TEST_SECRET_CLIENT, "lookup", "purpose", "test"}));
    ASSERT_NE(waitForCard(), nullptr);
    ASSERT_TRUE(prompt->click("prompt:cancel"));
    ASSERT_TRUE(TestDriver::waitFor([&locked] { return locked.finished(); }, std::chrono::seconds(30)));
    EXPECT_NE(locked.status, 0);
    EXPECT_TRUE(locked.text.empty());
}
#endif
