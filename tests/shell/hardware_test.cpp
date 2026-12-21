// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "shell/settingscontroller.h"
#include "shell/windowcontroller.h"
#include "ui/changepassworddialog.h"
#include "ui/hardwarekeydialog.h"
#include "ui/newdatabasedialog.h"
#include "ui/unlockview.h"
#include "vault/editing.h"
#include "vault/storage.h"

#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/text_field.h"

#include <fstream>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using cutefish::ui::TestDriver;
using Content = ui::PasswordsWindow::Content;

namespace {

constexpr uint32_t kSerial = 7654321;
const std::string kSecret = "0123456789abcdefghij";

hardware::SoftwareKeys::Key softwareKey(bool touch = false)
{
    return {kSerial, 2, kSecret, true, touch};
}

kdbx::CompositeKey keyFor(const std::string& password, const std::string& seed)
{
    kdbx::CompositeKey key;
    key.setPassword(password);
    key.setChallengeResponse(hardware::SoftwareKeys::respond(softwareKey(), seed));
    return key;
}

std::unique_ptr<TestDriver> driverFor(cutefish::ui::Window* window)
{
    if (!window)
        return nullptr;
    auto result = std::make_unique<TestDriver>(*window, [](const std::string& message) { ADD_FAILURE() << message; });
    result->setKeyboardFocus(true);
    result->setActive(true);
    result->layout();
    return result;
}

class HardwareShellTest : public ShellTest
{
protected:
    // The sample database, protected with the password and the key.
    void writeProtectedDatabase()
    {
        model::Database database = vault::createDatabase("Sample", now);
        model::Entry entry;
        entry.setValue(model::fields::Title, "Bank");
        vault::addEntry(database, database.root.uuid, entry, now);
        const kdbx::KdfParameters parameters = app::test::fastKdf();
        const kdbx::Result<kdbx::TransformedKey> key = kdbx::deriveKey(keyFor(kPassword, parameters.seed), parameters);
        ASSERT_TRUE(key);
        ASSERT_TRUE(vault::saveDatabase(databasePath, database, *key.value));
        preferences->setDatabasePath(databasePath);
    }

    bool opensWithKey(const std::string& password = kPassword)
    {
        const std::string file = app::test::contents(databasePath);
        const kdbx::Result<kdbx::KdfParameters> parameters = kdbx::readKdfParameters(file);
        return parameters && kdbx::read(file, keyFor(password, parameters.value->seed));
    }

    // A key comes or goes, and the session's settling delay passes.
    void devicesChanged()
    {
        ASSERT_TRUE(deviceWatches.notify());
        ASSERT_TRUE(deviceTimer().fire());
        driver().layout();
    }

    // Answers the hardware key dialog with its first key.
    void chooseFirstKey(ui::HardwareKeyDialog* dialog)
    {
        ASSERT_NE(dialog, nullptr);
        ASSERT_TRUE(TestDriver::waitFor([&] {
            std::unique_ptr<TestDriver> keys = driverFor(dialog->window());
            return keys && keys->shows("hardwareKey:choice");
        }));
        std::unique_ptr<TestDriver> keys = driverFor(dialog->window());
        EXPECT_TRUE(keys->click("hardwareKey:confirm"));
    }
};

} // namespace

TEST_F(HardwareShellTest, TheRememberedKeyUnlocksAndAMissingOneIsWaitedFor)
{
    writeProtectedDatabase();
    preferences->setHardwareKey(databasePath, hardware::KeySlot{kSerial, 2});
    start();
    EXPECT_EQ(window().content(), Content::Unlock);
    EXPECT_EQ(driver().text("unlock:hardwareKeyName"), "Hardware key: Key 7654321, slot 2");
    EXPECT_FALSE(driver().shows("unlock:hardwareKey"));

    unlockWith(kPassword);
    EXPECT_EQ(session->state(), app::State::Locked);
    EXPECT_EQ(driver().text("unlock:error"), "Insert your hardware key.");
    // Nothing was wrong with the password: it stays.
    EXPECT_EQ(window().unlockView().passwordField()->text(), kPassword);

    hardwareKeys->plug(softwareKey());
    devicesChanged();
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    driver().layout();
    EXPECT_EQ(window().content(), Content::Browser);
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Bank"});
}

TEST_F(HardwareShellTest, AKeyChosenAtUnlockIsRemembered)
{
    writeProtectedDatabase();
    hardwareKeys->plug(softwareKey());
    start();
    unlockWith(kPassword);
    EXPECT_EQ(session->state(), app::State::Locked);
    EXPECT_EQ(driver().text("unlock:error"), "The password or key file is not correct.");

    ASSERT_TRUE(driver().click("unlock:hardwareKey"));
    chooseFirstKey(shell->windowController()->hardwareKeyDialog());
    driver().layout();
    EXPECT_EQ(driver().text("unlock:hardwareKeyName"), "Hardware key: Key 7654321, slot 2");

    unlockWith(kPassword);
    ASSERT_TRUE(waitForState(app::State::Unlocked));
    EXPECT_EQ(preferences->hardwareKey(databasePath), (hardware::KeySlot{kSerial, 2}));
}

TEST_F(HardwareShellTest, TouchIsAskedForAndCanBeCancelled)
{
    writeProtectedDatabase();
    preferences->setHardwareKey(databasePath, hardware::KeySlot{kSerial, 2});
    hardwareKeys->plug(softwareKey(true));
    start();
    driver().focus("unlock:password");
    driver().typeText(kPassword);
    driver().typeKey(cutefish::ui::key::Return);
    ASSERT_TRUE(TestDriver::waitFor([this] { return session->isWaitingForTouch(); }));
    driver().layout();
    EXPECT_EQ(driver().text("unlock:error"), "Touch your hardware key.");
    EXPECT_TRUE(driver().shows("unlock:cancelTouch"));
    EXPECT_FALSE(driver().shows("unlock:busy"));

    ASSERT_TRUE(driver().click("unlock:cancelTouch"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return session->state() == app::State::Locked && !session->isBusy(); }));
    driver().layout();
    EXPECT_FALSE(driver().shows("unlock:cancelTouch"));
    EXPECT_EQ(window().unlockView().passwordField()->text(), kPassword);

    driver().typeKey(cutefish::ui::key::Return);
    ASSERT_TRUE(TestDriver::waitFor([this] { return session->isWaitingForTouch(); }));
    hardwareKeys->touch();
    ASSERT_TRUE(waitForState(app::State::Unlocked));
}

TEST_F(HardwareShellTest, SettingsAddsAndRemovesTheKey)
{
    writeSampleDatabase(databasePath);
    hardwareKeys->plug(softwareKey());
    startUnlocked();

    SettingsController& settings = *shell->settings();
    std::unique_ptr<TestDriver> dialog = openDatabaseSettings(ui::SettingsSection::DatabaseSecurity);
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:hardwareKey"), "None");
    ASSERT_TRUE(dialog->click("preferences:changeHardwareKey"));
    ASSERT_TRUE(giveCurrentPassword());
    chooseFirstKey(settings.hardwareKeyDialog());

    // What losing the key means comes before anything changes.
    ASSERT_NE(settings.confirmation(), nullptr);
    std::unique_ptr<TestDriver> confirm = driverFor(settings.confirmation()->window());
    ASSERT_NE(confirm, nullptr);
    EXPECT_TRUE(confirm->clickText("Protect"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return session->hardwareKey().has_value() && !session->isBusy(); }));
    saveNow();
    EXPECT_EQ(preferences->hardwareKey(databasePath), (hardware::KeySlot{kSerial, 2}));
    EXPECT_TRUE(opensWithKey());
    EXPECT_FALSE(readBack());
    dialog->layout();
    EXPECT_EQ(dialog->text("preferences:hardwareKey"), "Key 7654321, slot 2");

    ASSERT_TRUE(dialog->click("preferences:changeHardwareKey"));
    ASSERT_TRUE(giveCurrentPassword());
    ui::HardwareKeyDialog* keys = settings.hardwareKeyDialog();
    ASSERT_NE(keys, nullptr);
    std::unique_ptr<TestDriver> keyDriver = driverFor(keys->window());
    ASSERT_TRUE(keyDriver->click("hardwareKey:remove"));
    std::unique_ptr<TestDriver> remove = driverFor(settings.confirmation()->window());
    EXPECT_TRUE(remove->clickText("Remove Key"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return !session->hardwareKey() && !session->isBusy(); }));
    saveNow();
    EXPECT_FALSE(preferences->hardwareKey(databasePath));
    EXPECT_TRUE(readBack());
}

// The backups from before a change of protection still open the old way:
// deleting them is offered once the change is saved, and only once.
TEST_F(HardwareShellTest, DeletingTheOlderBackupsIsOfferedOnceAfterTheChange)
{
    writeSampleDatabase(databasePath);
    hardwareKeys->plug(softwareKey());
    startUnlocked();
    // A backup from an earlier save, and one beside the file from before a
    // backup folder was chosen.
    ASSERT_TRUE(session->setCustomData("note", "1"));
    saveNow();
    { std::ofstream(databasePath + ".bak") << "old"; }
    std::vector<std::string> before = vault::existingBackups(databasePath, session->backupDirectory());
    ASSERT_EQ(before.size(), 2u);

    SettingsController& settings = *shell->settings();
    std::unique_ptr<TestDriver> dialog = openDatabaseSettings(ui::SettingsSection::DatabaseSecurity);
    ASSERT_TRUE(dialog->click("preferences:changeHardwareKey"));
    ASSERT_TRUE(giveCurrentPassword());
    chooseFirstKey(settings.hardwareKeyDialog());
    cutefish::ui::ConfirmDialog* protect = settings.confirmation();
    ASSERT_NE(protect, nullptr);
    // Nothing is offered before the change is on disk.
    std::optional<bool> offeredEarly;
    cutefish::base::Subscription watch = session->credentialsChanged.connect(
        [&](bool) { offeredEarly = settings.confirmation() != protect; });
    EXPECT_TRUE(driverFor(protect->window())->clickText("Protect"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return session->hardwareKey().has_value() && !session->isBusy(); }));
    EXPECT_EQ(offeredEarly, std::optional<bool>(false));
    saveNow();
    ASSERT_TRUE(opensWithKey());
    ASSERT_NE(settings.confirmation(), protect);
    ASSERT_NE(settings.confirmation(), nullptr);
    std::unique_ptr<TestDriver> offer = driverFor(settings.confirmation()->window());
    ASSERT_NE(offer, nullptr);
    EXPECT_TRUE(offer->showsText("Delete the Older Backups?"));
    // The save just made kept the version from before as a backup too.
    const std::vector<std::string> older = vault::existingBackups(databasePath, session->backupDirectory());
    EXPECT_EQ(older.size(), 3u);
    EXPECT_TRUE(offer->clickText("Keep"));
    EXPECT_EQ(vault::existingBackups(databasePath, session->backupDirectory()), older);

    // Later saves offer nothing.
    cutefish::ui::ConfirmDialog* kept = settings.confirmation();
    ASSERT_TRUE(session->setCustomData("note", "2"));
    saveNow();
    EXPECT_EQ(settings.confirmation(), kept);

    // Taking the key off offers again; deleting leaves the database alone.
    ASSERT_TRUE(dialog->click("preferences:changeHardwareKey"));
    ASSERT_TRUE(giveCurrentPassword());
    std::unique_ptr<TestDriver> keyDriver = driverFor(settings.hardwareKeyDialog()->window());
    ASSERT_TRUE(keyDriver->click("hardwareKey:remove"));
    EXPECT_TRUE(driverFor(settings.confirmation()->window())->clickText("Remove Key"));
    ASSERT_TRUE(TestDriver::waitFor([this] { return !session->hardwareKey() && !session->isBusy(); }));
    saveNow();
    std::unique_ptr<TestDriver> again = driverFor(settings.confirmation()->window());
    ASSERT_NE(again, nullptr);
    EXPECT_TRUE(again->clickText("Delete Backups"));
    EXPECT_TRUE(vault::existingBackups(databasePath, session->backupDirectory()).empty());
    EXPECT_TRUE(readBack());
}

TEST_F(HardwareShellTest, ANewDatabaseCanBeProtectedWithAKey)
{
    hardwareKeys->plug(softwareKey());
    start();
    files.answers.push_back(scratch.file("Mine"));
    driver().click("welcome:create");
    ui::NewDatabaseDialog* dialog = shell->windowController()->newDatabaseDialog();
    ASSERT_NE(dialog, nullptr);
    std::unique_ptr<TestDriver> sheet = driverFor(dialog->window());
    sheet->focus("newDatabase:password");
    sheet->typeText("a much longer passphrase");
    sheet->focus("newDatabase:confirm");
    sheet->typeText("a much longer passphrase");
    ASSERT_TRUE(sheet->click("newDatabase:useHardwareKey"));
    ASSERT_TRUE(TestDriver::waitFor([&] {
        sheet->layout();
        return sheet->shows("newDatabase:hardwareKey");
    }));
    EXPECT_TRUE(sheet->shows("newDatabase:hardwareKeyNote"));
    ASSERT_TRUE(sheet->click("newDatabase:create"));
    sheet.reset();

    ASSERT_TRUE(waitForState(app::State::Unlocked));
    databasePath = scratch.file("Mine.kdbx");
    EXPECT_EQ(session->hardwareKey(), (hardware::KeySlot{kSerial, 2}));
    EXPECT_EQ(preferences->hardwareKey(databasePath), (hardware::KeySlot{kSerial, 2}));
    EXPECT_TRUE(opensWithKey("a much longer passphrase"));
}

// A new password keeps the key: the key must answer for the change, and
// without it the password from before stays.
TEST_F(HardwareShellTest, ANewPasswordKeepsTheKey)
{
    writeProtectedDatabase();
    preferences->setHardwareKey(databasePath, hardware::KeySlot{kSerial, 2});
    hardwareKeys->plug(softwareKey());
    start();
    unlockWith(kPassword);
    ASSERT_EQ(session->state(), app::State::Unlocked);
    hardwareKeys->unplug(kSerial);
    devicesChanged();

    SettingsController& settings = *shell->settings();
    std::unique_ptr<TestDriver> dialog = openDatabaseSettings(ui::SettingsSection::DatabaseSecurity);
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:hardwareKey"), "Key 7654321, slot 2");
    ASSERT_TRUE(dialog->click("preferences:changePassword"));
    ui::ChangePasswordDialog* change = settings.changePasswordDialog();
    ASSERT_NE(change, nullptr);
    std::unique_ptr<TestDriver> form = driverFor(change->window());
    const auto submit = [&form] {
        form->focus("changePassword:current");
        form->typeKey(cutefish::ui::key::letter('a'), cutefish::ui::ControlModifier);
        form->typeText(kPassword);
        form->focus("changePassword:password");
        form->typeKey(cutefish::ui::key::letter('a'), cutefish::ui::ControlModifier);
        form->typeText("a new password");
        form->focus("changePassword:confirm");
        form->typeKey(cutefish::ui::key::letter('a'), cutefish::ui::ControlModifier);
        form->typeText("a new password");
        EXPECT_TRUE(form->click("changePassword:change"));
    };
    submit();
    ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isChangingKey() && !session->isBusy(); }));
    form->layout();
    EXPECT_TRUE(change->isOpen());
    EXPECT_EQ(form->text("changePassword:problem"), "Insert your hardware key.");
    EXPECT_TRUE(opensWithKey(kPassword));
    EXPECT_TRUE(session->checkPassword(kPassword));

    hardwareKeys->plug(softwareKey());
    devicesChanged();
    submit();
    ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isChangingKey() && !session->isBusy(); }));
    EXPECT_FALSE(change->isOpen());
    EXPECT_TRUE(opensWithKey("a new password"));
    EXPECT_FALSE(opensWithKey(kPassword));
    EXPECT_EQ(session->hardwareKey(), (hardware::KeySlot{kSerial, 2}));
}
