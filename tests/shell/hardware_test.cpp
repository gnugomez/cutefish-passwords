// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "shell/settingscontroller.h"
#include "shell/windowcontroller.h"
#include "ui/hardwarekeydialog.h"
#include "ui/newdatabasedialog.h"
#include "ui/preferencesdialog.h"
#include "ui/unlockview.h"
#include "vault/editing.h"
#include "vault/storage.h"

#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/text_field.h"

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
    settings.open();
    std::unique_ptr<TestDriver> dialog = driverFor(settings.dialog().window());
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:hardwareKey"), "None");
    ASSERT_TRUE(dialog->click("preferences:changeHardwareKey"));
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
