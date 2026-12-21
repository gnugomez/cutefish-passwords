// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include "browser/client.h"
#include "kdbx/kdbx.h"
#include "shell/settingscontroller.h"
#include "ui/changepassworddialog.h"
#include "ui/currentpassworddialog.h"
#include "ui/settingswindow.h"
#include "ui/unlockview.h"

#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/text_field.h"

#include <filesystem>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
using cutefish::ui::TestDriver;
namespace key = cutefish::ui::key;

namespace {

constexpr const char* kNewPassword = "a new password";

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

class DatabaseSettingsTest : public ShellTest
{
protected:
    // Locks, then types the password into an empty unlock form.
    bool unlocksWith(const std::string& password)
    {
        session->lock();
        EXPECT_TRUE(TestDriver::waitFor([this] { return !session->isBusy(); }, std::chrono::seconds(20)));
        driver().layout();
        window().unlockView().passwordField()->setText({});
        unlockWith(password);
        return session->state() == app::State::Unlocked;
    }

    // The file opens with the password and the key file, as another
    // program would open it.
    bool opensWith(const std::string& password, const std::string& keyFile)
    {
        kdbx::CompositeKey key;
        key.setPassword(password);
        if (!key.setKeyFile(app::test::contents(keyFile)))
            return false;
        return bool(kdbx::read(app::test::contents(databasePath), key));
    }

    // Waits for the change to be saved, then keeps the backups from before
    // when deleting them is offered.
    void waitForTheChange()
    {
        ASSERT_TRUE(TestDriver::waitFor([this] { return !session->isChangingKey() && !session->isBusy(); },
                                        std::chrono::seconds(20)));
        cutefish::ui::ConfirmDialog* offer = shell->settings()->confirmation();
        if (!offer || !offer->window())
            return;
        std::unique_ptr<TestDriver> alert = driverFor(offer->window());
        const auto offered = [&alert] {
            alert->layout();
            return alert->showsText("Delete the Older Backup?") || alert->showsText("Delete the Older Backups?");
        };
        if (!TestDriver::waitFor(offered, std::chrono::milliseconds(500)))
            return;
        EXPECT_TRUE(alert->clickText("Keep"));
        // The alert goes once the click is over.
        cutefish::ui::Window* window = shell->settings()->databaseSettingsWindow().window();
        ASSERT_NE(window, nullptr);
        std::unique_ptr<TestDriver> settings = driverFor(window);
        EXPECT_TRUE(TestDriver::waitFor([&settings] { return settings->dialog() == nullptr; }));
    }

    // Clicks the confirmation's button.
    void confirm(const std::string& button)
    {
        ASSERT_NE(shell->settings()->confirmation(), nullptr);
        std::unique_ptr<TestDriver> alert = driverFor(shell->settings()->confirmation()->window());
        ASSERT_NE(alert, nullptr);
        EXPECT_TRUE(alert->clickText(button));
    }
};

} // namespace

TEST_F(DatabaseSettingsTest, OfferedOnlyWhileUnlockedAndClosedOnLock)
{
    writeSampleDatabase(databasePath);
    preferences->setDatabasePath(databasePath);
    start();
    SettingsController& settings = *shell->settings();
    // Locked: the window does not open, and Settings says why.
    EXPECT_EQ(openDatabaseSettings(ui::SettingsSection::DatabaseGeneral), nullptr);
    driver().typeKey(',', cutefish::ui::ControlModifier | cutefish::ui::ShiftModifier);
    EXPECT_FALSE(settings.databaseSettingsWindow().isOpen());
    std::unique_ptr<TestDriver> app = openSettings(ui::SettingsSection::General);
    ASSERT_NE(app, nullptr);
    EXPECT_FALSE(app->find("preferences:databaseSettings")->isEnabled());
    EXPECT_EQ(app->text("preferences:databaseSettingsDetail"),
              "Unlock the database to change its name, password and key file.");

    unlockWith(kPassword);
    ASSERT_EQ(session->state(), app::State::Unlocked);
    app->layout();
    ASSERT_TRUE(app->click("preferences:databaseSettings"));
    ASSERT_TRUE(settings.databaseSettingsWindow().isOpen());
    EXPECT_EQ(settings.databaseSettingsWindow().title(), "Sample — Database Settings");
    std::unique_ptr<TestDriver> database = driverFor(settings.databaseSettingsWindow().window());
    EXPECT_EQ(database->text("settings:caption"), "Sample");
    EXPECT_EQ(database->text("preferences:file"), databasePath);
    EXPECT_EQ(database->text("preferences:cipher"), "ChaCha20");
    EXPECT_EQ(database->text("preferences:format"), "KDBX 4.1");
    ASSERT_TRUE(database->click("settings:section:database-security"));
    EXPECT_EQ(preferences->databaseSettingsSection(), "database-security");
    database.reset();

    // Locking closes it and its dialogs; Settings stays.
    ASSERT_TRUE(openDatabaseSettings(ui::SettingsSection::DatabaseSecurity)->click("preferences:changePassword"));
    ASSERT_NE(settings.changePasswordDialog(), nullptr);
    session->lock();
    EXPECT_FALSE(settings.databaseSettingsWindow().isOpen());
    EXPECT_EQ(settings.changePasswordDialog(), nullptr);
    EXPECT_TRUE(settings.settingsWindow().isOpen());

    // It opens again at the section it showed.
    unlocksWith(kPassword);
    driver().typeKey(',', cutefish::ui::ControlModifier | cutefish::ui::ShiftModifier);
    ASSERT_TRUE(settings.databaseSettingsWindow().isOpen());
    EXPECT_EQ(settings.databaseSettingsWindow().section(), ui::SettingsSection::DatabaseSecurity);
}

TEST_F(DatabaseSettingsTest, TheNameIsSavedInTheFile)
{
    startUnlocked();
    std::unique_ptr<TestDriver> dialog = openDatabaseSettings(ui::SettingsSection::DatabaseGeneral);
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:databaseNameField"), "Sample");
    ASSERT_TRUE(dialog->focus("preferences:databaseNameField"));
    dialog->typeKey(key::letter('a'), cutefish::ui::ControlModifier);
    dialog->typeText("Family");
    dialog->typeKey(key::Return);
    EXPECT_EQ(session->database().meta.databaseName, "Family");
    saveNow();
    ASSERT_TRUE(readBack());
    EXPECT_EQ(readBack()->meta.databaseName, "Family");
    dialog->layout();
    EXPECT_EQ(shell->settings()->databaseSettingsWindow().title(), "Family — Database Settings");

    ASSERT_TRUE(unlocksWith(kPassword));
    dialog = openDatabaseSettings(ui::SettingsSection::DatabaseGeneral);
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:databaseNameField"), "Family");
}

TEST_F(DatabaseSettingsTest, ThePasswordChangesOnceTheCurrentOneIsKnown)
{
    startUnlocked();
    SettingsController& settings = *shell->settings();
    std::unique_ptr<TestDriver> dialog = openDatabaseSettings(ui::SettingsSection::DatabaseSecurity);
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:password"), "In use");
    ASSERT_TRUE(dialog->click("preferences:changePassword"));
    ui::ChangePasswordDialog* change = settings.changePasswordDialog();
    ASSERT_NE(change, nullptr);
    std::unique_ptr<TestDriver> form = driverFor(change->window());
    ASSERT_NE(form, nullptr);

    // A wrong current password changes nothing.
    form->typeText("not it");
    form->typeKey(key::Return);
    form->typeText(kNewPassword);
    form->typeKey(key::Return);
    form->typeText(kNewPassword);
    form->typeKey(key::Return);
    form->layout();
    EXPECT_EQ(form->text("changePassword:problem"), "This is not the password the database opens with now.");
    EXPECT_TRUE(form->hasFocus("changePassword:current"));
    EXPECT_FALSE(session->isChangingKey());
    EXPECT_TRUE(readBack(kPassword));

    form->typeText(kPassword);
    ASSERT_TRUE(form->click("changePassword:change"));
    waitForTheChange();
    EXPECT_FALSE(change->isOpen());
    EXPECT_TRUE(readBack(kNewPassword));
    EXPECT_FALSE(readBack(kPassword));
    EXPECT_TRUE(session->checkPassword(kNewPassword));

    EXPECT_FALSE(unlocksWith(kPassword));
    EXPECT_TRUE(unlocksWith(kNewPassword));
}

TEST_F(DatabaseSettingsTest, AKeyFileIsCreatedAddedAndTakenOff)
{
    startUnlocked();
    std::unique_ptr<TestDriver> dialog = openDatabaseSettings(ui::SettingsSection::DatabaseSecurity);
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(dialog->text("preferences:keyFile"), "None");

    // A new key file, written where asked; cancelling takes it away again.
    const std::string keyFile = scratch.file("database.keyx");
    files.answers.push_back(keyFile);
    ASSERT_TRUE(dialog->click("preferences:changeKeyFile"));
    ASSERT_TRUE(dialog->choosePopupItem("Create a New Key File…"));
    ASSERT_TRUE(giveCurrentPassword());
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::CreateKeyFile);
    EXPECT_EQ(files.requests.back().suggestedName, std::filesystem::path(databasePath).stem().string() + ".keyx");
    ASSERT_TRUE(std::filesystem::exists(keyFile));
    EXPECT_EQ(std::filesystem::status(keyFile).permissions() & std::filesystem::perms::all,
              std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    confirm("Cancel");
    EXPECT_FALSE(std::filesystem::exists(keyFile));
    EXPECT_FALSE(session->hasKeyFile());

    files.answers.push_back(keyFile);
    ASSERT_TRUE(dialog->click("preferences:changeKeyFile"));
    ASSERT_TRUE(dialog->choosePopupItem("Create a New Key File…"));
    ASSERT_TRUE(giveCurrentPassword());
    confirm("Use Key File");
    waitForTheChange();
    EXPECT_TRUE(session->hasKeyFile());
    EXPECT_EQ(preferences->keyFilePath(databasePath), keyFile);
    EXPECT_FALSE(readBack(kPassword));
    EXPECT_TRUE(opensWith(kPassword, keyFile));
    dialog->layout();
    EXPECT_EQ(dialog->text("preferences:keyFile"), keyFile);

    // A file that is there already is never written over.
    const std::string before = app::test::contents(keyFile);
    cutefish::ui::ConfirmDialog* asked = shell->settings()->confirmation();
    files.answers.push_back(keyFile);
    ASSERT_TRUE(dialog->click("preferences:changeKeyFile"));
    ASSERT_TRUE(dialog->choosePopupItem("Create a New Key File…"));
    ASSERT_TRUE(giveCurrentPassword());
    EXPECT_EQ(app::test::contents(keyFile), before);
    EXPECT_EQ(shell->settings()->confirmation(), asked);

    // The unlock form takes the remembered key file.
    ASSERT_TRUE(unlocksWith(kPassword));

    dialog = openDatabaseSettings(ui::SettingsSection::DatabaseSecurity);
    ASSERT_TRUE(dialog->click("preferences:changeKeyFile"));
    ASSERT_TRUE(dialog->choosePopupItem("Remove the Key File…"));
    ASSERT_TRUE(giveCurrentPassword());
    confirm("Remove Key File");
    waitForTheChange();
    EXPECT_FALSE(session->hasKeyFile());
    EXPECT_EQ(preferences->keyFilePath(databasePath), "");
    EXPECT_TRUE(readBack(kPassword));
    EXPECT_TRUE(unlocksWith(kPassword));
}

TEST_F(DatabaseSettingsTest, AnExistingKeyFileCanBeChosen)
{
    startUnlocked();
    const std::string keyFile = scratch.file("chosen.key");
    app::test::writeRaw(keyFile, kdbx::createKeyFile());
    std::unique_ptr<TestDriver> dialog = openDatabaseSettings(ui::SettingsSection::DatabaseSecurity);
    files.answers.push_back(keyFile);
    ASSERT_TRUE(dialog->click("preferences:changeKeyFile"));
    ASSERT_TRUE(dialog->choosePopupItem("Choose a Key File…"));
    ASSERT_TRUE(giveCurrentPassword());
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::KeyFile);
    confirm("Use Key File");
    waitForTheChange();
    EXPECT_TRUE(opensWith(kPassword, keyFile));
    EXPECT_EQ(preferences->keyFilePath(databasePath), keyFile);

    // With the key file, the password may go.
    dialog->layout();
    EXPECT_TRUE(dialog->find("preferences:changePassword")->isEnabled());
    EXPECT_EQ(dialog->dialog(), nullptr);
    ASSERT_TRUE(dialog->click("preferences:changePassword"));
    ASSERT_NE(shell->settings()->changePasswordDialog(), nullptr);
    std::unique_ptr<TestDriver> form = driverFor(shell->settings()->changePasswordDialog()->window());
    form->typeText(kPassword);
    ASSERT_TRUE(form->click("changePassword:change"));
    waitForTheChange();
    EXPECT_FALSE(session->hasPassword());
    kdbx::CompositeKey alone;
    ASSERT_TRUE(alone.setKeyFile(app::test::contents(keyFile)));
    EXPECT_TRUE(kdbx::read(app::test::contents(databasePath), alone));
    EXPECT_TRUE(unlocksWith(""));
}

// Every change of what protects the database asks for the password it
// opens with now before anything else: a cancel or a wrong password leaves
// it as it was, and no file chooser is shown.
TEST_F(DatabaseSettingsTest, EveryKeyChangeAsksForTheCurrentPasswordFirst)
{
    startUnlocked();
    SettingsController& settings = *shell->settings();
    std::unique_ptr<TestDriver> dialog = openDatabaseSettings(ui::SettingsSection::DatabaseSecurity);
    ASSERT_NE(dialog, nullptr);
    const std::string before = app::test::contents(databasePath);
    const auto cancelAsked = [&](const std::string& title) {
        ui::CurrentPasswordDialog* asked = settings.currentPasswordDialog();
        ASSERT_NE(asked, nullptr);
        std::unique_ptr<TestDriver> form = driverFor(asked->window());
        ASSERT_NE(form, nullptr);
        EXPECT_TRUE(form->showsText(title));
        EXPECT_FALSE(form->find("currentPassword:confirm")->isEnabled());
        EXPECT_TRUE(form->click("currentPassword:cancel"));
        EXPECT_EQ(settings.currentPasswordDialog(), nullptr);
        // The dialog goes once the event loop runs.
        EXPECT_TRUE(TestDriver::waitFor([&dialog] { return dialog->dialog() == nullptr; }));
    };

    ASSERT_TRUE(dialog->click("preferences:changeKeyFile"));
    ASSERT_TRUE(dialog->choosePopupItem("Choose a Key File…"));
    cancelAsked("Add a Key File");
    ASSERT_TRUE(dialog->click("preferences:changeKeyFile"));
    ASSERT_TRUE(dialog->choosePopupItem("Create a New Key File…"));
    cancelAsked("Add a Key File");
    ASSERT_TRUE(dialog->click("preferences:changeHardwareKey"));
    cancelAsked("Add a Hardware Key");
    EXPECT_EQ(settings.hardwareKeyDialog(), nullptr);
    ASSERT_TRUE(dialog->click("preferences:strengthenKdf"));
    cancelAsked("Strengthen Key Derivation");
    EXPECT_TRUE(files.requests.empty());
    EXPECT_EQ(settings.confirmation(), nullptr);

    // A wrong password is said in the dialog, which stays open; Escape
    // then closes it.
    ASSERT_TRUE(dialog->click("preferences:strengthenKdf"));
    ui::CurrentPasswordDialog* asked = settings.currentPasswordDialog();
    ASSERT_NE(asked, nullptr);
    std::unique_ptr<TestDriver> form = driverFor(asked->window());
    form->typeText("not it");
    form->typeKey(key::Return);
    form->layout();
    EXPECT_EQ(form->text("currentPassword:problem"), "This is not the password the database opens with now.");
    EXPECT_TRUE(form->hasFocus("currentPassword:password"));
    EXPECT_EQ(settings.currentPasswordDialog(), asked);
    EXPECT_FALSE(session->isChangingKey());
    form->typeText("still not");
    form->layout();
    EXPECT_FALSE(form->shows("currentPassword:problem"));
    form->typeKey(key::Escape);
    EXPECT_EQ(settings.currentPasswordDialog(), nullptr);
    EXPECT_TRUE(TestDriver::waitFor([&dialog] { return dialog->dialog() == nullptr; }));
    EXPECT_FALSE(session->isChangingKey());
    EXPECT_EQ(app::test::contents(databasePath), before);

    // The right one strengthens.
    const std::string seed = session->kdfParameters()->seed;
    ASSERT_TRUE(dialog->click("preferences:strengthenKdf"));
    ASSERT_TRUE(giveCurrentPassword());
    EXPECT_EQ(settings.currentPasswordDialog(), nullptr);
    waitForTheChange();
    EXPECT_NE(session->kdfParameters()->seed, seed);
    EXPECT_TRUE(readBack(kPassword));
}

TEST_F(DatabaseSettingsTest, APairingIsRemoved)
{
    startUnlocked();
    ASSERT_TRUE(session->setCustomData(browser::associationKey("Laptop"), "key"));
    std::unique_ptr<TestDriver> dialog = openDatabaseSettings(ui::SettingsSection::DatabasePairings);
    ASSERT_NE(dialog, nullptr);
    EXPECT_EQ(shell->settings()->databaseSettingsWindow().section(), ui::SettingsSection::DatabasePairings);
    ASSERT_TRUE(dialog->click("preferences:pairing:Laptop"));
    confirm("Remove");
    EXPECT_TRUE(browser::associationNames(session->database()).empty());
    dialog->layout();
    EXPECT_TRUE(dialog->shows("preferences:noPairings"));
}
