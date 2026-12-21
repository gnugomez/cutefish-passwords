// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// Renders the fully wired application headless, from a real database in a
// scratch folder of its own, each state as a PNG beside its layout dump:
//   passwords-shell-capture DIR [SCALE [dark]]
// Nothing of the user's is read or written: the preferences, the database
// and the window's size live in the scratch folder or nowhere.
#include "sample.h"
#include "support.h"
#include "quick_unlock_fakes.h"

#include "app/clipboard_guard.h"
#include "app/copies.h"
#include "app/preferences.h"
#include "browser/entry_fields.h"
#include "browser/manifest.h"
#include "shell/browserprompter.h"
#include "shell/keyringprompter.h"
#include "shell/unlockprompt.h"
#include "shell/services.h"
#include "shell/importcontroller.h"
#include "shell/settingscontroller.h"
#include "shell/shell.h"
#include "shell/texts.h"
#include "shell/windowcontroller.h"
#include "ui/browserprompt.h"
#include "ui/changepassworddialog.h"
#include "ui/currentpassworddialog.h"
#include "ui/hardwarekeydialog.h"
#include "ui/importdialog.h"
#include "ui/newdatabasedialog.h"
#include "ui/unlockview.h"
#include "ui/entrydetail.h"
#include "ui/entrydetaildata.h"
#include "ui/entrylist.h"
#include "ui/passwordswindow.h"
#include "ui/keyringview.h"
#include "ui/settingswindow.h"

#include "ui/application.h"
#include "ui/dialog_window.h"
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
    namespace passkey = browser::passkey_fields;
    shell::test::EntryExtras mailExtras;
    mailExtras.fields = {{"Email", "sam@example.org"},
                         {"URL-2", "https://webmail.example.net"},
                         {"URL-3", "https://mail.example.com/app"}};
    shell::test::EntryExtras passkeyExtras;
    passkeyExtras.fields = {{std::string(passkey::UserName), "sam"},
                            {std::string(passkey::CredentialId), "Y3JlZGVudGlhbA"},
                            {std::string(passkey::PrivateKeyPem), "not a key"},
                            {std::string(passkey::RelyingParty), "forum.example.org"},
                            {std::string(passkey::UserHandle), "dXNlcg"}};
    if (!shell::test::writeDatabase(path, password, now,
                                    {
                                        {"", {{"Chat", "sam", "chat secret", "chat.example.org", {}, {}},
                                              {"Forum", "", "", "https://forum.example.org", {}, {"Passkey"}}}},
                                        {"Work", {{"Mail", "sam", "mail secret", "https://mail.example.org/login", {},
                                                   {"work", "Favorite"}}}},
                                        {"Home",
                                         {{"Bank", "", "bank secret", "",
                                           "otpauth://totp/Bank:sam?secret=JBSWY3DPEHPK3PXP&issuer=Bank", {"money"}}}},
                                    },
                                    {{"Mail", mailExtras}, {"Forum", passkeyExtras}}))
        return 1;
    // A home with two browsers, one of them answered by another program.
    const std::string config = scratch.file("home/.config");
    std::filesystem::create_directories(config + "/vivaldi");
    std::filesystem::create_directories(config + "/chromium/NativeMessagingHosts");
    std::ofstream(config + "/chromium/NativeMessagingHosts/" + browser::manifestFileName())
        << R"({"name":"x","path":"/usr/bin/another-program","type":"stdio"})";
    std::filesystem::create_directories(scratch.file("run"));
    std::filesystem::permissions(scratch.file("run"), std::filesystem::perms::owner_all);


    cutefish::base::ThreadPool pool(1);
    FakeTimers sessionTimers;
    FakeTimers clipboardTimers;
    FakeTimers uiTimers;
    FakeWatches watches;
    FakeClipboard clipboard;
    app::ClipboardGuard guard(clipboard, clipboardTimers.factory());
    app::Preferences preferences(scratch.file("passwords.conf"));
    preferences.setBrowserIntegration(true);
    app::SessionEnvironment environment;
    environment.pool = &pool;
    environment.clock = [&now] { return now; };
    environment.timers = sessionTimers.factory();
    environment.watches = watches.factory();
    environment.newKdfParameters = &fastKdf;
    environment.backupDirectory = scratch.file("backups");
    auto hardwareKeys = std::make_shared<hardware::SoftwareKeys>();
    hardwareKeys->plug({12345678, 2, "0123456789abcdefghij", true, true});
    FakeDirectoryWatches deviceWatches;
    environment.hardwareKeys = hardwareKeys;
    environment.deviceWatches = deviceWatches.factory();
    // Unlocking with the system's password, for the cards that offer it.
    auto keptKeys = std::make_shared<app::test::FakeKeptKeyStore>();
    auto authorizer = std::make_shared<app::test::FakeAuthorizer>();
    environment.keptKeys = keptKeys;
    environment.authorizer = authorizer;
    int result = 0;
    {
        app::Session session(std::move(environment));
        NoFiles files;
        NoBrowser urls;
        shell::Services services{session, preferences, guard, files, urls, [&now] { return now; }, uiTimers.factory()};
        shell::ShellOptions options;
        options.iconSource = "cutefish-passwords";
        options.backupDirectory = scratch.file("backups");
        options.browser.available = true;
        options.browser.socketPath = scratch.file("run/browser.socket");
        options.browser.home = scratch.file("home");
        options.browser.hostPath = "/usr/lib/cutefish-passwords-browser-host";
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
            dialog->click("newDatabase:useHardwareKey");
            TestDriver::waitFor([&dialog] {
                dialog->layout();
                return dialog->shows("newDatabase:hardwareKey");
            });
            // Once the switch has moved over.
            for (int frame = 0; frame < 20; ++frame) {
                TestDriver::waitFor([] { return false; }, std::chrono::milliseconds(16));
                cutefish::ui::TestInput::presentFrame(*sheet);
            }
            saver.save(*sheet, "new-database-hardware-key");
            dialog->click("newDatabase:cancel");
            TestDriver::waitFor([&driver] { return driver->dialog() == nullptr; });
        }

        preferences.setDatabasePath(path);
        driver->layout();
        saver.save(window.window(), "unlock");
        window.unlockView().showMoreOptions();
        driver->layout();
        saver.save(window.window(), "unlock-options");
        window.unlockView().reset();
        driver->focus("unlock:password");
        driver->typeText("wrong");
        driver->typeKey(cutefish::ui::key::Return);
        TestDriver::waitFor([&session] { return session.state() == app::State::Locked && !session.isBusy(); },
                            std::chrono::seconds(20));
        saver.save(window.window(), "unlock-error");

        // The hardware key's states, as the controller sets them.
        {
            ui::UnlockView& unlock = window.unlockView();
            driver->click("unlock:hardwareKey");
            if (ui::HardwareKeyDialog* keys = shell.windowController()->hardwareKeyDialog(); keys && keys->window()) {
                keys->window()->setScale(scale);
                std::unique_ptr<TestDriver> keyDriver = driverFor(*keys->window());
                TestDriver::waitFor([&keyDriver] {
                    keyDriver->layout();
                    return keyDriver->shows("hardwareKey:choice");
                });
                saver.save(*keys->window(), "hardware-key-choose");
                keys->close();
            }
            const hardware::KeySlot key{12345678, 2};
            unlock.setHardwareKey(key, shell::hardwareKeyName(key));
            driver->focus("unlock:password");
            driver->typeText("secret");
            unlock.showNotice(shell::unlockErrorText(app::UnlockError::HardwareKeyMissing, true),
                              shell::unlockErrorHint(app::UnlockError::HardwareKeyMissing, true));
            driver->layout();
            saver.save(window.window(), "unlock-hardware-missing");
            unlock.setBusy(true);
            unlock.setWaitingForTouch(true);
            driver->layout();
            saver.save(window.window(), "unlock-hardware-touch");
            unlock.setBusy(false);
            unlock.showError(shell::unlockErrorText(app::UnlockError::WrongKey, true),
                             shell::unlockErrorHint(app::UnlockError::WrongKey, true));
            driver->layout();
            saver.save(window.window(), "unlock-hardware-wrong");
            unlock.reset();
            unlock.setHardwareKey(std::nullopt);

            // The system's password offered in the form's place, and while
            // the system asks.
            unlock.setQuickUnlock(true);
            driver->layout();
            saver.save(window.window(), "unlock-quick");
            unlock.setAuthorizing(true);
            driver->layout();
            saver.save(window.window(), "unlock-quick-asking");
            unlock.setAuthorizing(false);
            unlock.setQuickUnlock(false);
        }
        driver->focus("unlock:password");
        driver->typeText(password);
        driver->typeKey(cutefish::ui::key::Return);
        if (!TestDriver::waitFor([&session] { return session.state() == app::State::Unlocked; },
                                 std::chrono::seconds(20))) {
            report("the database did not unlock");
            result = 1;
        }

        driver->layout();
        saver.save(window.window(), "browser-nothing-selected");
        for (const ui::EntryRow& row : window.entryList().rows()) {
            if (row.title == "Bank")
                window.entryList().selectByUser(row.uuid);
        }
        driver->layout();
        saver.save(window.window(), "browser");
        preferences.setCompactList(true);
        driver->layout();
        saver.save(window.window(), "browser-compact");
        preferences.setCompactList(false);
        driver->layout();
        const auto select = [&window, &driver](const std::string& title) {
            for (const ui::EntryRow& row : window.entryList().rows()) {
                if (row.title == title)
                    window.entryList().selectByUser(row.uuid);
            }
            driver->layout();
        };
        select("Mail");
        saver.save(window.window(), "favourite-email-websites");
        select("Forum");
        saver.save(window.window(), "passkey");
        // An item of the keyring and the apps that use it without asking.
        select("Chat");
        if (std::optional<ui::EntryDetailData> chat = window.entryDetail().entry()) {
            chat->appsWithAccess = std::vector<ui::EntryDetailData::AppAccess>{
                {"a", "mail-reader", "/usr/bin/mail-reader"},
                {"b", "sync.py", "/home/sam/bin/sync.py", true},
                {"c", "org.example.Notes", "", true}};
            window.entryDetail().setEntry(*chat);
            driver->layout();
            saver.save(window.window(), "detail-apps");
        }
        select("Bank");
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
        ui::SettingsWindow& settingsWindow = shell.settings()->settingsWindow();
        if (cutefish::ui::Window* dialog = settingsWindow.window()) {
            dialog->setScale(scale);
            const auto section = [&](ui::SettingsSection shown, const std::string& state) {
                settingsWindow.setSection(shown);
                driverFor(*dialog)->layout();
                saver.save(*dialog, state);
            };
            section(ui::SettingsSection::General, "settings");
            // The Locking card, scrolled to, with the system's password off,
            // on, and not available.
            {
                const ui::PreferencesData shown = settingsWindow.data();
                const auto locking = [&](const ui::PreferencesData& data, const std::string& state) {
                    settingsWindow.setData(data);
                    settingsWindow.setSection(ui::SettingsSection::General);
                    std::unique_ptr<TestDriver> page = driverFor(*dialog);
                    const double end = page->frame("page:general").bottom() - 24;
                    const double bottom = page->frame("preferences:quickUnlockAfterRow").bottom();
                    if (bottom > end) {
                        cutefish::ui::ScrollEvent event;
                        event.deltaY = bottom - end;
                        event.precise = true;
                        page->scroll("page:general", event);
                        event.deltaY = 0;
                        event.stop = true;
                        page->scroll("page:general", event);
                    }
                    page->layout();
                    saver.save(*dialog, state);
                };
                ui::PreferencesData data = shown;
                data.quickUnlock = false;
                data.quickUnlockProblem = ui::QuickUnlockProblem::None;
                locking(data, "settings-quick-unlock-off");
                data.quickUnlock = true;
                data.quickUnlockMinutes = 240;
                locking(data, "settings-quick-unlock");
                data.quickUnlockProblem = ui::QuickUnlockProblem::NoAuthorization;
                locking(data, "settings-quick-unlock-unavailable");
                data.quickUnlockProblem = ui::QuickUnlockProblem::NoKeyring;
                locking(data, "settings-quick-unlock-no-keyring");
                // The system's rules would ask nobody.
                data.quickUnlockProblem = ui::QuickUnlockProblem::AsksNobody;
                locking(data, "settings-quick-unlock-asks-nobody");
                settingsWindow.setData(shown);
            }
            // The Appearance card, scrolled to, with the compact list on.
            {
                preferences.setCompactList(true);
                settingsWindow.setSection(ui::SettingsSection::General);
                std::unique_ptr<TestDriver> page = driverFor(*dialog);
                const double end = page->frame("page:general").bottom() - 24;
                const double bottom = page->frame("preferences:compactListRow").bottom();
                if (bottom > end) {
                    cutefish::ui::ScrollEvent event;
                    event.deltaY = bottom - end;
                    event.precise = true;
                    page->scroll("page:general", event);
                    event.deltaY = 0;
                    event.stop = true;
                    page->scroll("page:general", event);
                }
                page->layout();
                saver.save(*dialog, "settings-appearance");
                preferences.setCompactList(false);
            }
            section(ui::SettingsSection::Files, "settings-files-default");
            // The Files section with direct writes and the backups in a
            // folder beside the database.
            preferences.setWriteInPlace(true);
            preferences.setBackupDirectory(scratch.file("Backups"));
            section(ui::SettingsSection::Files, "settings-files");
            preferences.setWriteInPlace(false);
            preferences.setBackupDirectory({});
            preferences.setBackupsEnabled(false);
            section(ui::SettingsSection::Files, "settings-files-no-backups");
            preferences.setBackupsEnabled(true);
            // Browsers, as the data would show them: one connected, one
            // used by another app.
            {
                ui::PreferencesData data = settingsWindow.data();
                data.browsersAvailable = true;
                data.browserIntegration = true;
                data.extensionName = "Browser Extension";
                data.browsers = {{"one", "First Browser", true, false},
                                 {"two", "Second Browser", false, true},
                                 {"three", "Third Browser", false, false}};
                settingsWindow.setData(data);
                section(ui::SettingsSection::Browsers, "settings-browsers");
                data.browserIntegration = false;
                settingsWindow.setData(data);
                section(ui::SettingsSection::Browsers, "settings-browsers-off");
            }
        }
        // The database's own settings, over the database open now.
        shell.settings()->openDatabaseSettings();
        ui::SettingsWindow& databaseWindow = shell.settings()->databaseSettingsWindow();
        if (cutefish::ui::Window* dialog = databaseWindow.window()) {
            dialog->setScale(scale);
            const auto section = [&](ui::SettingsSection shown, const std::string& state) {
                databaseWindow.setSection(shown);
                driverFor(*dialog)->layout();
                saver.save(*dialog, state);
            };
            section(ui::SettingsSection::DatabaseGeneral, "database-settings");
            section(ui::SettingsSection::DatabaseSecurity, "database-settings-security");
            section(ui::SettingsSection::ImportExport, "database-settings-import");
            {
                const ui::PreferencesData shown = databaseWindow.data();
                ui::PreferencesData data = shown;
                data.pairings.clear();
                databaseWindow.setData(data);
                section(ui::SettingsSection::DatabasePairings, "database-settings-browsers-empty");
                data.pairings = {"Laptop browser", "Work browser"};
                databaseWindow.setData(data);
                section(ui::SettingsSection::DatabasePairings, "database-settings-browsers");
                // With a key file and a hardware key, as the data would say.
                data.hasKeyFile = true;
                data.keyFilePath = scratch.file("Household.keyx");
                data.hardwareKey = "Key 7654321, slot 2";
                databaseWindow.setData(data);
                section(ui::SettingsSection::DatabaseSecurity, "database-settings-security-keys");
                // A key derivation above what some devices spare.
                data.kdfAdvice = ui::PreferencesData::KdfAdvice::Heavy;
                databaseWindow.setData(data);
                section(ui::SettingsSection::DatabaseSecurity, "database-settings-security-heavy");
                databaseWindow.setData(shown);
            }
            section(ui::SettingsSection::DatabaseSecurity, "database-settings-security");
            std::unique_ptr<TestDriver> settings = driverFor(*dialog);
            settings->click("preferences:changeHardwareKey");
            // Asked for the password first, then with a wrong one.
            if (ui::CurrentPasswordDialog* asked = shell.settings()->currentPasswordDialog();
                asked && asked->window()) {
                cutefish::ui::Window* window = asked->window();
                window->setScale(scale);
                std::unique_ptr<TestDriver> form = driverFor(*window);
                saver.save(*window, "current-password");
                form->typeText("not the password");
                form->typeKey(cutefish::ui::key::Return);
                form->layout();
                saver.save(*window, "current-password-wrong");
                form->typeKey(cutefish::ui::key::letter('a'), cutefish::ui::ControlModifier);
                form->typeText(password);
                form->typeKey(cutefish::ui::key::Return);
            }
            if (ui::HardwareKeyDialog* keys = shell.settings()->hardwareKeyDialog(); keys && keys->window()) {
                keys->window()->setScale(scale);
                std::unique_ptr<TestDriver> keyDriver = driverFor(*keys->window());
                TestDriver::waitFor([&keyDriver] {
                    keyDriver->layout();
                    return keyDriver->shows("hardwareKey:choice");
                });
                saver.save(*keys->window(), "settings-hardware-key");
                keyDriver->click("hardwareKey:confirm");
                if (cutefish::ui::ConfirmDialog* confirm = shell.settings()->confirmation(); confirm && confirm->window()) {
                    confirm->window()->setScale(scale);
                    saver.save(*confirm->window(), "settings-hardware-key-confirm");
                    driverFor(*confirm->window())->clickText("Cancel");
                }
                keys->close();
                // The dialog goes once the event loop runs.
                TestDriver::waitFor([&dialog] { return driverFor(*dialog)->dialog() == nullptr; });
            }
            // The password's change, as it opens, with the new passwords
            // not the same, and with a wrong current one.
            settings = driverFor(*dialog);
            settings->click("preferences:changePassword");
            if (ui::ChangePasswordDialog* change = shell.settings()->changePasswordDialog();
                change && change->window()) {
                cutefish::ui::Window* window = change->window();
                window->setScale(scale);
                std::unique_ptr<TestDriver> form = driverFor(*window);
                saver.save(*window, "change-password");
                form->typeText("not the password");
                form->typeKey(cutefish::ui::key::Return);
                form->typeText("a much longer new password");
                form->typeKey(cutefish::ui::key::Return);
                form->typeText("a much longer new passwor");
                form->layout();
                saver.save(*window, "change-password-mismatch");
                form->typeText("d");
                form->click("changePassword:change");
                form->layout();
                saver.save(*window, "change-password-wrong");
                form->typeKey(cutefish::ui::key::Escape);
                TestDriver::waitFor([&dialog] { return driverFor(*dialog)->dialog() == nullptr; });
            }
            // The key file's choices.
            settings = driverFor(*dialog);
            settings->click("preferences:changeKeyFile");
            cutefish::ui::Window* menu = nullptr;
            for (cutefish::ui::Window* window : cutefish::ui::Application::instance()->windows()) {
                if (window->isPopup() && window->parentWindow() == dialog && !window->isHidden())
                    menu = window;
            }
            if (menu) {
                menu->setScale(scale);
                driverFor(*menu)->layout();
                saver.save(*menu, "database-settings-key-file-menu");
                driverFor(*menu)->typeKey(cutefish::ui::key::Escape);
            }
            databaseWindow.close();
        }
        // The Keyring pages, each state given to the window as its data.
        if (cutefish::ui::Window* dialog = settingsWindow.window()) {
            ui::PreferencesData data = settingsWindow.data();
            data.keyringAvailable = true;
            data.keyring.group = "Keyring";
            data.keyring.databaseUnlocked = true;
            auto show = [&](const std::string& state, ui::KeyringView::Page page) {
                settingsWindow.setData(data);
                settingsWindow.showKeyring(page);
                driverFor(*dialog)->layout();
                saver.save(*dialog, state);
            };
            show("keyring-off", ui::KeyringView::Page::Overview);
            data.keyring.importing = true;
            data.keyring.importCollection = "Login";
            data.keyring.importItem = 12;
            data.keyring.importItems = 40;
            show("keyring-importing", ui::KeyringView::Page::Overview);
            data.keyring.importing = false;
            data.keyring.hasReport = true;
            data.keyring.report.imported = 37;
            data.keyring.report.updated = 1;
            data.keyring.report.unchanged = 0;
            data.keyring.report.failed = 2;
            data.keyring.report.failures = {
                {"Login", "Wi-Fi at home", "The provider did not give its secret"},
                {"Work", "", "The collection stayed locked: the unlock was dismissed"}};
            data.keyring.enabled = true;
            data.keyring.status = ui::KeyringData::Status::Taken;
            data.keyring.owner = "old-keyring-daemon";
            data.keyring.handOverCommands = {"systemctl --user mask --now old-keyring.socket old-keyring.service"};
            data.keyring.backCommands = {"systemctl --user unmask old-keyring.socket old-keyring.service",
                                         "systemctl --user start old-keyring.socket"};
            data.keyring.loginLines = {"/etc/pam.d/display-manager:14: -session optional pam_old.so auto_start"};
            show("keyring-taken", ui::KeyringView::Page::Overview);
            show("keyring-report", ui::KeyringView::Page::Report);
            show("keyring-handover", ui::KeyringView::Page::HandOver);
            data.keyring.handOverCommands.clear();
            data.keyring.backCommands.clear();
            data.keyring.loginLines.clear();
            show("keyring-handover-plain", ui::KeyringView::Page::HandOver);
            data.keyring.status = ui::KeyringData::Status::Serving;
            show("keyring-serving", ui::KeyringView::Page::Overview);
            data.keyring.status = ui::KeyringData::Status::Failed;
            data.keyring.error = "the session bus refused the name";
            data.keyring.databaseUnlocked = false;
            show("keyring-failed", ui::KeyringView::Page::Overview);
            settingsWindow.back();
        }
        // Locked, as the data would say: what General says then.
        if (cutefish::ui::Window* dialog = settingsWindow.window()) {
            ui::PreferencesData data = settingsWindow.data();
            data.databaseUnlocked = false;
            data.database.unlocked = false;
            data.pairings.clear();
            settingsWindow.setData(data);
            settingsWindow.setSection(ui::SettingsSection::General);
            driverFor(*dialog)->layout();
            saver.save(*dialog, "settings-locked");
        }
        settingsWindow.close();
        TestDriver::waitFor([&driver] { return driver->dialog() == nullptr; });

        // The import's steps: a known export's summary, an unknown header's
        // columns, another database's password.
        {
            const auto write = [&scratch](const std::string& name, const std::string& text) {
                const std::string file = scratch.file(name);
                std::ofstream(file, std::ios::binary) << text;
                return file;
            };
            const auto captureImport = [&](const std::string& file, const std::string& state,
                                           const std::function<void(TestDriver&)>& before) {
                files.answer = file;
                shell.importer()->start();
                ui::ImportDialog* import = shell.importer()->dialog();
                if (!import || !import->window())
                    return;
                import->window()->setScale(scale);
                std::unique_ptr<TestDriver> steps = driverFor(*import->window());
                if (before)
                    before(*steps);
                steps->layout();
                saver.save(*import->window(), state);
                import->close();
                TestDriver::waitFor([&driver] { return driver->dialog() == nullptr; });
            };
            captureImport(write("Passwords.csv", "Title,URL,Username,Password,Notes,OTPAuth\n"
                                                 "Mail,https://mail.example.org,sam@example.org,x,,\n"
                                                 "Forum,https://forum.example,sam,y,,not-a-key\n"
                                                 ",,,,,\n"),
                          "import-summary", {});
            captureImport(write("export.csv", "Site;Login;Secret\nhttps://shop.example;sam;z\n"), "import-columns",
                          [](TestDriver& steps) {
                              steps.click("import:column:0");
                              steps.choosePopupItem("Website");
                              steps.click("import:column:2");
                              steps.choosePopupItem("Password");
                          });
            const std::string other = scratch.file("Other.kdbx");
            std::filesystem::copy_file(path, other, std::filesystem::copy_options::overwrite_existing);
            captureImport(other, "import-password", {});
        }

        // Each question a browser asks, as the prompter shows it.
        {
            using namespace browser;
            const auto entry = [](const char* title, const char* user) {
                EntrySummary summary;
                summary.title = title;
                summary.userName = user;
                return summary;
            };
            const auto capturePrompt = [&](const std::string& state, PromptHandle handle) {
                // As the user sees it once the guard time is over.
                uiTimers.fire(ui::PromptDialog::kInputGuard);
                const std::vector<ui::PromptDialog*> open = shell.prompter().prompts();
                if (!open.empty() && open.back()->window()) {
                    open.back()->window()->setScale(scale);
                    saver.save(*open.back()->window(), state);
                }
                handle.reset();
            };
            AssociationRequest associate;
            associate.databaseName = "Household";
            capturePrompt("prompt-associate", shell.prompter().associate(associate, [](AssociationDecision) {}));
            associate.program = "/usr/lib/cutefish-passwords-browser-host";
            associate.parentName = "web-browser";
            associate.isHostRelay = true;
            capturePrompt("prompt-associate-relay", shell.prompter().associate(associate, [](AssociationDecision) {}));
            associate.program = "/home/sam/.local/bin/sync-helper";
            associate.parentName = "launcher";
            associate.isHostRelay = false;
            capturePrompt("prompt-associate-other", shell.prompter().associate(associate, [](AssociationDecision) {}));
            AccessRequest access;
            access.pageUrl = "https://accounts.mail.example.org/login";
            access.pageHost = "accounts.mail.example.org";
            access.client = "Browser";
            access.entries = {entry("Mail", "sam@example.org"), entry("Mail (work)", "sam.w@example.org")};
            capturePrompt("prompt-access", shell.prompter().allowAccess(access, [](AccessDecision) {}));
            access.entries.resize(1);
            capturePrompt("prompt-access-one", shell.prompter().allowAccess(access, [](AccessDecision) {}));
            SaveRequest save;
            save.pageUrl = "https://shop.example.net/signup";
            save.pageHost = "shop.example.net";
            save.userName = "bob";
            save.groupName = "Browser Logins";
            save.client = "Browser";
            capturePrompt("prompt-save", shell.prompter().saveLogin(save, [](bool) {}));
            save.existing = entry("Shop", "bob");
            capturePrompt("prompt-update", shell.prompter().saveLogin(save, [](bool) {}));
            GroupRequest group;
            group.path = "Shopping/Clothes";
            group.client = "Browser";
            capturePrompt("prompt-group", shell.prompter().createGroup(group, [](bool) {}));
            PasskeyRegistrationRequest registration;
            registration.origin = "https://www.example.com";
            registration.rpId = "example.com";
            registration.userName = "alice";
            registration.client = "Browser";
            registration.sameUser = {entry("Example", "alice")};
            capturePrompt("prompt-passkey-register",
                          shell.prompter().registerPasskey(registration, [](PasskeyRegistrationDecision) {}));
            PasskeyAssertionRequest assertion;
            assertion.origin = "https://forum.example.org";
            assertion.rpId = "forum.example.org";
            assertion.client = "Browser";
            assertion.candidates = {entry("Forum (Passkey)", "sam"), entry("Forum", "sam.alt")};
            capturePrompt("prompt-passkey-use", shell.prompter().usePasskey(assertion, [](std::optional<model::Uuid>) {}));
        }

        // A program asks for an item it did not store.
        {
            const auto captureAccess = [&](const std::string& state, const secrets::AccessRequest& request) {
                secrets::PromptHandle handle = shell.keyringPrompter().access(request, [](secrets::AccessDecision) {});
                if (ui::PromptDialog* card = shell.keyringPrompter().accessPrompt(); card && card->window()) {
                    card->window()->setScale(scale);
                    saver.save(*card->window(), state);
                }
                handle.reset();
            };
            secrets::AccessRequest request;
            request.caller.program = {secrets::Program::Kind::Executable, "/usr/bin/mail-reader",
                                      "/usr/bin/lookup-tool"};
            request.items = {{{}, "IMAP password for sam@example.org"}};
            captureAccess("prompt-app-access", request);
            request.items = {{{}, "IMAP password for sam@example.org"}, {{}, "SMTP password for sam@example.org"},
                             {{}, "Calendar token"}, {{}, "Contacts token"}, {{}, "Chat"}, {{}, "Backup key"}};
            captureAccess("prompt-app-access-many", request);
            request.caller.program = {secrets::Program::Kind::Terminal, "/usr/bin/term", "/usr/bin/lookup-tool"};
            request.items = {{{}, "Chat"}};
            captureAccess("prompt-app-access-terminal", request);
            request.caller.program = {};
            captureAccess("prompt-app-access-unknown", request);
            request.caller.program = {secrets::Program::Kind::Sandboxed, "org.example.Notes", ""};
            captureAccess("prompt-app-access-sandbox", request);
        }

        // Another device's copy beside the database: the window offers it.
        std::filesystem::copy_file(path, scratch.file("Household (conflicted copy 2026-12-01).kdbx"));
        shell.copies().rescan();
        // Once the toast has come in.
        for (int frame = 0; frame < 40; ++frame) {
            TestDriver::waitFor([] { return false; }, std::chrono::milliseconds(16));
            cutefish::ui::TestInput::presentFrame(window.window());
        }
        driver->layout();
        saver.save(window.window(), "merge-offer");

        session.lock();
        driver->layout();
        saver.save(window.window(), "locked");
        // A browser asks while it is locked: the unlock prompt, then with a
        // wrong password.
        if (shell.unlockPrompt().show() && shell.unlockPrompt().prompt()->window()) {
            ui::PromptDialog* unlock = shell.unlockPrompt().prompt();
            unlock->window()->setScale(scale);
            saver.save(*unlock->window(), "prompt-unlock");
            unlock->showError("The password or key file is not correct.");
            saver.save(*unlock->window(), "prompt-unlock-error");
            unlock->setBusy(true);
            unlock->showNotice(shell::touchKeyText());
            saver.save(*unlock->window(), "prompt-unlock-touch");
            unlock->setBusy(false);
            unlock->showNotice(shell::unlockErrorText(app::UnlockError::HardwareKeyMissing, true));
            saver.save(*unlock->window(), "prompt-unlock-hardware-missing");
            shell.unlockPrompt().close();
        }
        // A program asks the keyring while it is locked.
        if (shell.unlockPrompt().show(shell::UnlockReason{shell::UnlockReason::Asker::App, "mail-sync", "/usr/bin/mail-sync"})
            && shell.unlockPrompt().prompt()->window()) {
            ui::PromptDialog* unlock = shell.unlockPrompt().prompt();
            unlock->window()->setScale(scale);
            saver.save(*unlock->window(), "prompt-unlock-app");
            unlock->setBusy(true);
            unlock->showNotice(shell::touchKeyText());
            saver.save(*unlock->window(), "prompt-unlock-app-touch");
            shell.unlockPrompt().close();
        }
        // With a key kept for the system's password: the card names who
        // asks and offers Unlock…, which alone would ask the system.
        preferences.setQuickUnlock(true);
        if (session.unlock(app::Credentials(password, {}))) {
            TestDriver::waitFor([&session] { return session.state() == app::State::Unlocked; },
                                std::chrono::seconds(20));
            session.lock();
            TestDriver::waitFor([&session] { return !session.isBusy(); }, std::chrono::seconds(20));
        }
        if (session.canQuickUnlock() && shell.unlockPrompt().show() && shell.unlockPrompt().isQuickCard()
            && shell.unlockPrompt().prompt()->window()) {
            ui::PromptDialog* unlock = shell.unlockPrompt().prompt();
            unlock->window()->setScale(scale);
            saver.save(*unlock->window(), "prompt-unlock-quick");
            shell.unlockPrompt().close();
        }
        if (session.canQuickUnlock()
            && shell.unlockPrompt().show(
                shell::UnlockReason{shell::UnlockReason::Asker::App, "mail-sync", "/usr/bin/mail-sync"})
            && shell.unlockPrompt().isQuickCard() && shell.unlockPrompt().prompt()->window()) {
            ui::PromptDialog* unlock = shell.unlockPrompt().prompt();
            unlock->window()->setScale(scale);
            saver.save(*unlock->window(), "prompt-unlock-quick-app");
            shell.unlockPrompt().close();
        }
        TestDriver::waitFor([] { return false; }, std::chrono::milliseconds(50));
    }
    bool done = false;
    cutefish::base::Job marker = pool.run([] {}, [&done] { done = true; });
    TestDriver::waitFor([&done] { return done; }, std::chrono::seconds(20));
    return result;
}
