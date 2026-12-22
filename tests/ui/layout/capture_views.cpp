// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "layout/capture.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/browserview.h"
#include "ui/changepassworddialog.h"
#include "ui/dialogs.h"
#include "ui/entryeditdata.h"
#include "ui/entryeditor.h"
#include "ui/entrylist.h"
#include "ui/entryrows.h"
#include "ui/generatorview.h"
#include "ui/settingswindow.h"
#include "ui/style.h"

#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/menu.h"
#include "ui/scroll_view.h"
#include "ui/test_driver.h"
#include "ui/text_field.h"

#include <algorithm>

namespace passwords::ui::testing {

using cutefish::ui::TestDriver;
using cutefish::ui::Window;

void captureEditor(const std::string& directory, double scale, bool dark, const model::Database& database)
{
    Capture capture(directory, scale, dark);
    showDatabase(capture.window, database, fullEntryUuid());
    editEntry(capture.window, database, fullEntryUuid());
    capture.save("editor");
    EntryEditor& editor = capture.window.entryEditor();
    editor.setPasswordRevealed(true);
    editor.scrollView()->setScrollPosition({0, 400});
    capture.save("editor-scrolled");

    // Two fields of one name, a standard field's name, and a code that is not one.
    capture.driver.click("editor:addField");
    capture.driver.typeText("Recovery Email");
    capture.driver.click("editor:addField");
    capture.driver.typeText("URL");
    capture.driver.focus("editor:input:otp");
    capture.driver.typeText("x");
    editor.setOtpValid(false);
    capture.save("editor-problems");
    editor.scrollView()->setScrollPosition({0, 0});
    capture.save("editor-otp-problem");

    capture.window.window().resize({760, 480});
    editEntry(capture.window, database, longEntryUuid());
    capture.save("editor-minimum");
    capture.window.window().resize({920, 600});

    EntryEditData fresh;
    fresh.group = database.root.uuid;
    fresh.groups = editGroups(database);
    capture.window.browserView().beginEditing(fresh, true);
    capture.save("editor-new");

    // Leaving with changes asks first.
    capture.driver.typeText("Draft");
    editor.requestCancel();
    if (editor.confirmation() && editor.confirmation()->window())
        capture.saveWindow(*editor.confirmation()->window(), "editor-discard");
}

void captureTable(const std::string& directory, double scale, bool dark, const model::Database& database)
{
    Capture capture(directory, scale, dark);
    BrowserView& browser = capture.window.browserView();
    showDatabase(capture.window, database, fullEntryUuid());
    browser.setCompactList(true);
    capture.save("table");

    // Wide enough for every column, sorted by website, the pointer away.
    capture.window.window().resize({1280, metrics::windowHeight});
    browser.setCompactListWidth(640);
    const SortOrder byWebsite{SortOrder::Key::Website, false};
    capture.window.setSortOrder(byWebsite);
    std::vector<EntryRow> rows = capture.window.entryList().rows();
    sortRows(rows, byWebsite);
    capture.window.entryList().setRows(std::move(rows));
    capture.window.entryList().setSelected(fullEntryUuid());
    cutefish::ui::TestInput::leavePointer(capture.window.window());
    capture.save("table-wide");
    capture.hover("entries:row:4");
    capture.save("table-wide-hover");
    cutefish::ui::TestInput::leavePointer(capture.window.window());

    showSecurity(capture.window, database, {uuidOf(52), uuidOf(53), uuidOf(62)});
    capture.save("table-security");

    // The normal list, widened.
    showDatabase(capture.window, database, fullEntryUuid());
    capture.window.setSortOrder({});
    browser.setCompactList(false);
    browser.setListWidth(420);
    capture.save("list-wide");
}

void captureViews(const std::string& directory, double scale, bool dark, const model::Database& database)
{
    {
        Capture capture(directory, scale, dark);
        showDatabase(capture.window, database, fullEntryUuid());
        editEntry(capture.window, database, fullEntryUuid());
        capture.driver.click("editor:generate");
        GeneratorView& generator = capture.window.generator().view();
        GeneratorViewOptions options;
        generator.setOptions(options);
        generator.setPassword("Harbour-Velvet-Tundra-Pickle-Lantern-Orbit", 2, 77.5);
        if (Window* popup = capture.window.generator().window())
            capture.saveWindow(*popup, "generator-words");
        options.words = 7;
        options.wordList = GeneratorViewOptions::WordList::Distinct;
        options.separator = ".";
        options.added = {CharacterClass::Digits, CharacterClass::Symbols, CharacterClass::Accented};
        options.hackerify = GeneratorViewOptions::Hackerify::OneWord;
        options.salt = GeneratorViewOptions::Salt::End;
        generator.setOptions(options);
        generator.setPassword("Harb7our.Velvet.Tun%dra.P1ckl3.Lantérn.Orbit.Mosaic.k7Wp", 3, 109.7);
        if (Window* popup = capture.window.generator().window())
            capture.saveWindow(*popup, "generator-words-more");
        options.kind = GeneratorViewOptions::Kind::Characters;
        options.length = 24;
        generator.setOptions(options);
        generator.setPassword("hT4#qL9!vZ2@mR7$wE5&kP3*", 3, 151.6);
        if (Window* popup = capture.window.generator().window())
            capture.saveWindow(*popup, "generator");
        options.symbols = false;
        options.upperCase = false;
        options.digits = false;
        options.length = 8;
        generator.setOptions(options);
        generator.setPassword("qwmrtzpk", 0, 37.6);
        if (Window* popup = capture.window.generator().window())
            capture.saveWindow(*popup, "generator-weak");
        capture.window.generator().close();

        SettingsWindow settings(&capture.window.window());
        PreferencesData data;
        data.databasePath = "/home/sam/Sync/Passwords/household.kdbx";
        settings.setData(data);
        settings.show();
        if (settings.window())
            capture.saveWindow(*settings.window(), "settings");
        // Unlocked, with every section of each window.
        data.databaseUnlocked = true;
        data.hardwareKeysAvailable = true;
        data.browsersAvailable = true;
        data.browserIntegration = true;
        data.extensionName = "Browser Extension";
        data.browsers = {{"one", "First Browser", true, false}, {"two", "Second Browser", false, true}};
        data.keyringAvailable = true;
        data.keyring.group = "Keyring";
        data.keyring.databaseUnlocked = true;
        data.backupDirectory = "/home/sam/.local/state/passwords/backups";
        data.database.name = data.database.databaseName = "Household";
        data.database.unlocked = true;
        data.database.sizeBytes = 48'213;
        data.database.modified = 1'700'000'000;
        data.database.format = "KDBX 4.1";
        data.database.cipher = "ChaCha20";
        data.database.keyDerivation = "Argon2id";
        data.database.kdfIterations = 10;
        data.database.kdfMemoryBytes = 64ull << 20;
        data.database.entries = 42;
        data.database.groups = 6;
        data.hasPassword = true;
        data.pairings = {"Laptop browser"};
        data.sync.available = true;
        settings.setData(data);
        for (const SettingsSection section : settings.sections()) {
            settings.setSection(section);
            if (settings.window())
                capture.saveWindow(*settings.window(), "settings-" + settingsSectionId(section));
        }
        settings.close();
        SettingsWindow database(&capture.window.window(), SettingsKind::Database);
        database.setData(data);
        database.show();
        for (const SettingsSection section : database.sections()) {
            database.setSection(section);
            if (database.window())
                capture.saveWindow(*database.window(), "database-settings-" + settingsSectionId(section));
        }
        data.hasKeyFile = true;
        data.keyFilePath = "/home/sam/Keys/household.keyx";
        data.hardwareKey = "Key 7654321, slot 2";
        data.pairings.clear();
        database.setData(data);
        database.setSection(SettingsSection::DatabaseSecurity);
        if (database.window())
            capture.saveWindow(*database.window(), "database-settings-security-keys");
        database.setSection(SettingsSection::DatabasePairings);
        if (database.window())
            capture.saveWindow(*database.window(), "database-settings-no-pairings");

        // Sync, set up: synced, syncing, and failed with what the command
        // wrote, at the top and scrolled to the end.
        data.sync.downloadCommand = "transfer-tool copy remote:Passwords/household.kdbx {file}";
        data.sync.uploadCommand = "transfer-tool copy {file} remote:Passwords/household.kdbx";
        data.sync.automatic = true;
        data.sync.canSync = data.sync.canUpload = true;
        data.sync.status = SyncData::Status::Synced;
        data.sync.lastSynced = 1'700'000'000;
        database.setData(data);
        database.setSection(SettingsSection::DatabaseSync);
        if (database.window())
            capture.saveWindow(*database.window(), "database-settings-sync-configured");
        data.sync.status = SyncData::Status::Syncing;
        database.setData(data);
        if (database.window())
            capture.saveWindow(*database.window(), "database-settings-sync-syncing");
        data.sync.status = SyncData::Status::Failed;
        data.sync.error = "The download command failed with exit status 3. Nothing was uploaded.";
        data.sync.output = "transfer-tool: connecting to remote\ntransfer-tool: remote:Passwords/household.kdbx: "
                           "directory not found\ntransfer-tool: 1 error";
        data.sync.uploadCommand = "transfer-tool copy {file} 'remote:Passwords/household.kdbx";
        data.sync.uploadProblem = "A quote is not closed.";
        database.setData(data);
        if (Window* window = database.window()) {
            capture.saveWindow(*window, "database-settings-sync-failed");
            TestDriver page(*window, [](const std::string&) {});
            page.layout();
            cutefish::ui::ScrollEvent event;
            event.deltaY = 2000;
            event.precise = true;
            page.scroll("page:database-sync", event);
            event.deltaY = 0;
            event.stop = true;
            page.scroll("page:database-sync", event);
            capture.saveWindow(*window, "database-settings-sync-failed-end");
        }
        database.close();

        ChangePasswordDialog change(&capture.window.window(), {});
        change.strengthOf = [](const std::string& password) { return password.size() > 12 ? 2 : 0; };
        change.show();
        if (Window* window = change.window()) {
            capture.saveWindow(*window, "change-password");
            TestDriver form(*window, [](const std::string&) {});
            form.setKeyboardFocus(true);
            form.typeText("old");
            form.typeKey(cutefish::ui::key::Return);
            form.typeText("a new password");
            form.typeKey(cutefish::ui::key::Return);
            form.typeText("a new passwo");
            capture.saveWindow(*window, "change-password-mismatch");
            form.typeText("rd");
            change.showProblem("This is not the password the database opens with now.", true);
            capture.saveWindow(*window, "change-password-wrong");
        }
        change.close();
        ChangePasswordDialog first(&capture.window.window(), {.asksCurrent = false, .allowsEmpty = true});
        first.show();
        if (Window* window = first.window())
            capture.saveWindow(*window, "change-password-none");
        first.close();

        GroupNameDialog group(&capture.window.window(), GroupNameDialog::Mode::New, {}, "Finance");
        group.show();
        if (group.window())
            capture.saveWindow(*group.window(), "group-new");
        group.close();
        GroupNameDialog rename(&capture.window.window(), GroupNameDialog::Mode::Rename, "Servers");
        rename.show();
        if (rename.window())
            capture.saveWindow(*rename.window(), "group-rename");
        rename.close();

        auto confirm = deleteEntryConfirmation(&capture.window.window(), "Old Forum");
        confirm->show();
        if (confirm->window())
            capture.saveWindow(*confirm->window(), "confirm-delete");
        auto empty = emptyRecentlyDeletedConfirmation(&capture.window.window(), 3);
        empty->show();
        if (empty->window())
            capture.saveWindow(*empty->window(), "confirm-empty");

        EntryMenuOptions entryOptions;
        entryOptions.hasUserName = entryOptions.hasPassword = entryOptions.hasUrl = true;
        entryOptions.copyUserName = entryOptions.copyPassword = entryOptions.openWebsite = entryOptions.edit =
            entryOptions.moveToRecentlyDeleted = [] {};
        auto entryMenu = entryContextMenu(entryOptions);
        entryMenu->popup(&capture.window.window(), {400, 120});
        if (entryMenu->window())
            capture.saveWindow(*entryMenu->window(), "menu-entry");
        entryMenu->close();
        GroupMenuOptions groupOptions;
        groupOptions.newGroup = groupOptions.rename = groupOptions.remove = [] {};
        auto groupMenu = groupContextMenu(groupOptions);
        groupMenu->popup(&capture.window.window(), {60, 200});
        if (groupMenu->window())
            capture.saveWindow(*groupMenu->window(), "menu-group");
        groupMenu->close();
    }
}

} // namespace passwords::ui::testing
