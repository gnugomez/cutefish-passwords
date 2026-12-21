// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "layout/capture.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/browserview.h"
#include "ui/dialogs.h"
#include "ui/entryeditdata.h"
#include "ui/entryeditor.h"
#include "ui/generatorview.h"
#include "ui/settingswindow.h"

#include "ui/dialog_window.h"
#include "ui/menu.h"
#include "ui/scroll_view.h"
#include "ui/text_field.h"

#include <algorithm>

namespace passwords::ui::testing {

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

void captureViews(const std::string& directory, double scale, bool dark, const model::Database& database)
{
    {
        Capture capture(directory, scale, dark);
        showDatabase(capture.window, database, fullEntryUuid());
        editEntry(capture.window, database, fullEntryUuid());
        capture.driver.click("editor:generate");
        GeneratorView& generator = capture.window.generator().view();
        generator.setPassword("hT4#qL9!vZ2@mR7$wE5&kP3*", 3, 151.6);
        if (Window* popup = capture.window.generator().window())
            capture.saveWindow(*popup, "generator");
        GeneratorViewOptions options = generator.options();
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
        settings.close();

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
