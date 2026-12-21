// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// Renders every state of the window headless, with its layout:
//   passwords-ui-capture DIR [SCALE [dark]]
// The window keeps nothing of the user's: its size is neither read nor saved.
#include "layout/capture.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/entrydetail.h"
#include "ui/entrylist.h"
#include "ui/passwordswindow.h"
#include "ui/unlockview.h"

#include "ui/menu.h"

#include "ui/application.h"
#include "ui/theme.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>

namespace ui = cutefish::ui;
namespace model = passwords::model;
using passwords::ui::PasswordsWindow;
using passwords::ui::UnlockView;
using namespace passwords::ui::testing;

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

    ui::Application app(argc, argv, ui::Application::Platform::Headless);
    ui::Theme::setCurrent(dark ? ui::Theme::dark() : ui::Theme::light());
    const model::Database database = sampleDatabase();

    {
        Capture capture(directory, scale, dark);
        capture.save("welcome");

        UnlockView& unlock = capture.window.unlockView();
        unlock.setDatabase("Household", "/home/sam/Sync/household.kdbx");
        capture.window.showContent(PasswordsWindow::Content::Unlock);
        capture.save("unlock");
        capture.driver.typeText("hunter2");
        unlock.setKeyFile("/media/sam/KEY/household.keyx");
        unlock.setBusy(true);
        capture.save("unlock-busy");
        unlock.showError("Wrong password or key file");
        unlock.setKeyFile({});
        capture.save("unlock-error");
    }
    {
        Capture capture(directory, scale, dark);
        showDatabase(capture.window, database, fullEntryUuid());
        capture.window.entryDetail().setVerificationCode("492039", 0.6);
        capture.window.entryDetail().setRevealed("Security Answer", true);
        capture.hover("detail:field:UserName");
        capture.save("browser");

        capture.window.window().resize({1400, 900});
        capture.save("browser-large");
        capture.window.window().resize({760, 480});
        capture.save("browser-minimum");
        capture.window.window().resize({920, 600});

        showDatabase(capture.window, database, longEntryUuid());
        capture.save("browser-long");

        showDatabase(capture.window, database, uuidOf(40));
        capture.save("browser-card");

        showDatabase(capture.window, database);
        capture.save("browser-none");

        // Hovering the password leaves it hidden; a click on a field offers to copy it.
        showDatabase(capture.window, database, fullEntryUuid());
        capture.window.entryDetail().setVerificationCode("492039", 0.6);
        capture.hover("detail:field:Password");
        capture.save("browser-hover-password");
        capture.driver.click("detail:field:UserName");
        if (capture.window.entryDetail().fieldMenu() && capture.window.entryDetail().fieldMenu()->window())
            capture.saveWindow(*capture.window.entryDetail().fieldMenu()->window(), "menu-field");
        if (capture.window.entryDetail().fieldMenu())
            capture.window.entryDetail().fieldMenu()->close();
        capture.window.openSortMenu();
        if (capture.window.sortMenu() && capture.window.sortMenu()->window())
            capture.saveWindow(*capture.window.sortMenu()->window(), "menu-sort");
        if (capture.window.sortMenu())
            capture.window.sortMenu()->close();

        showSecurity(capture.window, database, {uuidOf(52), uuidOf(53), uuidOf(62)});
        capture.save("browser-security");
        showSecurity(capture.window, database, {});
        capture.save("browser-security-empty");

        // An entry in Deleted: Recover, and the way to delete it for good.
        showDatabase(capture.window, database, uuidOf(1));
        passwords::ui::EntryDetailData deleted = *capture.window.entryDetail().entry();
        deleted.inRecentlyDeleted = true;
        capture.window.entryDetail().setEntry(deleted);
        capture.save("browser-deleted");

        capture.window.focusSearch();
        capture.driver.typeText("zzzz");
        filterRows(capture.window, database, "zzzz");
        capture.save("browser-no-results");
    }
    {
        Capture capture(directory, scale, dark);
        model::Database empty;
        empty.meta.databaseName = "Empty";
        showDatabase(capture.window, empty);
        capture.save("browser-empty");
    }
    captureEditor(directory, scale, dark, database);
    captureViews(directory, scale, dark, database);
    captureTable(directory, scale, dark, database);
    return 0;
}
