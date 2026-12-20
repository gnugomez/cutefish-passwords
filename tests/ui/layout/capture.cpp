// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// Renders every state of the window headless, with its layout:
//   passwords-ui-capture DIR [SCALE [dark]]
// The window keeps nothing of the user's: its size is neither read nor saved.
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/entrydetail.h"
#include "ui/entrylist.h"
#include "ui/passwordswindow.h"
#include "ui/unlockview.h"

#include "ui/application.h"
#include "ui/test_driver.h"
#include "ui/test_input.h"
#include "ui/theme.h"
#include "ui/window.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

namespace ui = cutefish::ui;
namespace model = passwords::model;
using passwords::ui::PasswordsWindow;
using passwords::ui::UnlockView;
using namespace passwords::ui::testing;

namespace {

struct Capture
{
    Capture(std::string directory, double scale, bool dark)
        : m_prefix(std::move(directory) + "/passwords" + (dark ? "-dark" : "") + "@" + std::to_string(int(scale * 100)))
    {
        window.window().setScale(scale);
        window.window().show();
        driver.setKeyboardFocus(true);
        driver.setActive(true);
        driver.layout();
    }

    void save(const std::string& state)
    {
        driver.layout();
        window.window().grab().savePng(m_prefix + "-" + state + ".png");
        std::ofstream(m_prefix + "-" + state + ".txt") << window.window().layoutDump();
    }

    void hover(const std::string& name)
    {
        const ui::RectF frame = driver.frame(name);
        ui::TestInput::movePointer(window.window(), {frame.x + frame.width / 2, frame.y + frame.height / 2});
        driver.layout();
    }

    std::string m_prefix;
    PasswordsWindow window;
    ui::TestDriver driver{window.window(), [](const std::string& message) {
                              std::fprintf(stderr, "capture: %s\n", message.c_str());
                          }};
};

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
    return 0;
}
