// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "model/model.h"
#include "ui/passwordswindow.h"

#include "ui/test_driver.h"
#include "ui/test_input.h"
#include "ui/window.h"

#include <cstdio>
#include <fstream>
#include <string>

namespace passwords::ui::testing {

// A window of the application rendered headless, each state saved as a
// PNG beside its layout dump. It keeps nothing of the user's: its size is
// neither read nor saved.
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
        saveWindow(window.window(), state);
    }

    // Another window, such as a popup or a dialog, laid out first.
    void saveWindow(cutefish::ui::Window& other, const std::string& state)
    {
        cutefish::ui::TestDriver(other, report).layout();
        other.grab().savePng(m_prefix + "-" + state + ".png");
        std::ofstream(m_prefix + "-" + state + ".txt") << other.layoutDump();
    }

    void hover(const std::string& name)
    {
        const cutefish::ui::RectF frame = driver.frame(name);
        cutefish::ui::TestInput::movePointer(window.window(), {frame.x + frame.width / 2, frame.y + frame.height / 2});
        driver.layout();
    }

    static void report(const std::string& message) { std::fprintf(stderr, "capture: %s\n", message.c_str()); }

    std::string m_prefix;
    PasswordsWindow window;
    cutefish::ui::TestDriver driver{window.window(), report};
};

// The editor's states, and those of the popups, dialogs and menus.
void captureEditor(const std::string& directory, double scale, bool dark, const model::Database& database);
void captureViews(const std::string& directory, double scale, bool dark, const model::Database& database);
// The compact list's table and the widened list.
void captureTable(const std::string& directory, double scale, bool dark, const model::Database& database);

} // namespace passwords::ui::testing
