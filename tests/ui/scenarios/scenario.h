// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/passwordswindow.h"

#include "ui/test_driver.h"
#include "ui/window.h"

#include <gtest/gtest.h>

#include <string>

// The window at its size, shown, and worked through the driver. It keeps
// nothing of the user's: its size is not restored or saved.
class Scenario
{
public:
    explicit Scenario(double scale = 1)
    {
        window.window().setScale(scale);
        window.window().show();
        driver.setKeyboardFocus(true);
        driver.setActive(true);
        driver.layout();
    }

    passwords::ui::PasswordsWindow window;
    cutefish::ui::TestDriver driver{window.window(), [](const std::string& message) { ADD_FAILURE() << message; }};
};
