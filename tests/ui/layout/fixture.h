// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/passwordswindow.h"
#include "ui/style.h"

#include "ui/test_driver.h"
#include "ui/window.h"

#include <gtest/gtest.h>

#include <cmath>
#include <string>

namespace {

using namespace cutefish::ui;
using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

constexpr double kScales[] = {1, 1.75, 2};

struct Fixture
{
    Fixture(double scale, SizeF size = {metrics::windowWidth, metrics::windowHeight})
        : scale(scale)
    {
        window.window().setScale(scale);
        window.window().resize(size);
        window.window().show();
        driver.layout();
    }

    void browse(const model::Uuid& selected = fullEntryUuid())
    {
        showDatabase(window, database, selected);
        driver.layout();
    }

    RectF frame(const std::string& name) { return driver.frame(name); }

    double centreY(const std::string& name)
    {
        const RectF rect = frame(name);
        return rect.y + rect.height / 2;
    }

    // Starting on whole device pixels; the toolkit's own controls measure in
    // logical pixels, so their far edges may not.
    void expectSnapped(const std::string& name)
    {
        const RectF rect = frame(name);
        for (const double value : {rect.x, rect.y}) {
            const double device = value * scale;
            EXPECT_NEAR(device, std::round(device), 1e-6) << name << " at " << scale << ": " << value;
        }
    }

    double scale;
    model::Database database = sampleDatabase();
    PasswordsWindow window;
    TestDriver driver{window.window(), [](const std::string& message) { ADD_FAILURE() << message; }};
};

} // namespace
