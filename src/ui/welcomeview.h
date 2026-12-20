// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/signal.h"
#include "ui/view.h"

namespace cutefish::ui {
class DialogButton;
class Icon;
class Label;
}

namespace passwords::ui {

// What the window shows while no database is set up: what the application
// keeps, and the two ways to begin. Names: "welcome:open", "welcome:create".
class WelcomeView : public cutefish::ui::View
{
public:
    WelcomeView();

    void retranslate();

    cutefish::base::Signal<> openRequested;
    cutefish::base::Signal<> createRequested;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    cutefish::ui::Icon* m_glyph;
    cutefish::ui::Label* m_title;
    cutefish::ui::Label* m_text;
    cutefish::ui::DialogButton* m_open;
    cutefish::ui::DialogButton* m_create;
};

} // namespace passwords::ui
