// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/generatoroptions.h"

#include "ui/view.h"

#include <string>

namespace cutefish::ui {
class Label;
}

namespace passwords::ui {

// A generated password to read and type from the screen: large, in the
// fixed-width font, its digits, symbols and capitals each in their colour,
// and its words kept whole where the options tell them apart. It can't be selected, so it reaches no
// clipboard from here.
// Names: "passwordText" (the label).
class PasswordText : public cutefish::ui::View
{
public:
    PasswordText();

    void setPassword(std::string password, const GeneratorViewOptions& options);

    // Room for what the options mostly give, so that the next password
    // takes as much; never less than this one needs.
    double heightForWidth(double width) const override;

protected:
    void layout() override;

private:
    int columns(double width) const;

    std::string m_password;
    GeneratorViewOptions m_options;
    int m_shownColumns = 0;
    cutefish::ui::Label* m_label;
    // Ten characters, to measure.
    cutefish::ui::Label* m_ten;
};

} // namespace passwords::ui
