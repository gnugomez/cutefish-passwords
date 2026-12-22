// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/generatoroptions.h"

#include "ui/view.h"

#include <functional>
#include <string>
#include <vector>

namespace passwords::ui {

// The character classes in a row on one track, each turned on or off by
// itself: a click, or Space on the focused one, asks for the change, and the
// owner answers with setOn().
// Names: the prefix and "upper", "lower", "digits", "symbols", "accented".
class ClassPicker : public cutefish::ui::View
{
public:
    explicit ClassPicker(const std::string& prefix);

    void setOn(CharacterClass characterClass, bool on);
    bool isOn(CharacterClass characterClass) const;
    void retranslate();

    cutefish::ui::SizeF sizeHint() const override;

    std::function<void(CharacterClass characterClass, bool on)> onToggled;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    class Segment;

    std::vector<Segment*> m_segments;
};

} // namespace passwords::ui
