// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/generatoroptions.h"

#include "base/signal.h"
#include "ui/view.h"

#include <functional>
#include <memory>
#include <string>

namespace cutefish::ui {
class DialogButton;
class DropDownPopup;
class Label;
class Slider;
class Switch;
class TextArea;
class Window;
}

namespace passwords::ui {

class GlyphButton;
class SettingRow;
class StrengthBar;

// The password generator's content: the password, wrapped and selectable,
// how strong it is, its length and character classes, and Copy and Use
// Password. It makes no password itself: it tells what the user set and
// the caller answers with setPassword(). The last character class that is
// on stays on.
//
// Names: "generator:password", "generator:regenerate", "generator:strength",
// "generator:strengthLabel", "generator:entropy", "generator:length" (the
// slider), "generator:lengthValue", "generator:upper", "generator:lower",
// "generator:digits", "generator:symbols", "generator:lookAlike" (switches),
// "generator:copy", "generator:use".
class GeneratorView : public cutefish::ui::View
{
public:
    static constexpr double width = 320;

    GeneratorView();
    ~GeneratorView() override;

    // Without telling optionsChanged.
    void setOptions(const GeneratorViewOptions& options);
    const GeneratorViewOptions& options() const { return m_options; }
    // strengthLevel: 0 weak, 1 fair, 2 good, 3 strong.
    void setPassword(std::string password, int strengthLevel, double entropyBits);
    const std::string& password() const { return m_password; }
    int strengthLevel() const { return m_level; }
    // Off where there is nothing to put a password into.
    void setUseVisible(bool visible);

    void retranslate();

    cutefish::ui::SizeF sizeHint() const override;
    double heightForWidth(double width) const override;
    bool acceptsFocus() const override { return true; }
    bool acceptsPointer() const override { return true; }

    cutefish::base::Signal<GeneratorViewOptions> optionsChanged;
    cutefish::base::Signal<> regenerateRequested;
    cutefish::base::Signal<std::string> usePasswordRequested;
    cutefish::base::Signal<std::string> copyRequested;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    class LengthRow;

    void change(const GeneratorViewOptions& options);
    void updateControls();
    double passwordHeight(double width) const;

    GeneratorViewOptions m_options;
    std::string m_password;
    int m_level = 0;
    double m_entropy = 0;
    cutefish::ui::TextArea* m_text;
    GlyphButton* m_regenerate;
    StrengthBar* m_strength;
    cutefish::ui::Label* m_strengthLabel;
    cutefish::ui::Label* m_entropyLabel;
    LengthRow* m_length;
    SettingRow* m_upperRow;
    SettingRow* m_lowerRow;
    SettingRow* m_digitsRow;
    SettingRow* m_symbolsRow;
    SettingRow* m_lookAlikeRow;
    cutefish::ui::Switch* m_upper;
    cutefish::ui::Switch* m_lower;
    cutefish::ui::Switch* m_digits;
    cutefish::ui::Switch* m_symbols;
    cutefish::ui::Switch* m_lookAlike;
    cutefish::ui::DialogButton* m_copy;
    cutefish::ui::DialogButton* m_use;
};

// The generator dropped down from a control, on the menus' glass. Each
// opening asks for a fresh password (regenerateRequested); Use Password
// closes it.
class GeneratorPopup
{
public:
    GeneratorPopup();
    ~GeneratorPopup();

    GeneratorPopup(const GeneratorPopup&) = delete;
    GeneratorPopup& operator=(const GeneratorPopup&) = delete;

    GeneratorView& view() const { return *m_view; }

    void popupFor(cutefish::ui::View* anchor);
    void close();
    bool isOpen() const;
    // The popup while open.
    cutefish::ui::Window* window() const;

    std::function<void()> onClosed;

private:
    std::unique_ptr<cutefish::ui::DropDownPopup> m_popup;
    GeneratorView* m_view;
    cutefish::base::Subscription m_used;
};

} // namespace passwords::ui
