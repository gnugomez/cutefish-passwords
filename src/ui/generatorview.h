// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/generatoroptions.h"

#include "base/signal.h"
#include "ui/view.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace cutefish::ui {
class DialogButton;
class DropDownPopup;
class Label;
class RowComboBox;
class SegmentedControl;
class Switch;
class TextField;
class Window;
}

namespace passwords::ui {

class ClassPicker;
class GlyphButton;
class PasswordText;
class SettingRow;
class StrengthBar;

// The password generator's content: the password, how strong it is, whether
// it is made of words or of characters, the options of that kind, and Copy
// and Use Password. It makes no password itself: it tells what the user set
// and the caller answers with setPassword(). The last character class that
// is on stays on.
//
// Names: "generator:password", "generator:regenerate", "generator:strength",
// "generator:strengthLabel", "generator:entropy", "generator:kind" (Words
// and Characters), "generator:copy", "generator:use". For words:
// "generator:words" (the slider), "generator:wordsValue",
// "generator:wordList", "generator:separator" (a field), "generator:casing",
// "generator:add:<class>", "generator:hackerify", "generator:salt". For
// characters: "generator:length" (the slider), "generator:lengthValue",
// "generator:<class>", "generator:lookAlike", "generator:excluded" (a
// field). The classes are ClassPicker's.
class GeneratorView : public cutefish::ui::View
{
public:
    static constexpr double width = 360;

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
    // After heightForWidth() changed.
    std::function<void()> onHeightChanged;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;
    // Ctrl+C asks as Copy does.
    bool keyPress(const cutefish::ui::KeyEvent& event) override;

private:
    class SliderRow;

    void change(const GeneratorViewOptions& options);
    void updateControls();
    void showStrength();
    void tellHeight();
    double passwordHeight(double width) const;
    void requestCopy();
    std::vector<cutefish::ui::View*> shownRows() const;
    double rowHeight(const cutefish::ui::View* row) const;

    GeneratorViewOptions m_options;
    std::string m_password;
    int m_level = 0;
    double m_entropy = 0;
    double m_height = 0;
    PasswordText* m_text;
    GlyphButton* m_regenerate;
    StrengthBar* m_strength;
    cutefish::ui::Label* m_strengthLabel;
    cutefish::ui::Label* m_entropyLabel;
    cutefish::ui::SegmentedControl* m_kind;
    SliderRow* m_words;
    SettingRow* m_wordListRow;
    SettingRow* m_separatorRow;
    SettingRow* m_casingRow;
    SettingRow* m_addedRow;
    SettingRow* m_hackerifyRow;
    SettingRow* m_saltRow;
    cutefish::ui::RowComboBox* m_wordList;
    cutefish::ui::TextField* m_separator;
    cutefish::ui::RowComboBox* m_casing;
    ClassPicker* m_added;
    cutefish::ui::RowComboBox* m_hackerify;
    cutefish::ui::RowComboBox* m_salt;
    SliderRow* m_length;
    SettingRow* m_classesRow;
    SettingRow* m_lookAlikeRow;
    SettingRow* m_excludedRow;
    ClassPicker* m_classes;
    cutefish::ui::Switch* m_lookAlike;
    cutefish::ui::TextField* m_excluded;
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
