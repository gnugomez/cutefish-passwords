// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/signal.h"
#include "ui/view.h"

#include <string>

namespace cutefish::ui {
class BusyIndicator;
class DialogButton;
class Icon;
class Label;
class TextField;
}

namespace passwords::ui {

class GlyphButton;
class LinkLabel;

// What the window shows while the database is locked: its name and file, the
// password, an optional key file, and Unlock. Return in the field unlocks.
// Names: "unlock:name", "unlock:path", "unlock:password", "unlock:keyFile"
// (choose), "unlock:keyFileName", "unlock:clearKeyFile", "unlock:error",
// "unlock:busy", "unlock:submit", "unlock:other".
class UnlockView : public cutefish::ui::View
{
public:
    UnlockView();
    ~UnlockView() override;

    void setDatabase(std::string name, std::string path);
    // The key file to unlock with; empty for none.
    void setKeyFile(std::string path);
    const std::string& keyFile() const { return m_keyFile; }

    // While the key is derived: the controls disabled and the indicator
    // turning; the indicator stops when it ends.
    void setBusy(bool busy);
    bool isBusy() const { return m_busy; }
    // A failed attempt: the password cleared and focused, and the message.
    void showError(std::string message);
    // Back to a fresh form: no password, no message, not busy.
    void reset();
    void focusPassword();

    void retranslate();

    cutefish::ui::TextField* passwordField() const { return m_password; }

    // The password and the key file's path, empty for none.
    cutefish::base::Signal<std::string, std::string> unlockRequested;
    // The user wants to pick a key file; the caller asks and calls setKeyFile.
    cutefish::base::Signal<> chooseKeyFileRequested;
    cutefish::base::Signal<> openOtherRequested;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    void submit();
    void updateState();

    std::string m_keyFile;
    bool m_busy = false;
    cutefish::ui::Icon* m_glyph;
    cutefish::ui::Label* m_name;
    cutefish::ui::Label* m_path;
    cutefish::ui::TextField* m_password;
    LinkLabel* m_chooseKeyFile;
    cutefish::ui::Label* m_keyFileName;
    GlyphButton* m_clearKeyFile;
    cutefish::ui::Label* m_error;
    cutefish::ui::BusyIndicator* m_busyIndicator;
    cutefish::ui::DialogButton* m_submit;
    LinkLabel* m_other;
};

} // namespace passwords::ui
