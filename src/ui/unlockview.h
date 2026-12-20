// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/signal.h"
#include "ui/view.h"

#include <memory>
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
class UnlockForm;

// What the window shows while the database is locked: that it is, whose
// password unlocks it (the file's path in the sentence's tooltip), the
// password, an optional key file, and Unlock. Return in the field unlocks.
// Names: "unlock:name" (the heading), "unlock:path" (the sentence),
// "unlock:password", "unlock:keyFile" (choose), "unlock:keyFileName",
// "unlock:clearKeyFile", "unlock:error", "unlock:hint", "unlock:busy",
// "unlock:submit", "unlock:other".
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
    bool isBusy() const;
    // A failed attempt: the password cleared and focused, and the message,
    // with a quieter line under it when there is more to say.
    void showError(std::string message, std::string hint = {});
    // Back to a fresh form: no password, no message, not busy.
    void reset();
    void focusPassword();

    void retranslate();

    cutefish::ui::TextField* passwordField() const;

    // The password and the key file's path, empty for none.
    cutefish::base::Signal<std::string, std::string> unlockRequested;
    // The user wants to pick a key file; the caller asks and calls setKeyFile.
    cutefish::base::Signal<> chooseKeyFileRequested;
    cutefish::base::Signal<> openOtherRequested;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    void updateState();

    std::string m_keyFile;
    std::string m_databaseName;
    std::string m_databasePath;
    cutefish::ui::Icon* m_glyph;
    cutefish::ui::Label* m_name;
    cutefish::ui::Label* m_path;
    cutefish::ui::Label* m_hint;
    std::unique_ptr<UnlockForm> m_form;
    LinkLabel* m_chooseKeyFile;
    cutefish::ui::Label* m_keyFileName;
    GlyphButton* m_clearKeyFile;
    LinkLabel* m_other;
};

} // namespace passwords::ui
