// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "hardware/keys.h"

#include "base/signal.h"
#include "ui/view.h"

#include <memory>
#include <optional>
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
// password, an optional key file and hardware key, and Unlock. Return in
// the field unlocks. While the hardware key waits for a touch the line
// under the field says so, with Cancel.
// Names: "unlock:name" (the heading), "unlock:path" (the sentence),
// "unlock:password", "unlock:keyFile" (choose), "unlock:keyFileName",
// "unlock:clearKeyFile", "unlock:hardwareKey" (choose),
// "unlock:hardwareKeyName", "unlock:clearHardwareKey", "unlock:error",
// "unlock:hint", "unlock:busy", "unlock:cancelTouch", "unlock:submit",
// "unlock:other".
class UnlockView : public cutefish::ui::View
{
public:
    UnlockView();
    ~UnlockView() override;

    void setDatabase(std::string name, std::string path);
    // The key file to unlock with; empty for none.
    void setKeyFile(std::string path);
    const std::string& keyFile() const { return m_keyFile; }
    // The hardware key to unlock with, and its name as shown; nullopt for
    // none.
    void setHardwareKey(std::optional<hardware::KeySlot> key, std::string name = {});
    const std::optional<hardware::KeySlot>& hardwareKey() const { return m_hardwareKey; }
    // Without, no way to choose a hardware key is offered.
    void setHardwareKeysAvailable(bool available);

    // While the key is derived: the controls disabled and the indicator
    // turning; the indicator stops when it ends.
    void setBusy(bool busy);
    bool isBusy() const;
    // A failed attempt: the password cleared and focused, and the message,
    // with a quieter line under it when there is more to say.
    void showError(std::string message, std::string hint = {});
    // What the hardware key needs, as plugging it in: the password stays,
    // and the message is not an error.
    void showNotice(std::string message, std::string hint = {});
    // While busy: the hardware key waits for a touch.
    void setWaitingForTouch(bool waiting);
    bool isWaitingForTouch() const { return m_waitingForTouch; }
    // Back to a fresh form: no password, no message, not busy.
    void reset();
    void focusPassword();

    void retranslate();

    cutefish::ui::TextField* passwordField() const;

    // The password and the key file's path, empty for none.
    cutefish::base::Signal<std::string, std::string> unlockRequested;
    // The user wants to pick a key file; the caller asks and calls setKeyFile.
    cutefish::base::Signal<> chooseKeyFileRequested;
    // The same for a hardware key: the caller calls setHardwareKey.
    cutefish::base::Signal<> chooseHardwareKeyRequested;
    cutefish::base::Signal<> cancelTouchRequested;
    cutefish::base::Signal<> openOtherRequested;

protected:
    void layout() override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    void updateState();

    std::string m_keyFile;
    std::optional<hardware::KeySlot> m_hardwareKey;
    std::string m_hardwareKeyLabel;
    bool m_hardwareKeysAvailable = false;
    bool m_waitingForTouch = false;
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
    LinkLabel* m_chooseHardwareKey;
    cutefish::ui::Label* m_hardwareKeyName;
    GlyphButton* m_clearHardwareKey;
    LinkLabel* m_cancelTouch;
    LinkLabel* m_other;
};

} // namespace passwords::ui
