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
class Label;
class TextField;
class ThemeIcon;
}

namespace passwords::ui {

class GlyphButton;
class LinkLabel;
class LockBadge;
class UnlockForm;

// What the window shows while the database is locked: the application's
// icon with a lock on it, that it is locked, whose password unlocks it (the
// file's path in the sentence's tooltip), the password and Unlock. Return
// in the field unlocks. More Options reveals the key file, the hardware key
// and opening another database in place; they show without it while a key
// file or hardware key is set, or the hardware key waits for a touch.
// While the hardware key waits for a touch the line under the field says
// so, with Cancel.
//
// While a key is kept for the system's authentication, it offers that
// alone: Unlock, which asks the system, and Use Password Instead, which
// shows the form.
// Names: "unlock:icon", "unlock:badge", "unlock:name" (the heading),
// "unlock:path" (the sentence), "unlock:password", "unlock:moreOptions",
// "unlock:keyFile" (choose), "unlock:keyFileName", "unlock:clearKeyFile",
// "unlock:hardwareKey" (choose), "unlock:hardwareKeyName",
// "unlock:clearHardwareKey", "unlock:error", "unlock:hint", "unlock:busy",
// "unlock:cancelTouch", "unlock:submit", "unlock:other", "unlock:quick"
// (Unlock with the system's authentication), "unlock:usePassword".
class UnlockView : public cutefish::ui::View
{
public:
    UnlockView();
    ~UnlockView() override;

    // The application's icon, by its theme name or path.
    void setIconSource(std::string source);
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
    // Offers unlocking with the system's authentication in place of the
    // form, or no longer does.
    void setQuickUnlock(bool offered);
    bool isQuickUnlockShown() const { return m_quickShown; }
    // The key file, the hardware key and opening another database, as
    // More Options reveals them; reset() hides them again.
    void showMoreOptions();
    bool areOptionsShown() const;
    // The form in place of the system's authentication, as Use Password
    // Instead shows it.
    void showPasswordForm();
    // While the system asks for the user's password: Unlock waits, and Use
    // Password Instead still withdraws the question.
    void setAuthorizing(bool authorizing);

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
    // The password field, or Unlock while that is offered in its place.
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
    // Unlock, with the system's authentication.
    cutefish::base::Signal<> quickUnlockRequested;
    // Use Password Instead; the form is shown already.
    cutefish::base::Signal<> passwordInsteadRequested;

protected:
    void layout() override;
    // Return on Unlock, where a form's default button would take it.
    bool keyPress(const cutefish::ui::KeyEvent& event) override;
    void paint(cutefish::ui::Painter& painter) override;

private:
    void updateState();
    void layoutStatus(double y, double width, double wideLeft, double wide);
    // Returns the height taken.
    double layoutOptions(double y, double width, double inner);

    std::string m_keyFile;
    std::optional<hardware::KeySlot> m_hardwareKey;
    std::string m_hardwareKeyLabel;
    bool m_hardwareKeysAvailable = false;
    bool m_waitingForTouch = false;
    bool m_quickShown = false;
    bool m_authorizing = false;
    bool m_optionsRevealed = false;
    std::string m_databaseName;
    std::string m_databasePath;
    cutefish::ui::ThemeIcon* m_icon;
    LockBadge* m_badge;
    cutefish::ui::Label* m_name;
    cutefish::ui::Label* m_path;
    cutefish::ui::Label* m_hint;
    std::unique_ptr<UnlockForm> m_form;
    LinkLabel* m_moreOptions;
    LinkLabel* m_chooseKeyFile;
    cutefish::ui::Label* m_keyFileName;
    GlyphButton* m_clearKeyFile;
    LinkLabel* m_chooseHardwareKey;
    cutefish::ui::Label* m_hardwareKeyName;
    GlyphButton* m_clearHardwareKey;
    LinkLabel* m_cancelTouch;
    LinkLabel* m_other;
    cutefish::ui::DialogButton* m_quickUnlock;
    LinkLabel* m_usePassword;
};

} // namespace passwords::ui
