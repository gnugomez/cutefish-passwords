// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <functional>
#include <string>

namespace cutefish::ui {
class BusyIndicator;
class DialogButton;
class Label;
class TextField;
class View;
}

namespace passwords::ui {

// The parts of every unlock form and how they behave together: the password
// field, the line under it with the message or the busy indicator, and
// Unlock. Return in the field submits. The view holding them lays them out.
// Named "<prefix>:password", "<prefix>:error", "<prefix>:busy" and
// "<prefix>:submit".
class UnlockForm
{
public:
    UnlockForm(cutefish::ui::View& parent, const std::string& prefix);

    cutefish::ui::TextField* password() const { return m_password; }
    cutefish::ui::Label* error() const { return m_error; }
    cutefish::ui::BusyIndicator* busy() const { return m_busy; }
    cutefish::ui::DialogButton* submit() const { return m_submit; }

    // An empty password may unlock, as with a key file.
    void setAllowsEmpty(bool allows);
    // While the key is derived: the field and Unlock disabled, the
    // indicator turning.
    void setBusy(bool busy);
    bool isBusy() const { return m_isBusy; }
    // A failed attempt: the password cleared and focused, and the message.
    void showError(std::string message);
    // A message that is not an error, such as what the hardware key needs:
    // the password stays. While busy it takes the indicator's place.
    void showNotice(std::string message);
    void clearNotice();
    bool hasNotice() const { return !m_notice.empty(); }
    // Back to a fresh form: no password, no message, not busy.
    void reset();
    void focus();
    void retranslate();

    // The password, when the form may be submitted.
    std::function<void(const std::string& password)> onSubmit;
    // After anything the holder lays out or enables along with the form.
    std::function<void()> onStateChanged;

private:
    void submitIfReady();
    void update();

    cutefish::ui::TextField* m_password;
    cutefish::ui::Label* m_error;
    cutefish::ui::BusyIndicator* m_busy;
    cutefish::ui::DialogButton* m_submit;
    bool m_isBusy = false;
    bool m_allowsEmpty = false;
    std::string m_notice;
};

} // namespace passwords::ui
