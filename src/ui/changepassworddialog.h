// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/signal.h"

#include <functional>
#include <memory>
#include <string>

namespace cutefish::ui {
class DialogWindow;
class Window;
}

namespace passwords::ui {

// Asks for the database's password now and a new one, twice, with how
// strong it is and a button that shows what is typed. Change, or Return in
// the last field, asks once both new passwords are the same and, unless a
// key file or hardware key also opens the database, not empty; the dialog
// then waits for the caller, which closes it or shows a problem. Escape or
// Cancel rejects. Names: "changePassword:message", "changePassword:current",
// "changePassword:password", "changePassword:confirm",
// "changePassword:reveal", "changePassword:strength",
// "changePassword:strengthLabel", "changePassword:problem",
// "changePassword:note", "changePassword:cancel", "changePassword:change".
class ChangePasswordDialog
{
public:
    struct Options
    {
        // The database has a password now, which is asked for first.
        bool asksCurrent = true;
        // A key file or hardware key also opens the database, so the new
        // password may be empty.
        bool allowsEmpty = false;
    };

    ChangePasswordDialog(cutefish::ui::Window* parent, Options options);
    ~ChangePasswordDialog();

    ChangePasswordDialog(const ChangePasswordDialog&) = delete;
    ChangePasswordDialog& operator=(const ChangePasswordDialog&) = delete;

    // The password's strength level as StrengthBar shows it, from 0 to 3;
    // unset shows no strength.
    std::function<int(const std::string& password)> strengthOf;

    void show();
    void close();
    bool isOpen() const;
    cutefish::ui::Window* window() const;

    // In the destructive colour in place of the strength, until the next
    // change of a field; the current password is selected when `current`.
    void showProblem(std::string text, bool current = false);
    // While the change is made: nothing can be typed or pressed.
    void setBusy(bool busy);
    bool isBusy() const { return m_busy; }

    // The current password (empty when not asked) and the new one; the
    // dialog stays open.
    cutefish::base::Signal<std::string, std::string> accepted;
    // The dialog has closed.
    cutefish::base::Signal<> rejected;

private:
    class Content;

    void accept();
    void reject();

    cutefish::ui::Window* m_parent;
    Options m_options;
    bool m_busy = false;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    Content* m_content = nullptr;
};

} // namespace passwords::ui
