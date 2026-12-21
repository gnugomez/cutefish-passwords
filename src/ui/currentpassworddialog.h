// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/signal.h"

#include <memory>
#include <string>

namespace cutefish::ui {
class DialogWindow;
class Window;
}

namespace passwords::ui {

// Asks for the password the database opens with now before a change of
// what protects it, in the Change Password dialog's style: what is about
// to change, one password field, Cancel and the confirming button. The
// confirming button, or Return, asks once something is typed; the dialog
// then waits for the caller, which closes it or shows a problem. Escape or
// Cancel rejects. Names: "currentPassword:message",
// "currentPassword:password", "currentPassword:problem",
// "currentPassword:cancel", "currentPassword:confirm".
class CurrentPasswordDialog
{
public:
    struct Options
    {
        std::string title;
        // What happens once the password is given.
        std::string message;
        std::string confirmText;
    };

    CurrentPasswordDialog(cutefish::ui::Window* parent, Options options);
    ~CurrentPasswordDialog();

    CurrentPasswordDialog(const CurrentPasswordDialog&) = delete;
    CurrentPasswordDialog& operator=(const CurrentPasswordDialog&) = delete;

    void show();
    // Empties the field and closes without answering.
    void close();
    bool isOpen() const;
    cutefish::ui::Window* window() const;

    // In the destructive colour under the field, which is selected, until
    // the next change of the field.
    void showProblem(std::string text);

    // The password typed; the dialog stays open.
    cutefish::base::Signal<std::string> accepted;
    // The dialog has closed.
    cutefish::base::Signal<> rejected;

private:
    class Content;

    void accept();
    void reject();

    cutefish::ui::Window* m_parent;
    Options m_options;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    Content* m_content = nullptr;
};

} // namespace passwords::ui
