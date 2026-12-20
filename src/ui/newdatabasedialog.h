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

// Asks for a new database's name and its password, twice, with how strong
// the password is. Create, or Return in the last field, accepts once the
// name is not blank and both passwords are the same and not empty; Escape
// or Cancel rejects. Names: "newDatabase:name", "newDatabase:place",
// "newDatabase:password", "newDatabase:confirm", "newDatabase:strength",
// "newDatabase:strengthLabel", "newDatabase:problem", "newDatabase:cancel",
// "newDatabase:create".
class NewDatabaseDialog
{
public:
    // `place` is the file the database goes to, shown under the name.
    NewDatabaseDialog(cutefish::ui::Window* parent, std::string place, std::string name);
    ~NewDatabaseDialog();

    NewDatabaseDialog(const NewDatabaseDialog&) = delete;
    NewDatabaseDialog& operator=(const NewDatabaseDialog&) = delete;

    // The password's strength level as StrengthBar shows it, from 0 to 3;
    // unset shows no strength.
    std::function<int(const std::string& password)> strengthOf;

    void show();
    void close();
    bool isOpen() const;
    cutefish::ui::Window* window() const;

    // The name, trimmed, and the password; the dialog has closed.
    cutefish::base::Signal<std::string, std::string> accepted;
    cutefish::base::Signal<> rejected;

private:
    class Content;

    void finish(bool accept);

    cutefish::ui::Window* m_parent;
    std::string m_place;
    std::string m_name;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    Content* m_content = nullptr;
};

} // namespace passwords::ui
