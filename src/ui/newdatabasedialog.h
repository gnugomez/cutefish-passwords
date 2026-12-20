// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "ui/hardwarekeydialog.h"

#include "base/signal.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::ui {
class DialogWindow;
class Window;
}

namespace passwords::ui {

// Asks for a new database's name and its password, twice, with how strong
// the password is. Create, or Return in the last field, accepts once the
// name is not blank and both passwords are the same and not empty; Escape
// or Cancel rejects. Where hardware keys can be used, a switch adds one,
// chosen among those plugged in; Create then needs one chosen. Names:
// "newDatabase:name", "newDatabase:place", "newDatabase:password",
// "newDatabase:confirm", "newDatabase:strength",
// "newDatabase:strengthLabel", "newDatabase:problem",
// "newDatabase:useHardwareKey", "newDatabase:hardwareKey",
// "newDatabase:noHardwareKey", "newDatabase:cancel", "newDatabase:create".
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

    // Without, no hardware key is offered.
    void setHardwareKeysAvailable(bool available);
    // The keys and slots to offer, also while shown.
    void setHardwareKeyChoices(std::vector<KeyChoice> choices);
    // The one chosen when the dialog was accepted; nullopt for none.
    const std::optional<hardware::KeySlot>& hardwareKey() const { return m_hardwareKey; }

    void show();
    void close();
    bool isOpen() const;
    cutefish::ui::Window* window() const;

    // The name, trimmed, and the password; the dialog has closed.
    cutefish::base::Signal<std::string, std::string> accepted;
    cutefish::base::Signal<> rejected;
    // The hardware key switch went on: the caller lists the keys.
    cutefish::base::Signal<> hardwareKeysWanted;

private:
    class Content;

    void finish(bool accept);

    cutefish::ui::Window* m_parent;
    std::string m_place;
    std::string m_name;
    bool m_hardwareKeysAvailable = false;
    std::vector<KeyChoice> m_choices;
    std::optional<hardware::KeySlot> m_hardwareKey;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    Content* m_content = nullptr;
};

} // namespace passwords::ui
