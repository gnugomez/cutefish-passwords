// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "hardware/keys.h"

#include "base/signal.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace cutefish::ui {
class DialogWindow;
class Window;
}

namespace passwords::ui {

// A key and slot to offer, with its name as shown.
struct KeyChoice
{
    bool operator==(const KeyChoice&) const = default;

    hardware::KeySlot key;
    std::string label;
};

// Picks a hardware key and slot among those plugged in, or says that none
// is there and what one needs. Settings adds what losing the key means and
// a way to take the key off the database. Names: "hardwareKey:message",
// "hardwareKey:choice", "hardwareKey:none", "hardwareKey:warning",
// "hardwareKey:remove", "hardwareKey:cancel", "hardwareKey:confirm".
class HardwareKeyDialog
{
public:
    struct Options
    {
        std::string title;
        std::string message;
        std::string confirmText;
        // Under the choice; empty for none.
        std::string warning;
        // A destructive button at the start, to take the key off.
        bool offersRemoval = false;
    };

    HardwareKeyDialog(cutefish::ui::Window* parent, Options options);
    ~HardwareKeyDialog();

    HardwareKeyDialog(const HardwareKeyDialog&) = delete;
    HardwareKeyDialog& operator=(const HardwareKeyDialog&) = delete;

    // Also while shown, as keys are plugged in; the choice stays on the
    // same key where it can.
    void setChoices(std::vector<KeyChoice> choices);
    // Until the keys are listed: a sentence that they are being looked for.
    void setSearching(bool searching);

    void show();
    void close();
    bool isOpen() const;
    cutefish::ui::Window* window() const;

    // The dialog has closed by then.
    cutefish::base::Signal<hardware::KeySlot> accepted;
    cutefish::base::Signal<> removeRequested;
    cutefish::base::Signal<> rejected;

private:
    class Content;

    void finish(int answer);

    cutefish::ui::Window* m_parent;
    Options m_options;
    std::vector<KeyChoice> m_choices;
    bool m_searching = false;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    Content* m_content = nullptr;
};

} // namespace passwords::ui
