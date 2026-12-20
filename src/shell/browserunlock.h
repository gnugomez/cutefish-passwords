// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/session.h"

#include "base/signal.h"

#include <memory>
#include <string>
#include <vector>

namespace passwords::ui {
class PromptDialog;
}

namespace passwords::shell {

struct Services;

// The locked database's unlock for a browser that asked for it: a prompt
// of the same kind as the browser's other questions, with the password
// field only. A wrong password is told of in the prompt, which stays; the
// right one closes it, and the browser, told that the database unlocked,
// carries on with what it was doing. The key file and hardware key
// remembered for the database are used with the password, as the unlock
// view does; while the key waits for a touch the prompt says so.
class BrowserUnlock
{
public:
    BrowserUnlock(Services& services, std::string iconName);
    ~BrowserUnlock();

    BrowserUnlock(const BrowserUnlock&) = delete;
    BrowserUnlock& operator=(const BrowserUnlock&) = delete;

    // Shows the prompt while the database is locked, or keeps the one
    // showing; false when there is none.
    bool show();
    void close();
    bool isOpen() const { return m_prompt != nullptr; }
    ui::PromptDialog* prompt() const { return m_prompt.get(); }

    // The user dismissed the prompt.
    cutefish::base::Signal<> declined;
    // The prompt went, whatever the reason.
    cutefish::base::Signal<> closed;

private:
    void stateChanged(app::State state);

    Services& m_services;
    std::string m_iconName;
    std::unique_ptr<ui::PromptDialog> m_prompt;
    std::vector<cutefish::base::Subscription> m_promptSubscriptions;
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::shell
