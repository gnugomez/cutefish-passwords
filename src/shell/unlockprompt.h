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

// Who waits for the database: a browser, or a program that keeps its
// secrets in the keyring.
struct UnlockReason
{
    enum class Asker {
        Browser,
        App,
    };

    Asker asker = Asker::Browser;
    // For an app: its executable's name, shown for information only; empty
    // when unknown.
    std::string name;
    // And the executable's full path, under the name.
    std::string path;
};

// The locked database's unlock for whatever is waiting for it: one prompt
// of the same kind as the browsers' questions, with the password field
// only, however many ask. A wrong password is told of in the prompt, which
// stays; the right one closes it, and whoever waited is told by the
// session. The key file and hardware key remembered for the database are
// used with the password, as the unlock view does; while the key waits for
// a touch, or for being plugged in, the prompt says so.
//
// While a key is kept for the system's authentication, the system is asked
// instead and no prompt of ours shows: dismissing the system's dialog
// counts as declining, and a denial, or a system that cannot ask, brings
// the password prompt.
class UnlockPrompt
{
public:
    UnlockPrompt(Services& services, std::string iconName);
    ~UnlockPrompt();

    UnlockPrompt(const UnlockPrompt&) = delete;
    UnlockPrompt& operator=(const UnlockPrompt&) = delete;

    // Shows the prompt while the database is locked, or asks the system,
    // or keeps the one showing, whose text stays that of the first asker;
    // false when there is none.
    bool show(const UnlockReason& reason = {});
    void close();
    // The prompt shows, or the system is asked.
    bool isOpen() const { return m_prompt != nullptr || m_authorizing; }
    bool isAuthorizing() const { return m_authorizing; }
    ui::PromptDialog* prompt() const { return m_prompt.get(); }

    // The user dismissed the prompt.
    cutefish::base::Signal<> declined;
    // The prompt went, whatever the reason: after declined, after the
    // unlock, or closed.
    cutefish::base::Signal<> closed;

private:
    void showPrompt(const UnlockReason& reason);
    void stateChanged(app::State state);
    void quickUnlockFinished(app::QuickUnlockResult result);
    // What the system's authentication left to say in the prompt.
    void quickUnlockFailed(std::string message, bool error);

    Services& m_services;
    std::string m_iconName;
    std::unique_ptr<ui::PromptDialog> m_prompt;
    // The system is asked, or the kept key unlocks, for this prompt.
    bool m_authorizing = false;
    UnlockReason m_reason;
    std::vector<cutefish::base::Subscription> m_promptSubscriptions;
    std::vector<cutefish::base::Subscription> m_subscriptions;
};

} // namespace passwords::shell
