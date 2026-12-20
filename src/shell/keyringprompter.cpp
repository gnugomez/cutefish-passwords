// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/keyringprompter.h"

#include "shell/keyringsetup.h"
#include "shell/services.h"
#include "shell/unlockprompt.h"

#include "app/session.h"

#include <memory>
#include <vector>

namespace passwords::shell {

std::string askerName(const secrets::UnlockRequest& request)
{
    if (!request.appId.empty())
        return request.appId;
    return baseName(request.caller.executable);
}

KeyringPrompter::KeyringPrompter(Services& services, UnlockPrompt& card)
    : m_services(services)
    , m_card(card)
{
}

secrets::PromptHandle KeyringPrompter::unlock(const secrets::UnlockRequest& request, std::function<void(bool)> done)
{
    app::Session& session = m_services.session;
    if (session.state() == app::State::Unlocked) {
        done(true);
        return {};
    }
    if (session.state() == app::State::NoDatabase || (quitting && quitting())) {
        done(false);
        return {};
    }

    struct Pending
    {
        std::function<void(bool)> done;
        std::vector<cutefish::base::Subscription> subscriptions;
        bool ownsCard = false;
    };
    auto pending = std::make_shared<Pending>();
    pending->done = std::move(done);
    std::weak_ptr<Pending> weak = pending;
    auto answer = [weak](bool unlocked) {
        const std::shared_ptr<Pending> held = weak.lock();
        if (!held || !held->done)
            return;
        std::function<void(bool)> callback = std::move(held->done);
        held->done = nullptr;
        held->subscriptions.clear();
        callback(unlocked);
    };

    pending->subscriptions.push_back(session.stateChanged.connect([answer](app::State state) {
        if (state == app::State::Unlocked)
            answer(true);
        else if (state == app::State::NoDatabase)
            answer(false);
    }));

    const std::string name = askerName(request);
    // Unlocking in the window already, or the form in front: no second form.
    const bool windowAsks = session.state() == app::State::Unlocking || (inWindow && inWindow(name));
    if (!windowAsks) {
        if (!m_card.isOpen())
            pending->ownsCard = true;
        if (!m_card.show(UnlockReason{UnlockReason::Asker::App, name})) {
            answer(false);
            return {};
        }
        pending->subscriptions.push_back(m_card.declined.connect([answer] { answer(false); }));
        pending->subscriptions.push_back(m_card.closed.connect([this, answer] {
            answer(m_services.session.state() == app::State::Unlocked);
        }));
    }

    return secrets::PromptHandle([this, pending] {
        const bool waiting = static_cast<bool>(pending->done);
        pending->done = nullptr;
        pending->subscriptions.clear();
        if (waiting && pending->ownsCard)
            m_card.close();
    });
}

} // namespace passwords::shell
