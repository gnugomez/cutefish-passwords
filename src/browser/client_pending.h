// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/client.h"

#include <utility>

// The question a client waits on; for the files that implement ClientSession.
namespace passwords::browser {

struct ClientSession::Pending
{
    uint64_t id = 0;
    std::string action;
    std::string requestId;
    PromptHandle handle;
    std::unique_ptr<app::Timer> timer;
    // Answers the request when the question is withdrawn by a timeout or a
    // new key exchange.
    std::function<void()> abandoned;
    // Runs when the question goes without the user's answer.
    std::function<void()> unanswered;
};

template<typename Decision, typename Start>
bool ClientSession::ask(const Request& request, std::chrono::milliseconds timeout, Start start,
                        std::function<void(Decision)> decided, std::function<void()> abandoned)
{
    if (m_pending || m_context.pendingPrompts >= m_context.policy.maxPendingPrompts
        || *m_peer->pendingPrompts >= m_context.policy.maxPendingPromptsPerPeer)
        return false;

    const uint64_t id = ++m_promptGeneration;
    m_pending = std::make_unique<Pending>();
    m_pending->id = id;
    m_pending->action = request.action;
    m_pending->requestId = request.requestId;
    m_pending->abandoned = std::move(abandoned);
    ++m_context.pendingPrompts;
    ++*m_peer->pendingPrompts;

    const std::weak_ptr<bool> alive = m_alive;
    auto done = [this, alive, id, decided = std::move(decided)](Decision decision) {
        if (alive.expired() || !m_pending || m_pending->id != id)
            return;
        finishPending();
        decided(std::move(decision));
    };
    PromptHandle handle = start(std::move(done));
    // The prompter may have answered already, and this client may be gone.
    if (alive.expired() || !m_pending || m_pending->id != id)
        return true;
    m_pending->handle = std::move(handle);
    if (m_context.policy.timers) {
        m_pending->timer = m_context.policy.timers();
        m_pending->timer->onTimeout = [this, alive, id] {
            if (!alive.expired() && m_pending && m_pending->id == id)
                abandonPending();
        };
        m_pending->timer->start(timeout);
    }
    return true;
}

} // namespace passwords::browser
