// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/browserunlock.h"

#include "shell/services.h"
#include "shell/texts.h"

#include "app/preferences.h"
#include "ui/browserprompt.h"

#include "base/event_loop.h"
#include "base/i18n.h"

using cutefish::i18n::tr;

namespace passwords::shell {

BrowserUnlock::BrowserUnlock(Services& services, std::string iconName)
    : m_services(services)
    , m_iconName(std::move(iconName))
{
    app::Session& session = m_services.session;
    m_subscriptions.push_back(session.stateChanged.connect([this](app::State state) { stateChanged(state); }));
    m_subscriptions.push_back(session.unlockFailed.connect([this](app::UnlockError error) {
        if (m_prompt)
            m_prompt->showError(unlockErrorText(error));
    }));
}

BrowserUnlock::~BrowserUnlock()
{
    m_promptSubscriptions.clear();
    m_prompt.reset();
}

bool BrowserUnlock::show()
{
    if (m_prompt)
        return true;
    app::Session& session = m_services.session;
    if (session.state() != app::State::Locked)
        return false;

    ui::PromptContent content;
    content.title = tr("Unlock to Fill In");
    content.site = session.fileName();
    content.message = tr("A browser asks for your logins. Enter the database’s password to let it continue.");
    content.hasPassword = true;
    content.confirmText = tr("Unlock");
    m_prompt = std::make_unique<ui::PromptDialog>(std::move(content), m_iconName);
    m_promptSubscriptions.push_back(m_prompt->passwordEntered.connect([this](std::string password) {
        app::Session& session = m_services.session;
        const std::string keyFile = m_services.preferences.keyFilePath(session.databasePath());
        std::optional<std::string> given;
        if (!password.empty() || keyFile.empty())
            given = std::move(password);
        if (!session.unlock(app::Credentials(std::move(given), keyFile)) && m_prompt)
            m_prompt->setBusy(false);
    }));
    m_promptSubscriptions.push_back(m_prompt->answered.connect([this](const ui::PromptAnswer&) {
        close();
        declined.emit();
    }));
    m_prompt->show();
    return true;
}

void BrowserUnlock::close()
{
    if (!m_prompt)
        return;
    // The prompt may be answering from its own event: it goes after.
    std::shared_ptr<ui::PromptDialog> going(std::move(m_prompt));
    auto subscriptions = std::make_shared<std::vector<cutefish::base::Subscription>>(std::move(m_promptSubscriptions));
    m_promptSubscriptions.clear();
    going->close();
    if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
        loop->post([going, subscriptions] {});
    closed.emit();
}

void BrowserUnlock::stateChanged(app::State state)
{
    if (!m_prompt)
        return;
    switch (state) {
    case app::State::Unlocking:
        m_prompt->setBusy(true);
        break;
    case app::State::Locked:
        break;
    case app::State::NoDatabase:
    case app::State::Unlocked:
        close();
        break;
    }
}

} // namespace passwords::shell
