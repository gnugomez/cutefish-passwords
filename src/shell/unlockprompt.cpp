// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/unlockprompt.h"

#include "shell/services.h"
#include "shell/texts.h"

#include "app/preferences.h"
#include "ui/browserprompt.h"

#include "base/event_loop.h"
#include "base/i18n.h"

using cutefish::i18n::tr;

namespace passwords::shell {

UnlockPrompt::UnlockPrompt(Services& services, std::string iconName)
    : m_services(services)
    , m_iconName(std::move(iconName))
{
    app::Session& session = m_services.session;
    m_subscriptions.push_back(session.stateChanged.connect([this](app::State state) { stateChanged(state); }));
    m_subscriptions.push_back(session.unlockFailed.connect([this](app::UnlockError error) {
        if (!m_prompt)
            return;
        const bool hardwareKey = m_services.preferences.hardwareKey(m_services.session.databasePath()).has_value();
        // Nothing was wrong with the password: it stays for another try.
        if (app::isHardwareKeyError(error) && error != app::UnlockError::HardwareKeyOther) {
            m_prompt->setBusy(false);
            m_prompt->showNotice(unlockErrorText(error, hardwareKey));
        } else {
            m_prompt->showError(unlockErrorText(error, hardwareKey));
        }
    }));
    m_subscriptions.push_back(session.touchChanged.connect([this](bool waiting) {
        if (m_prompt && m_services.session.state() == app::State::Unlocking)
            m_prompt->showNotice(waiting ? touchKeyText() : std::string());
    }));
}

UnlockPrompt::~UnlockPrompt()
{
    m_promptSubscriptions.clear();
    m_prompt.reset();
}

bool UnlockPrompt::show(const UnlockReason& reason)
{
    if (m_prompt)
        return true;
    app::Session& session = m_services.session;
    if (session.state() != app::State::Locked)
        return false;

    ui::PromptContent content;
    content.site = session.fileName();
    if (reason.asker == UnlockReason::Asker::Browser) {
        content.title = tr("Unlock to Fill In");
        content.message = tr("A browser asks for your logins. Enter the database’s password to let it continue.");
    } else {
        content.title = tr("Unlock for an App");
        content.client = reason.name;
        if (!reason.path.empty() && reason.path != reason.name)
            content.notes.push_back(reason.path);
        content.message = tr("An app asks for a secret it keeps here. Enter the database’s password to let it "
                             "continue.");
    }
    content.hasPassword = true;
    content.confirmText = tr("Unlock");
    m_prompt = std::make_unique<ui::PromptDialog>(std::move(content), m_iconName);
    m_promptSubscriptions.push_back(m_prompt->passwordEntered.connect([this](std::string password) {
        if (!m_services.session.unlock(rememberedCredentials(m_services, std::move(password))) && m_prompt)
            m_prompt->setBusy(false);
    }));
    m_promptSubscriptions.push_back(m_prompt->answered.connect([this](const ui::PromptAnswer&) {
        m_services.session.cancelHardwareKey();
        close();
        declined.emit();
    }));
    m_prompt->show();
    return true;
}

void UnlockPrompt::close()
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

void UnlockPrompt::stateChanged(app::State state)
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
