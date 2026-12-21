// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/unlockprompt.h"

#include "shell/services.h"
#include "shell/texts.h"

#include "app/preferences.h"
#include "ui/browserprompt.h"

#include "base/event_loop.h"
#include "base/i18n.h"

#include <utility>

using cutefish::i18n::tr;

namespace passwords::shell {

UnlockPrompt::UnlockPrompt(Services& services, std::string iconName)
    : m_services(services)
    , m_iconName(std::move(iconName))
{
    app::Session& session = m_services.session;
    m_subscriptions.push_back(session.stateChanged.connect([this](app::State state) { stateChanged(state); }));
    m_subscriptions.push_back(session.unlockFailed.connect([this](app::UnlockError error) {
        const bool kept = std::exchange(m_authorizing, false);
        if (kept) {
            const bool hardwareKey = m_services.preferences.hardwareKey(m_services.session.databasePath()).has_value();
            const bool keyError = app::isHardwareKeyError(error) && error != app::UnlockError::HardwareKeyOther;
            quickUnlockFailed(unlockErrorText(error, hardwareKey), !keyError);
            return;
        }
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
    m_subscriptions.push_back(session.quickUnlockFinished.connect(
        [this](app::QuickUnlockResult result) { quickUnlockFinished(result); }));
    m_subscriptions.push_back(session.keptKeyOutdated.connect([this] {
        if (std::exchange(m_authorizing, false))
            quickUnlockFailed(tr("The database’s password or key file was changed. Enter the new one."), true);
    }));
    m_subscriptions.push_back(session.quickUnlockChanged.connect([this] {
        // The kept key went while its card showed: the password it is.
        if (m_prompt && m_quickCard && !m_services.session.canQuickUnlock()) {
            dropPrompt();
            showPrompt(m_reason);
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
    if (isOpen())
        return true;
    app::Session& session = m_services.session;
    if (session.state() != app::State::Locked)
        return false;
    m_reason = reason;
    // The window may be asking the system already, at the user's click:
    // its answer serves here.
    if (session.isAuthorizing()) {
        m_authorizing = true;
        return true;
    }
    if (session.canQuickUnlock())
        showQuickCard(reason);
    else
        showPrompt(reason);
    return true;
}

ui::PromptContent UnlockPrompt::content(const UnlockReason& reason, bool quick) const
{
    const app::Session& session = m_services.session;
    ui::PromptContent content;
    content.site = session.fileName();
    if (reason.asker == UnlockReason::Asker::Browser) {
        content.title = tr("Unlock to Fill In");
        content.message = quick ? tr("A browser asks for your logins. Unlock with your system password to let it "
                                     "continue.")
                                : tr("A browser asks for your logins. Enter the database’s password to let it "
                                     "continue.");
    } else {
        content.title = tr("Unlock for an App");
        content.client = reason.name;
        if (!reason.path.empty() && reason.path != reason.name)
            content.notes.push_back(reason.path);
        content.message = quick ? tr("An app asks for a secret it keeps here. Unlock with your system password to "
                                     "let it continue.")
                                : tr("An app asks for a secret it keeps here. Enter the database’s password to let "
                                     "it continue.");
    }
    return content;
}

void UnlockPrompt::showQuickCard(const UnlockReason& reason)
{
    ui::PromptContent card = content(reason, true);
    card.confirmText = tr("Unlock…");
    // Without a field to type into, Return alone would raise the system's
    // dialog.
    card.guardsInput = true;
    m_quickCard = true;
    m_prompt = std::make_unique<ui::PromptDialog>(std::move(card), m_iconName, m_services.timers);
    m_promptSubscriptions.push_back(m_prompt->answered.connect([this](const ui::PromptAnswer& answer) {
        // The card has closed itself.
        dropPrompt();
        if (!answer.accepted) {
            closed.emit();
            declined.emit();
            return;
        }
        // Only now, at the user's click, is the system's dialog raised.
        if (m_services.session.quickUnlock())
            m_authorizing = true;
        else
            quickUnlockFailed({}, false);
    }));
    m_prompt->show();
}

void UnlockPrompt::showPrompt(const UnlockReason& reason)
{
    ui::PromptContent content = this->content(reason, false);
    content.hasPassword = true;
    content.confirmText = tr("Unlock");
    m_quickCard = false;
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
}

void UnlockPrompt::quickUnlockFinished(app::QuickUnlockResult result)
{
    if (!m_authorizing)
        return;
    switch (result) {
    case app::QuickUnlockResult::Unlocking:
        break;
    case app::QuickUnlockResult::Cancelled:
        m_authorizing = false;
        closed.emit();
        declined.emit();
        break;
    case app::QuickUnlockResult::Denied:
        m_authorizing = false;
        quickUnlockFailed(tr("Your system password wasn’t accepted. Enter the database’s password instead."), true);
        break;
    case app::QuickUnlockResult::Unavailable:
        m_authorizing = false;
        quickUnlockFailed({}, false);
        break;
    }
}

void UnlockPrompt::quickUnlockFailed(std::string message, bool error)
{
    if (m_services.session.state() != app::State::Locked) {
        closed.emit();
        return;
    }
    showPrompt(m_reason);
    if (message.empty())
        return;
    if (error)
        m_prompt->showError(std::move(message));
    else
        m_prompt->showNotice(std::move(message));
}

void UnlockPrompt::close()
{
    if (std::exchange(m_authorizing, false)) {
        m_services.session.cancelQuickUnlock();
        closed.emit();
        return;
    }
    if (!m_prompt)
        return;
    dropPrompt();
    closed.emit();
}

void UnlockPrompt::dropPrompt()
{
    if (!m_prompt)
        return;
    // The prompt may be answering from its own event: it goes after.
    std::shared_ptr<ui::PromptDialog> going(std::move(m_prompt));
    auto subscriptions = std::make_shared<std::vector<cutefish::base::Subscription>>(std::move(m_promptSubscriptions));
    m_promptSubscriptions.clear();
    m_quickCard = false;
    going->close();
    if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
        loop->post([going, subscriptions] {});
}

void UnlockPrompt::stateChanged(app::State state)
{
    if (m_authorizing && (state == app::State::Unlocked || state == app::State::NoDatabase)) {
        m_authorizing = false;
        closed.emit();
        return;
    }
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
