// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/keyringprompter.h"

#include "shell/keyringsetup.h"
#include "shell/services.h"
#include "shell/unlockprompt.h"

#include "app/session.h"
#include "ui/browserprompt.h"

#include "base/event_loop.h"
#include "base/i18n.h"

#include <memory>
#include <vector>

using cutefish::i18n::format;
using cutefish::i18n::tr;
using cutefish::i18n::trn;

namespace passwords::shell {

struct KeyringPrompter::Access
{
    std::unique_ptr<ui::PromptDialog> dialog;
    std::function<void(secrets::AccessDecision)> done;
    cutefish::base::Subscription answered;
};

ProgramName programName(const secrets::Program& program)
{
    using Kind = secrets::Program::Kind;
    ProgramName shown;
    const std::string helper = baseName(program.helper);
    switch (program.kind) {
    case Kind::Unknown:
        shown.name = tr("An app");
        if (!helper.empty())
            shown.notes.push_back(format(tr("Through {helper}"), {{"helper", program.helper}}));
        break;
    case Kind::Executable:
    case Kind::Script:
        shown.name = baseName(program.path);
        shown.notes.push_back(program.path);
        if (!helper.empty())
            shown.notes.push_back(format(tr("Through {helper}"), {{"helper", program.helper}}));
        break;
    case Kind::Terminal:
        shown.name = format(tr("{helper} (run from {terminal})"),
                            {{"helper", helper}, {"terminal", baseName(program.path)}});
        shown.notes.push_back(program.helper);
        break;
    case Kind::Service:
        shown.name = format(tr("{helper} (run by {unit})"), {{"helper", helper}, {"unit", program.path}});
        shown.notes.push_back(program.helper);
        break;
    case Kind::App:
        shown.name = program.path;
        break;
    }
    return shown;
}

ui::PromptContent accessPromptContent(const secrets::AccessRequest& request)
{
    using Purpose = secrets::AccessRequest::Purpose;
    const ProgramName program = programName(request.caller.program);
    const bool known = request.caller.program.kind != secrets::Program::Kind::Unknown;
    ui::PromptContent content;
    content.kind = ui::PromptContent::Kind::AppAccess;
    const std::string item = request.items.empty() ? std::string() : request.items.front().label;
    if (request.items.size() == 1) {
        const std::string name = item.empty() ? std::string(tr("Untitled")) : item;
        const char* pattern = request.purpose == Purpose::Change   ? tr("{app} wants to change “{item}”")
                              : request.purpose == Purpose::Delete ? tr("{app} wants to delete “{item}”")
                                                                   : tr("{app} wants to use “{item}”");
        content.title = format(pattern, {{"app", program.name}, {"item", name}});
    } else {
        const uint64_t count = request.items.size();
        const std::string pattern =
            request.purpose == Purpose::Change   ? trn("{app} wants to change {n} item", "{app} wants to change {n} items", count)
            : request.purpose == Purpose::Delete ? trn("{app} wants to delete {n} item", "{app} wants to delete {n} items", count)
                                                 : trn("{app} wants to use {n} item", "{app} wants to use {n} items", count);
        content.title = format(pattern, {{"app", program.name}});
        for (const secrets::AccessRequest::Item& entry : request.items)
            content.items.push_back(entry.label);
    }
    content.notes = program.notes;
    if (!known)
        content.message = tr("This app cannot be told apart from others, so it is asked each time.");
    else if (request.items.size() > 1)
        content.message = request.purpose == Purpose::Read
                              ? tr("Other apps stored these. Always Allow lets this app use them from now on.")
                              : tr("Other apps stored these. Always Allow lets this app use and change them from now "
                                   "on.");
    else
        content.message = request.purpose == Purpose::Read
                              ? tr("Another app stored this. Always Allow lets this app use it from now on.")
                              : tr("Another app stored this. Always Allow lets this app use and change it from now "
                                   "on.");
    content.cancelText = tr("Deny");
    content.confirmText = tr("Allow Once");
    if (known)
        content.alternativeText = tr("Always Allow");
    return content;
}

std::string askerName(const secrets::UnlockRequest& request)
{
    if (!request.appId.empty())
        return request.appId;
    return baseName(request.caller.executable);
}

KeyringPrompter::KeyringPrompter(Services& services, UnlockPrompt& card, std::string iconName)
    : m_services(services)
    , m_card(card)
    , m_iconName(std::move(iconName))
{
}

KeyringPrompter::~KeyringPrompter()
{
    if (m_access)
        m_access->answered.reset();
}

ui::PromptDialog* KeyringPrompter::accessPrompt() const
{
    return m_access ? m_access->dialog.get() : nullptr;
}

secrets::PromptHandle KeyringPrompter::access(const secrets::AccessRequest& request,
                                              std::function<void(secrets::AccessDecision)> done)
{
    if ((quitting && quitting()) || m_services.session.state() != app::State::Unlocked) {
        done(secrets::AccessDecision::Deny);
        return {};
    }
    auto access = std::make_shared<Access>();
    access->dialog = std::make_unique<ui::PromptDialog>(accessPromptContent(request), m_iconName);
    access->done = std::move(done);
    std::weak_ptr<Access> weak = access;
    access->answered = access->dialog->answered.connect([this, weak](const ui::PromptAnswer& answer) {
        std::shared_ptr<Access> held = weak.lock();
        if (!held || held != m_access)
            return;
        // The dialog is answering from its own event: it goes after.
        m_access.reset();
        if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
            loop->post([held] {});
        std::function<void(secrets::AccessDecision)> callback = std::move(held->done);
        if (!callback)
            return;
        if (!answer.accepted)
            callback(secrets::AccessDecision::Deny);
        else
            callback(answer.alternative ? secrets::AccessDecision::AlwaysAllow : secrets::AccessDecision::AllowOnce);
    });
    m_access = access;
    access->dialog->show();
    return secrets::PromptHandle([this, weak] {
        std::shared_ptr<Access> held = weak.lock();
        if (!held || held != m_access)
            return;
        held->answered.reset();
        held->done = nullptr;
        held->dialog->close();
        m_access.reset();
        if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
            loop->post([held] {});
    });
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
        const std::string path = request.appId.empty() ? request.caller.executable : std::string();
        if (!m_card.show(UnlockReason{UnlockReason::Asker::App, name, path})) {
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
