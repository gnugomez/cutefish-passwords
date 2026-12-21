// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/keyringprompter.h"

#include "shell/keyringsetup.h"
#include "app/display_text.h"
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

namespace {

// How much of a name or a path a card shows.
constexpr size_t kNameLength = 64;
constexpr size_t kPathLength = 160;

std::string shownPath(const std::string& path)
{
    return app::displayText(path, kPathLength);
}

std::string shownName(const std::string& name)
{
    return app::displayText(name, kNameLength);
}

} // namespace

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
    const std::string helper = shownName(baseName(program.helper));
    switch (program.kind) {
    case Kind::Unknown:
        shown.name = tr("An app");
        if (!helper.empty())
            shown.notes.push_back(format(tr("Through {helper}"), {{"helper", shownPath(program.helper)}}));
        break;
    case Kind::Executable:
    case Kind::Script:
        shown.name = shownName(baseName(program.path));
        shown.notes.push_back(shownPath(program.path));
        if (!helper.empty())
            shown.notes.push_back(format(tr("Through {helper}"), {{"helper", shownPath(program.helper)}}));
        break;
    case Kind::Terminal:
        shown.name = format(tr("{helper} (run from {terminal})"),
                            {{"helper", helper}, {"terminal", shownName(baseName(program.path))}});
        shown.notes.push_back(shownPath(program.helper));
        break;
    case Kind::Service:
        shown.name = format(tr("{helper} (run by {unit})"), {{"helper", helper}, {"unit", shownName(program.path)}});
        shown.notes.push_back(shownPath(program.helper));
        break;
    case Kind::App:
        shown.name = shownName(program.path);
        break;
    case Kind::Sandboxed:
        shown.name = format(tr("{app} (unverified)"), {{"app", shownName(program.path)}});
        shown.notes.push_back(tr("Sandboxed; the name is not checked"));
        break;
    }
    return shown;
}

ui::PromptContent accessPromptContent(const secrets::AccessRequest& request)
{
    using Purpose = secrets::AccessRequest::Purpose;
    const ProgramName program = programName(request.caller.program);
    // Only a program that can be remembered is offered Always Allow.
    const bool known = !secrets::programKey(request.caller.program).empty();
    ui::PromptContent content;
    content.kind = ui::PromptContent::Kind::AppAccess;
    const std::string item = request.items.empty() ? std::string() : shownName(request.items.front().label);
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
            content.items.push_back(shownName(entry.label));
    }
    content.notes = program.notes;
    // Always Allow keeps what was asked: reading, or reading, changing and
    // deleting (secrets/access.h).
    if (!known)
        content.message = tr("This app cannot be told apart from others, so it is asked each time.");
    else if (request.items.size() > 1)
        content.message = request.purpose == Purpose::Read
                              ? tr("Other apps stored these. Always Allow lets this app read them from now on, not "
                                   "change or delete them. This keeps apps apart; it can’t stop harmful software.")
                              : tr("Other apps stored these. Always Allow lets this app read, change and delete them "
                                   "from now on. This keeps apps apart; it can’t stop harmful software.");
    else
        content.message = request.purpose == Purpose::Read
                              ? tr("Another app stored this. Always Allow lets this app read it from now on, not "
                                   "change or delete it. This keeps apps apart; it can’t stop harmful software.")
                              : tr("Another app stored this. Always Allow lets this app read, change and delete it "
                                   "from now on. This keeps apps apart; it can’t stop harmful software.");
    content.cancelText = tr("Deny");
    content.confirmText = tr("Allow Once");
    if (known)
        content.alternativeText = tr("Always Allow");
    content.guardsInput = true;
    return content;
}

std::string askerName(const secrets::UnlockRequest& request)
{
    if (!request.appId.empty())
        return shownName(request.appId);
    if (request.caller.program.kind == secrets::Program::Kind::Sandboxed)
        return programName(request.caller.program).name;
    return shownName(baseName(request.caller.executable));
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
    access->dialog = std::make_unique<ui::PromptDialog>(accessPromptContent(request), m_iconName, m_services.timers);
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
        const bool sandboxed = !request.appId.empty()
                            || request.caller.program.kind == secrets::Program::Kind::Sandboxed;
        const std::string path = sandboxed ? std::string() : shownPath(request.caller.executable);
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
