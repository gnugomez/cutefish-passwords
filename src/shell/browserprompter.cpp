// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "shell/browserprompter.h"

#include "browser/display_text.h"
#include "browser/peer_process.h"
#include "browser/public_suffix.h"
#include "browser/url_match.h"
#include "ui/browserprompt.h"

#include "base/event_loop.h"
#include "base/i18n.h"

#include <algorithm>

using cutefish::i18n::format;
using cutefish::i18n::tr;

namespace passwords::shell {

struct BrowserPrompter::Pending
{
    std::unique_ptr<ui::PromptDialog> dialog;
    cutefish::base::Subscription answered;
};

using browser::displayText;

static std::string hostOf(const std::string& url)
{
    const std::optional<browser::Url> parsed = browser::parseUrl(url);
    return parsed ? parsed->host : std::string();
}

static ui::PromptContent::Choice choice(const browser::EntrySummary& entry)
{
    return {displayText(entry.title), displayText(entry.userName), false};
}

// The program asking to pair, as /proc names it: lines that say who it is,
// and a warning when it is not the host relay. Never that it is a browser.
static void describeProgram(const browser::AssociationRequest& request, ui::PromptContent& content)
{
    const std::string parent = displayText(request.parentName, 60);
    if (request.program.empty()) {
        content.warning = tr("The program asking could not be identified.");
        return;
    }
    if (request.isHostRelay) {
        content.notes.push_back(parent.empty() ? std::string(tr("Through the browser relay"))
                                               : format(tr("Through the browser relay, started by “{parent}”"),
                                                        {{"parent", parent}}));
        return;
    }
    const std::string program = displayText(browser::fileName(request.program), 60);
    content.notes.push_back(parent.empty() ? format(tr("Asked by “{program}”"), {{"program", program}})
                                           : format(tr("Asked by “{program}”, started by “{parent}”"),
                                                    {{"program", program}, {"parent", parent}}));
    content.notes.push_back(displayText(request.program, 200));
    content.warning = tr("This is not the browser relay installed with Passwords.");
}

BrowserPrompter::BrowserPrompter(std::string iconName, app::TimerFactory timers)
    : m_iconName(std::move(iconName))
    , m_timers(std::move(timers))
{
}

BrowserPrompter::~BrowserPrompter()
{
    std::vector<std::shared_ptr<Pending>> pending = std::move(m_pending);
    for (const std::shared_ptr<Pending>& prompt : pending)
        prompt->answered.reset();
}

std::string BrowserPrompter::siteOf(const std::string& host) const
{
    if (m_suffixes) {
        if (std::optional<std::string> domain = m_suffixes->registrableDomain(host))
            return *domain;
    }
    return host;
}

browser::PromptHandle BrowserPrompter::ask(ui::PromptContent content,
                                           std::function<void(const ui::PromptAnswer&)> answer)
{
    content.guardsInput = true;
    auto pending = std::make_shared<Pending>();
    pending->dialog = std::make_unique<ui::PromptDialog>(std::move(content), m_iconName, m_timers);
    std::weak_ptr<Pending> weak = pending;
    const auto forget = [this](const std::shared_ptr<Pending>& prompt) {
        const auto found = std::find(m_pending.begin(), m_pending.end(), prompt);
        if (found == m_pending.end())
            return false;
        // The dialog may be answering from its own event: it goes after.
        std::shared_ptr<Pending> going = std::move(*found);
        m_pending.erase(found);
        if (cutefish::base::EventLoop* loop = cutefish::base::EventLoop::current())
            loop->post([going = std::move(going)] {});
        return true;
    };
    pending->answered = pending->dialog->answered.connect([weak, forget, answer = std::move(answer)](
                                                              const ui::PromptAnswer& reply) {
        std::shared_ptr<Pending> prompt = weak.lock();
        if (!prompt || !forget(prompt))
            return;
        answer(reply);
    });
    m_pending.push_back(pending);
    pending->dialog->show();
    return browser::PromptHandle([weak, forget] {
        if (std::shared_ptr<Pending> prompt = weak.lock()) {
            prompt->answered.reset();
            prompt->dialog->close();
            forget(prompt);
        }
    });
}

std::vector<ui::PromptDialog*> BrowserPrompter::prompts() const
{
    std::vector<ui::PromptDialog*> dialogs;
    for (const std::shared_ptr<Pending>& prompt : m_pending)
        dialogs.push_back(prompt->dialog.get());
    return dialogs;
}

browser::PromptHandle BrowserPrompter::associate(const browser::AssociationRequest& request,
                                                 std::function<void(browser::AssociationDecision)> done)
{
    // The extension proposes no name of its own: the first free one is.
    std::string name = tr("Browser");
    for (int number = 2; std::ranges::find(request.existingNames, name) != request.existingNames.end(); ++number)
        name = format(tr("Browser {number}"), {{"number", std::to_string(number)}});
    ui::PromptContent content;
    content.title = tr("Connect Browser");
    content.site = displayText(request.databaseName);
    describeProgram(request, content);
    content.message = tr("A program asks to connect to this database as a browser extension. Once connected, it "
                         "can ask for the logins and passkeys of the sites you visit, and each site still asks "
                         "you first. Name the browser to recognize it later; a name already in use replaces "
                         "that browser.");
    content.hasName = true;
    content.name = name;
    content.namePlaceholder = tr("Browser Name");
    content.confirmText = tr("Connect");
    // Typing meant for another window must never pair it.
    content.confirmsByPointerOnly = true;
    std::vector<std::string> existing = request.existingNames;
    return ask(std::move(content), [done = std::move(done), existing](const ui::PromptAnswer& answer) {
        browser::AssociationDecision decision;
        decision.accepted = answer.accepted;
        decision.name = displayText(answer.name, 256);
        // The message says a name in use replaces that browser.
        decision.replaceExisting = std::ranges::find(existing, decision.name) != existing.end();
        done(std::move(decision));
    });
}

browser::PromptHandle BrowserPrompter::allowAccess(const browser::AccessRequest& request,
                                                   std::function<void(browser::AccessDecision)> done)
{
    ui::PromptContent content;
    content.title = tr("Allow Access");
    content.client = displayText(request.client);
    const std::string host = displayText(request.pageHost.empty() ? hostOf(request.pageUrl) : request.pageHost);
    const std::string formHost = displayText(request.formHost);
    content.site = siteOf(host);
    content.host = formHost.empty() || formHost == host
                       ? host
                       : format(tr("{page}, sending to {form}"), {{"page", host}, {"form", formHost}});
    content.message = request.httpAuth ? tr("This site asks to sign in. Choose the logins it may use.")
                                       : tr("This site asks for your logins. Choose the ones it may fill in.");
    // Nothing is ticked: allowing takes a choice, even of the only one.
    for (const browser::EntrySummary& entry : request.entries)
        content.choices.push_back(choice(entry));
    content.rememberText = tr("Remember for this site");
    content.confirmText = tr("Allow");
    content.cancelText = tr("Deny");
    std::vector<model::Uuid> uuids;
    for (const browser::EntrySummary& entry : request.entries)
        uuids.push_back(entry.uuid);
    return ask(std::move(content), [done = std::move(done), uuids](const ui::PromptAnswer& answer) {
        browser::AccessDecision decision;
        if (answer.accepted) {
            for (const size_t index : answer.chosen)
                decision.allowed.push_back(uuids.at(index));
            decision.remember = answer.remember;
        }
        done(std::move(decision));
    });
}

browser::PromptHandle BrowserPrompter::saveLogin(const browser::SaveRequest& request, std::function<void(bool)> done)
{
    ui::PromptContent content;
    const std::string host = displayText(request.pageHost.empty() ? hostOf(request.pageUrl) : request.pageHost);
    content.site = siteOf(host);
    content.host = host;
    content.client = displayText(request.client);
    const std::string userName = displayText(request.userName);
    const std::string user = userName.empty() ? std::string(tr("no user name")) : userName;
    if (request.existing) {
        content.title = tr("Update Password");
        content.message = format(tr("Update the password of “{title}” for {user} with the one just used?"),
                                 {{"title", displayText(request.existing->title)}, {"user", user}});
        content.confirmText = tr("Update");
    } else {
        content.title = tr("Save Password");
        content.message = format(tr("Save the password for {user} in “{group}”?"),
                                 {{"user", user}, {"group", displayText(request.groupName)}});
        content.confirmText = tr("Save");
    }
    content.cancelText = tr("Not Now");
    return ask(std::move(content), [done = std::move(done)](const ui::PromptAnswer& answer) { done(answer.accepted); });
}

browser::PromptHandle BrowserPrompter::createGroup(const browser::GroupRequest& request, std::function<void(bool)> done)
{
    ui::PromptContent content;
    content.title = tr("Create Group");
    content.client = displayText(request.client);
    content.message = format(tr("The browser extension asks to create the group “{path}” for the logins it saves."),
                             {{"path", displayText(request.path)}});
    content.confirmText = tr("Create");
    return ask(std::move(content), [done = std::move(done)](const ui::PromptAnswer& answer) { done(answer.accepted); });
}

browser::PromptHandle BrowserPrompter::registerPasskey(const browser::PasskeyRegistrationRequest& request,
                                                       std::function<void(browser::PasskeyRegistrationDecision)> done)
{
    ui::PromptContent content;
    content.title = tr("Save Passkey");
    content.client = displayText(request.client);
    content.site = displayText(request.rpId);
    const std::string origin = hostOf(request.origin);
    content.host = displayText(origin.empty() ? request.origin : origin);
    const std::string user = displayText(request.userName.empty() ? request.userDisplayName : request.userName);
    if (request.excluded) {
        // Either answer only tells the page; nothing is saved.
        content.title = tr("Passkey Already Saved");
        content.message = format(tr("A passkey for {user} on this site is already saved in this database, so "
                                    "nothing new is saved. OK lets the site know."),
                                 {{"user", user}});
        content.confirmText = tr("OK");
        return ask(std::move(content), [done = std::move(done)](const ui::PromptAnswer& answer) {
            done({answer.accepted, std::nullopt});
        });
    }
    content.message = format(tr("Save a passkey for {user}? You can then sign in to this site with it, without a "
                                "password."),
                             {{"user", user}});
    if (!request.sameUser.empty()) {
        content.multipleChoice = false;
        content.choices.push_back({tr("New Entry"), {}, true});
        for (const browser::EntrySummary& entry : request.sameUser) {
            content.choices.push_back(choice(entry));
            content.choices.back().detail =
                    format(tr("Replaces the passkey for {user}"), {{"user", displayText(entry.userName)}});
        }
    }
    content.confirmText = tr("Save");
    std::vector<model::Uuid> uuids;
    for (const browser::EntrySummary& entry : request.sameUser)
        uuids.push_back(entry.uuid);
    return ask(std::move(content), [done = std::move(done), uuids](const ui::PromptAnswer& answer) {
        browser::PasskeyRegistrationDecision decision;
        decision.accepted = answer.accepted;
        if (answer.accepted && !answer.chosen.empty() && answer.chosen.front() > 0)
            decision.into = uuids.at(answer.chosen.front() - 1);
        done(std::move(decision));
    });
}

browser::PromptHandle BrowserPrompter::usePasskey(const browser::PasskeyAssertionRequest& request,
                                                  std::function<void(std::optional<model::Uuid>)> done)
{
    ui::PromptContent content;
    content.title = tr("Sign In with Passkey");
    content.client = displayText(request.client);
    content.site = displayText(request.rpId);
    const std::string origin = hostOf(request.origin);
    content.host = displayText(origin.empty() ? request.origin : origin);
    content.message = request.candidates.size() == 1 ? tr("Sign in to this site with your passkey?")
                                                     : tr("Choose the passkey to sign in to this site with.");
    content.multipleChoice = false;
    for (const browser::EntrySummary& entry : request.candidates)
        content.choices.push_back(choice(entry));
    if (!content.choices.empty())
        content.choices.front().checked = true;
    content.confirmText = tr("Sign In");
    std::vector<model::Uuid> uuids;
    for (const browser::EntrySummary& entry : request.candidates)
        uuids.push_back(entry.uuid);
    return ask(std::move(content), [done = std::move(done), uuids](const ui::PromptAnswer& answer) {
        if (!answer.accepted || answer.chosen.empty())
            done(std::nullopt);
        else
            done(uuids.at(answer.chosen.front()));
    });
}

} // namespace passwords::shell
