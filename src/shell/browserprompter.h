// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"
#include "browser/prompter.h"

#include <memory>
#include <string>
#include <vector>

namespace passwords::browser {
class PublicSuffixList;
}

namespace passwords::ui {
class PromptDialog;
struct PromptAnswer;
struct PromptContent;
}

namespace passwords::shell {

// The browser's questions as the application's prompts: each a centred
// card of its own, shown whether the main window is open or not, and
// closed when the question is withdrawn. A secret never shows. Each
// ignores what would confirm it for a moment after it shows; pairing is
// confirmed only by the button, never by Return. Every string from the
// browser, the page or the database is shown through browser::displayText.
class BrowserPrompter final : public browser::Prompter
{
public:
    // The application's themed icon, at the top of each prompt; the
    // prompts' guard timers from `timers` (null: the loop's).
    explicit BrowserPrompter(std::string iconName = {}, app::TimerFactory timers = {});
    ~BrowserPrompter() override;

    // Sites show by their registrable domain with the list; null: the host.
    void setSuffixList(const browser::PublicSuffixList* suffixes) { m_suffixes = suffixes; }

    browser::PromptHandle associate(const browser::AssociationRequest& request,
                                    std::function<void(browser::AssociationDecision)> done) override;
    browser::PromptHandle allowAccess(const browser::AccessRequest& request,
                                      std::function<void(browser::AccessDecision)> done) override;
    browser::PromptHandle saveLogin(const browser::SaveRequest& request, std::function<void(bool)> done) override;
    browser::PromptHandle createGroup(const browser::GroupRequest& request, std::function<void(bool)> done) override;
    browser::PromptHandle registerPasskey(const browser::PasskeyRegistrationRequest& request,
                                          std::function<void(browser::PasskeyRegistrationDecision)> done) override;
    browser::PromptHandle usePasskey(const browser::PasskeyAssertionRequest& request,
                                     std::function<void(std::optional<model::Uuid>)> done) override;

    // The prompts waiting for an answer, oldest first.
    std::vector<ui::PromptDialog*> prompts() const;

private:
    struct Pending;

    browser::PromptHandle ask(ui::PromptContent content, std::function<void(const ui::PromptAnswer&)> answer);
    std::string siteOf(const std::string& host) const;

    std::string m_iconName;
    app::TimerFactory m_timers;
    const browser::PublicSuffixList* m_suffixes = nullptr;
    std::vector<std::shared_ptr<Pending>> m_pending;
};

} // namespace passwords::shell
