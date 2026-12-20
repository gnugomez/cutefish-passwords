// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "browser/prompter.h"

#include "base/signal.h"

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

// The browser's questions as the application's prompts: each a small
// window of its own, shown whether the main window is open or not, and
// closed when the question is withdrawn. A secret never shows.
class BrowserPrompter final : public browser::Prompter
{
public:
    BrowserPrompter();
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
    // Shows the oldest prompt again, in front.
    void presentOldest();
    // A prompt opened or went.
    cutefish::base::Signal<> pendingChanged;

private:
    struct Pending;

    browser::PromptHandle ask(ui::PromptContent content, std::function<void(const ui::PromptAnswer&)> answer);
    std::string siteOf(const std::string& host) const;

    const browser::PublicSuffixList* m_suffixes = nullptr;
    std::vector<std::shared_ptr<Pending>> m_pending;
};

} // namespace passwords::shell
