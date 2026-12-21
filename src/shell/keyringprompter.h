// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "secrets/prompter.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace passwords::ui {
class PromptDialog;
struct PromptContent;
}

namespace passwords::shell {

class UnlockPrompt;
struct Services;

// The keyring's unlock, in the same card as the browsers' (UnlockPrompt):
// it names the program asking, for information only. It always answers:
// yes once the session unlocks, by the card or any other way; no when the
// card is dismissed, closed by the compositor or on the way out, or when
// there is no database to unlock. While the main window is in front its
// unlock form is the place to unlock: no card opens, and `inWindow` is
// told who waits, as the browsers' case opens none either; the waiting
// program is answered when the user unlocks there.
//
// A program's access to items it did not store is a card of its own of the
// same kind, shown whether the window is in front or not: Deny, Allow Once
// and, for a program that can be told, Always Allow, none of them working
// for the prompts' guard time. Escape, a close by the compositor and the
// way out deny.
class KeyringPrompter final : public secrets::Prompter
{
public:
    KeyringPrompter(Services& services, UnlockPrompt& card, std::string iconName = {});
    ~KeyringPrompter() override;

    secrets::PromptHandle unlock(const secrets::UnlockRequest& request, std::function<void(bool)> done) override;
    secrets::PromptHandle access(const secrets::AccessRequest& request,
                                 std::function<void(secrets::AccessDecision)> done) override;

    // The access card while one is open.
    ui::PromptDialog* accessPrompt() const;

    // True when the main window is in front and has told the user who
    // waits; the name is "" when unknown.
    std::function<bool(const std::string& name)> inWindow;
    // While quitting nothing is asked.
    std::function<bool()> quitting;

private:
    struct Access;

    Services& m_services;
    UnlockPrompt& m_card;
    std::string m_iconName;
    std::shared_ptr<Access> m_access;
};

// The name the card shows for a caller: the sandboxed app's id when the
// desktop portal gave one, or its sandbox did (unverified), else its
// executable's file name; "" unknown. Made fit to show (app::displayText()).
std::string askerName(const secrets::UnlockRequest& request);

// How a program is named to the user: its name, prominent, and the small
// lines under it (the full path, what it ran). A program can pick its own
// file name; the path tells more. "An app" when unknown. Every part is
// made fit to show (app::displayText()).
struct ProgramName
{
    std::string name;
    std::vector<std::string> notes;
};
ProgramName programName(const secrets::Program& program);

// The access card's text for a request.
ui::PromptContent accessPromptContent(const secrets::AccessRequest& request);

} // namespace passwords::shell
