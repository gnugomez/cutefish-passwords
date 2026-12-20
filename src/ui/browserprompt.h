// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "base/signal.h"

#include <memory>
#include <string>
#include <vector>

namespace cutefish::ui {
class DialogWindow;
class Window;
}

namespace passwords::ui {

// What a browser asks the user, as a prompt shows it. Never a secret.
struct PromptContent
{
    struct Choice
    {
        std::string title;
        // The account, under the title.
        std::string detail;
        bool checked = false;
    };

    std::string title;
    // The site the question is about, large: its registrable domain, and the
    // full host under it when that says more.
    std::string site;
    std::string host;
    std::string message;
    // A name to type, as for a browser being connected.
    bool hasName = false;
    std::string name;
    std::string namePlaceholder;
    // Entries to pick from: any number with check boxes, else one.
    std::vector<Choice> choices;
    bool multipleChoice = true;
    // A check box under the rest.
    std::string rememberText;
    std::string confirmText;
    std::string cancelText;
};

struct PromptAnswer
{
    bool accepted = false;
    std::string name;
    // The indices of the choices checked.
    std::vector<size_t> chosen;
    bool remember = false;
};

// A browser's question in a small window of its own, kept above other
// windows so it shows over the browser that asked: a new window is focused
// as it maps. Escape, the close button and Cancel answer no; the confirming
// button needs a name typed and, with choices, one checked.
//
// Names: "prompt:site", "prompt:host", "prompt:message", "prompt:name",
// "prompt:choice:<n>", "prompt:remember", "prompt:cancel", "prompt:confirm".
class PromptDialog
{
public:
    explicit PromptDialog(PromptContent content);
    // Closes the window without answering.
    ~PromptDialog();

    PromptDialog(const PromptDialog&) = delete;
    PromptDialog& operator=(const PromptDialog&) = delete;

    void show();
    // Shows it again, as a new window so it takes the focus, after it was
    // pushed behind; the state typed and checked is kept.
    void present();
    // Closes it without answering, as when the question is withdrawn.
    void close();
    bool isOpen() const;
    cutefish::ui::Window* window() const;
    const PromptContent& content() const { return m_content; }

    // Once, and the window has closed.
    cutefish::base::Signal<PromptAnswer> answered;

private:
    class Content;

    void finish(bool accept);
    void keepState();

    PromptContent m_content;
    std::unique_ptr<cutefish::ui::DialogWindow> m_dialog;
    Content* m_view = nullptr;
    bool m_answered = false;
};

} // namespace passwords::ui
