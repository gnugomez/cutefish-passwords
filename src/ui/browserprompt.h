// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "app/environment.h"

#include "base/signal.h"

#include <chrono>
#include <memory>
#include <string>
#include <vector>

namespace cutefish::ui {
class Window;
}

namespace passwords::ui {

// What a browser or an app asks the user, as a prompt shows it. Never a
// secret.
struct PromptContent
{
    enum class Kind {
        // A question with Cancel and a confirming button.
        Question,
        // A program asking for items of the keyring: the items listed, and
        // a third button at the start (`alternativeText`) when given.
        AppAccess,
    };

    struct Choice
    {
        std::string title;
        // The account, under the title.
        std::string detail;
        bool checked = false;
    };

    Kind kind = Kind::Question;
    std::string title;
    // The site the question is about, large: its registrable domain, and the
    // full host under it when that says more.
    std::string site;
    std::string host;
    // Which browser asks, as the user named it when connecting it, or
    // which app.
    std::string client;
    // Small lines under those, as the asking program's path.
    std::vector<std::string> notes;
    // A line under those in the warning color, as for a program that is
    // not the one expected.
    std::string warning;
    std::string message;
    // A name to type, as for a browser being connected.
    bool hasName = false;
    std::string name;
    std::string namePlaceholder;
    // The database's password, as to unlock it: the prompt stays open after
    // the confirming button and tells of a wrong one in place.
    bool hasPassword = false;
    std::string passwordPlaceholder;
    // Entries to pick from: any number with check boxes, else one.
    std::vector<Choice> choices;
    bool multipleChoice = true;
    // Names to list, read only, scrolling past a few.
    std::vector<std::string> items;
    // A check box under the rest.
    std::string rememberText;
    std::string confirmText;
    std::string cancelText;
    std::string alternativeText;
    // Nothing confirms for PromptDialog::kInputGuard after the window
    // shows: keys and clicks meant for another window do not answer it.
    bool guardsInput = false;
    // Only the confirming button confirms, clicked or pressed with Space
    // once the user moved the focus to it; Return never does, and the
    // button is not drawn as the default.
    bool confirmsByPointerOnly = false;
};

struct PromptAnswer
{
    bool accepted = false;
    std::string name;
    // The indices of the choices checked.
    std::vector<size_t> chosen;
    bool remember = false;
    // Accepted by the third button.
    bool alternative = false;
};

// A browser's question as the system asks one: a translucent card with
// the compositor's blur behind it, centred on the screen, without a title
// bar, so it cannot be dragged, and kept above other windows, as a new
// window is focused as it maps. Return confirms (unless
// `confirmsByPointerOnly`), Escape, a close by the compositor and Cancel
// answer no, at any time; the confirming button needs a name or password
// typed, with choices one checked, and with `guardsInput` the guard time
// over, disabled until then.
//
// An app's access to the keyring's items is the same card with three
// buttons: the alternative, Cancel and the confirming one, in that order,
// the confirming one Return's; the guard holds back the alternative too.
//
// Names: "prompt:icon", "prompt:title", "prompt:site", "prompt:host",
// "prompt:client", "prompt:note:<n>", "prompt:warning", "prompt:message",
// "prompt:name",
// "prompt:password", "prompt:error", "prompt:choice:<n>", "prompt:items",
// "prompt:item:<n>", "prompt:remember", "prompt:alternative",
// "prompt:cancel", "prompt:confirm".
class PromptDialog
{
public:
    // How long a prompt with `guardsInput` ignores what would confirm it,
    // from when its window shows, on the loop's monotonic clock.
    static constexpr std::chrono::milliseconds kInputGuard{800};

    // The application's themed icon, shown at the top of every prompt.
    // The guard's timer comes from `timers`; null: the loop's.
    explicit PromptDialog(PromptContent content, std::string iconName = {}, app::TimerFactory timers = {});
    // Closes the window without answering.
    ~PromptDialog();

    PromptDialog(const PromptDialog&) = delete;
    PromptDialog& operator=(const PromptDialog&) = delete;

    void show();
    // Closes it without answering, as when the question is withdrawn.
    void close();
    bool isOpen() const;
    cutefish::ui::Window* window() const;
    const PromptContent& content() const { return m_content; }

    // With a password: the error under the field, the field emptied and
    // ready again.
    void showError(const std::string& text);
    // A line in the error's place that is not one, as what the hardware
    // key needs: the password and the busy state stay. Empty clears it.
    void showNotice(const std::string& text);
    // With a password: the field and the buttons wait while it is checked.
    void setBusy(bool busy);
    bool isBusy() const { return m_busy; }
    // Within the guard time of a prompt with `guardsInput`.
    bool isGuarded() const { return m_guarded; }

    // Once, and the window has closed. With a password only a refusal is
    // an answer; the password goes to passwordEntered.
    cutefish::base::Signal<PromptAnswer> answered;
    // The password typed, each time the user confirms; the prompt stays.
    cutefish::base::Signal<std::string> passwordEntered;

private:
    class Content;
    class Card;

    void finish(bool accept, bool alternative = false);

    PromptContent m_content;
    std::string m_iconName;
    app::TimerFactory m_timers;
    std::unique_ptr<app::Timer> m_guard;
    bool m_guarded = false;
    std::unique_ptr<cutefish::ui::Window> m_window;
    Content* m_view = nullptr;
    bool m_answered = false;
    bool m_busy = false;
    std::string m_error;
    bool m_notice = false;
};

} // namespace passwords::ui
