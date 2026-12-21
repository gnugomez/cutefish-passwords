// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "ui/browserprompt.h"

#include "common/fake_timers.h"

#include "ui/keys.h"
#include "ui/test_driver.h"
#include "ui/view.h"
#include "ui/window.h"

#include <gtest/gtest.h>

#include <cmath>
#include <memory>
#include <optional>

using namespace cutefish::ui;
using namespace passwords::ui;

namespace {

void reportFailure(const std::string& message)
{
    ADD_FAILURE() << message;
}

PromptContent accessContent()
{
    PromptContent content;
    content.title = "Allow Access";
    content.site = "example.org";
    content.host = "accounts.example.org";
    content.client = "Laptop";
    content.message = "This site asks for your logins.";
    content.choices = {{"Mail", "sam@example.org", false}, {"Mail (work)", "sam.w@example.org", false}};
    content.rememberText = "Remember for this site";
    content.confirmText = "Allow";
    content.cancelText = "Deny";
    return content;
}

PromptContent unlockContent()
{
    PromptContent content;
    content.title = "Unlock to Fill In";
    content.site = "Household.kdbx";
    content.message = "A browser asks for your logins.";
    content.hasPassword = true;
    content.passwordPlaceholder = "Password";
    content.confirmText = "Unlock";
    content.cancelText = "Cancel";
    return content;
}

PromptContent appAccessContent(size_t items)
{
    PromptContent content;
    content.kind = PromptContent::Kind::AppAccess;
    content.title = items == 1 ? "mail-reader wants to use “Mail”" : "mail-reader wants to use several items";
    content.notes = {"/usr/bin/mail-reader", "Through lookup-tool"};
    content.message = "It did not store it. Allow it only if you expect this app to use it.";
    if (items > 1) {
        for (size_t i = 0; i < items; ++i)
            content.items.push_back("Item " + std::to_string(i));
    }
    content.cancelText = "Deny";
    content.confirmText = "Allow Once";
    content.alternativeText = "Always Allow";
    return content;
}

PromptContent pairingContent()
{
    PromptContent content;
    content.title = "Connect Browser";
    content.site = "Household";
    content.notes = {"Asked by “helper”, started by “shell”", "/home/sam/bin/helper"};
    content.warning = "This is not the browser relay installed with Passwords.";
    content.message = "A program asks to connect to this database as a browser extension.";
    content.hasName = true;
    content.name = "Browser";
    content.confirmText = "Connect";
    content.confirmsByPointerOnly = true;
    return content;
}

// A prompt shown headless, its answers and passwords counted.
struct Prompt
{
    explicit Prompt(PromptContent content, double scale = 1, passwords::app::TimerFactory timers = {})
        : dialog(std::move(content), "cutefish-passwords", std::move(timers))
    {
        subscriptions.push_back(dialog.answered.connect([this](PromptAnswer answer) {
            ++answers;
            last = answer;
        }));
        subscriptions.push_back(
            dialog.passwordEntered.connect([this](std::string password) { passwords.push_back(password); }));
        dialog.show();
        dialog.window()->setScale(scale);
        driver = std::make_unique<TestDriver>(*dialog.window(), reportFailure);
        driver->setKeyboardFocus(true);
        driver->setActive(true);
        driver->layout();
    }

    PromptDialog dialog;
    std::unique_ptr<TestDriver> driver;
    int answers = 0;
    std::optional<PromptAnswer> last;
    std::vector<std::string> passwords;
    std::vector<cutefish::base::Subscription> subscriptions;
};

TEST(BrowserPrompt, IsAWindowOfItsOwnWithoutAFrame)
{
    Prompt prompt(accessContent());
    Window* window = prompt.dialog.window();
    ASSERT_NE(window, nullptr);
    EXPECT_FALSE(window->isPopup());
    EXPECT_EQ(window->transientParent(), nullptr);
    EXPECT_FALSE(prompt.driver->shows("window:header"));
    EXPECT_DOUBLE_EQ(window->size().width, 340);
    EXPECT_TRUE(prompt.driver->shows("prompt:icon"));
    EXPECT_EQ(prompt.driver->text("prompt:title"), "Allow Access");
    EXPECT_EQ(prompt.driver->text("prompt:site"), "example.org");
    EXPECT_EQ(prompt.driver->text("prompt:host"), "accounts.example.org");
    EXPECT_EQ(prompt.driver->text("prompt:client"), "Asked by “Laptop”");
}

TEST(BrowserPrompt, TheSameHostIsNotSaidTwiceAndNoBrowserNoLine)
{
    PromptContent content = accessContent();
    content.host = content.site;
    content.client.clear();
    Prompt prompt(content);
    EXPECT_FALSE(prompt.driver->shows("prompt:host"));
    EXPECT_FALSE(prompt.driver->shows("prompt:client"));
}

TEST(BrowserPrompt, ReturnConfirmsOnceAChoiceIsMade)
{
    Prompt prompt(accessContent());
    EXPECT_FALSE(prompt.driver->find("prompt:confirm")->isEnabled());
    prompt.driver->typeKey(key::Return);
    EXPECT_EQ(prompt.answers, 0);
    EXPECT_TRUE(prompt.driver->click("prompt:choice:1"));
    EXPECT_TRUE(prompt.driver->click("prompt:remember"));
    prompt.driver->typeKey(key::Return);
    ASSERT_EQ(prompt.answers, 1);
    EXPECT_TRUE(prompt.last->accepted);
    EXPECT_EQ(prompt.last->chosen, std::vector<size_t>{1});
    EXPECT_TRUE(prompt.last->remember);
    EXPECT_FALSE(prompt.dialog.isOpen());
}

// Keys and clicks meant for another window: nothing confirms a guarded
// prompt until its guard time is over, and the button shows it.
TEST(BrowserPrompt, AGuardedPromptIgnoresWhatWouldConfirmAtFirst)
{
    passwords::test::FakeTimers timers;
    PromptContent content = accessContent();
    content.guardsInput = true;
    Prompt prompt(content, 1, timers.factory());
    EXPECT_TRUE(prompt.dialog.isGuarded());
    EXPECT_EQ(timers.running(PromptDialog::kInputGuard), 1u);
    EXPECT_FALSE(prompt.driver->hasFocus("prompt:confirm"));
    // Choosing is not confirming.
    EXPECT_TRUE(prompt.driver->click("prompt:choice:0"));
    EXPECT_FALSE(prompt.driver->find("prompt:confirm")->isEnabled());
    prompt.driver->typeKey(key::Return);
    prompt.driver->click("prompt:confirm");
    EXPECT_EQ(prompt.answers, 0);

    EXPECT_EQ(timers.fire(PromptDialog::kInputGuard), 1u);
    EXPECT_FALSE(prompt.dialog.isGuarded());
    EXPECT_TRUE(prompt.driver->find("prompt:confirm")->isEnabled());
    prompt.driver->typeKey(key::Return);
    ASSERT_EQ(prompt.answers, 1);
    EXPECT_TRUE(prompt.last->accepted);
    EXPECT_EQ(prompt.last->chosen, std::vector<size_t>{0});
}

TEST(BrowserPrompt, DecliningNeedsNoWait)
{
    passwords::test::FakeTimers timers;
    PromptContent content = accessContent();
    content.guardsInput = true;
    {
        Prompt prompt(content, 1, timers.factory());
        prompt.driver->typeKey(key::Escape);
        ASSERT_EQ(prompt.answers, 1);
        EXPECT_FALSE(prompt.last->accepted);
    }
    Prompt prompt(content, 1, timers.factory());
    EXPECT_TRUE(prompt.driver->click("prompt:cancel"));
    ASSERT_EQ(prompt.answers, 1);
    EXPECT_FALSE(prompt.last->accepted);
}

// Pairing: Return never confirms, in the name or not, and the button is
// not the default; a click does, or Space once the user moved the focus.
TEST(BrowserPrompt, APointerOnlyPromptIsNeverConfirmedByReturn)
{
    {
        Prompt prompt(pairingContent());
        EXPECT_TRUE(prompt.driver->hasFocus("prompt:name"));
        prompt.driver->typeKey(key::Return);
        prompt.driver->typeKey(key::KeypadEnter);
        EXPECT_EQ(prompt.answers, 0);
        EXPECT_EQ(prompt.driver->text("prompt:warning"), "This is not the browser relay installed with Passwords.");
        EXPECT_EQ(prompt.driver->text("prompt:note:0"), "Asked by “helper”, started by “shell”");
        EXPECT_TRUE(prompt.driver->click("prompt:confirm"));
        ASSERT_EQ(prompt.answers, 1);
        EXPECT_TRUE(prompt.last->accepted);
        EXPECT_EQ(prompt.last->name, "Browser");
    }
    Prompt prompt(pairingContent());
    ASSERT_TRUE(prompt.driver->focus("prompt:confirm"));
    prompt.driver->typeKey(key::Return);
    EXPECT_EQ(prompt.answers, 0);
    prompt.driver->typeKey(key::Space);
    ASSERT_EQ(prompt.answers, 1);
    EXPECT_TRUE(prompt.last->accepted);
}

TEST(BrowserPrompt, EscapeAndTheCompositorsCloseAnswerNoOnce)
{
    {
        Prompt prompt(accessContent());
        prompt.driver->typeKey(key::Escape);
        prompt.driver->typeKey(key::Escape);
        ASSERT_EQ(prompt.answers, 1);
        EXPECT_FALSE(prompt.last->accepted);
    }
    {
        Prompt prompt(accessContent());
        prompt.dialog.window()->onCloseRequested();
        ASSERT_EQ(prompt.answers, 1);
        EXPECT_FALSE(prompt.last->accepted);
        EXPECT_FALSE(prompt.dialog.isOpen());
    }
    {
        // Withdrawn: closed, and no answer.
        Prompt prompt(accessContent());
        prompt.dialog.close();
        EXPECT_EQ(prompt.answers, 0);
        EXPECT_FALSE(prompt.dialog.isOpen());
    }
}

TEST(BrowserPrompt, APasswordStaysUntilItIsRight)
{
    Prompt prompt(unlockContent());
    EXPECT_TRUE(prompt.driver->hasFocus("prompt:password"));
    EXPECT_FALSE(prompt.driver->shows("prompt:error"));
    EXPECT_FALSE(prompt.driver->find("prompt:confirm")->isEnabled());

    prompt.driver->typeText("wrong");
    prompt.driver->typeKey(key::Return);
    EXPECT_EQ(prompt.passwords, std::vector<std::string>{"wrong"});
    EXPECT_EQ(prompt.answers, 0);
    EXPECT_TRUE(prompt.dialog.isOpen());

    prompt.dialog.setBusy(true);
    prompt.driver->layout();
    EXPECT_FALSE(prompt.driver->find("prompt:confirm")->isEnabled());
    prompt.driver->typeKey(key::Return);
    EXPECT_EQ(prompt.passwords.size(), 1u);

    prompt.dialog.setBusy(false);
    prompt.dialog.showError("The password or key file is not correct.");
    prompt.driver->layout();
    EXPECT_EQ(prompt.driver->text("prompt:error"), "The password or key file is not correct.");
    EXPECT_EQ(prompt.driver->text("prompt:password"), "");
    EXPECT_TRUE(prompt.driver->hasFocus("prompt:password"));

    prompt.driver->typeText("right");
    EXPECT_TRUE(prompt.driver->click("prompt:confirm"));
    EXPECT_EQ(prompt.passwords, (std::vector<std::string>{"wrong", "right"}));
    EXPECT_EQ(prompt.answers, 0);

    // Only a refusal answers.
    EXPECT_TRUE(prompt.driver->click("prompt:cancel"));
    ASSERT_EQ(prompt.answers, 1);
    EXPECT_FALSE(prompt.last->accepted);
}

void expectSnapped(TestDriver& driver, const std::string& name, double scale)
{
    const RectF rect = driver.frame(name);
    for (const double value : {rect.x, rect.y}) {
        const double device = value * scale;
        EXPECT_NEAR(device, std::round(device), 1e-6) << name << " at " << scale << ": " << value;
    }
}

TEST(BrowserPrompt, CentredOnPixelsWithEqualButtons)
{
    for (const double scale : {1.0, 1.75, 2.0}) {
        for (PromptContent content : {accessContent(), unlockContent()}) {
            Prompt prompt(content, scale);
            TestDriver& driver = *prompt.driver;
            const double width = prompt.dialog.window()->size().width;
            for (const char* name : {"prompt:icon", "prompt:title", "prompt:site", "prompt:message"}) {
                const RectF frame = driver.frame(name);
                EXPECT_NEAR(frame.x + frame.width / 2, width / 2, 1) << name << " at " << scale;
            }
            for (const char* name : {"prompt:icon", "prompt:cancel", "prompt:confirm"})
                expectSnapped(driver, name, scale);
            const RectF cancel = driver.frame("prompt:cancel");
            const RectF confirm = driver.frame("prompt:confirm");
            EXPECT_NEAR(cancel.width, confirm.width, 1 / scale);
            EXPECT_DOUBLE_EQ(cancel.y, confirm.y);
            EXPECT_LT(cancel.x, confirm.x);
            EXPECT_GE(cancel.x, 16);
            EXPECT_LE(confirm.x + confirm.width, width - 16 + 1e-6);
            EXPECT_GE(confirm.x - (cancel.x + cancel.width), 8);
            // The card holds everything, the buttons last.
            EXPECT_LE(confirm.y + confirm.height, prompt.dialog.window()->size().height - 16 + 1e-6);
        }
    }
}

TEST(BrowserPrompt, AnAppsAccessHasThreeAnswers)
{
    {
        Prompt prompt(appAccessContent(1));
        TestDriver& driver = *prompt.driver;
        EXPECT_EQ(driver.text("prompt:note:0"), "/usr/bin/mail-reader");
        EXPECT_EQ(driver.text("prompt:note:1"), "Through lookup-tool");
        EXPECT_FALSE(driver.shows("prompt:items"));
        ASSERT_TRUE(driver.click("prompt:alternative"));
        ASSERT_TRUE(prompt.last);
        EXPECT_TRUE(prompt.last->accepted);
        EXPECT_TRUE(prompt.last->alternative);
    }
    {
        Prompt prompt(appAccessContent(1));
        ASSERT_TRUE(prompt.driver->click("prompt:confirm"));
        ASSERT_TRUE(prompt.last);
        EXPECT_TRUE(prompt.last->accepted);
        EXPECT_FALSE(prompt.last->alternative);
    }
    {
        Prompt prompt(appAccessContent(1));
        prompt.driver->typeKey(key::Escape);
        ASSERT_TRUE(prompt.last);
        EXPECT_FALSE(prompt.last->accepted);
        EXPECT_EQ(prompt.answers, 1);
    }
    // Without the third: the two share the row.
    PromptContent two = appAccessContent(1);
    two.alternativeText.clear();
    Prompt prompt(two);
    EXPECT_FALSE(prompt.driver->shows("prompt:alternative"));
    const RectF cancel = prompt.driver->frame("prompt:cancel");
    const RectF confirm = prompt.driver->frame("prompt:confirm");
    EXPECT_NEAR(cancel.width, confirm.width, 1);
}

TEST(BrowserPrompt, ManyItemsScrollInsideTheCard)
{
    for (const double scale : {1.0, 2.0}) {
        Prompt few(appAccessContent(2), scale);
        Prompt many(appAccessContent(12), scale);
        EXPECT_TRUE(few.driver->shows("prompt:item:1"));
        EXPECT_TRUE(many.driver->shows("prompt:items"));
        // Past a few rows the list scrolls instead of growing the card.
        const double fewHeight = few.driver->frame("prompt:items").height;
        const double manyHeight = many.driver->frame("prompt:items").height;
        EXPECT_GT(manyHeight, fewHeight);
        EXPECT_LT(manyHeight, 12 * fewHeight / 2);
        EXPECT_EQ(many.dialog.window()->size().height,
                  Prompt(appAccessContent(30), scale).dialog.window()->size().height);
        const double width = many.dialog.window()->size().width;
        const RectF alternative = many.driver->frame("prompt:alternative");
        const RectF cancel = many.driver->frame("prompt:cancel");
        const RectF confirm = many.driver->frame("prompt:confirm");
        EXPECT_NEAR(alternative.width, cancel.width, 1 / scale);
        EXPECT_NEAR(cancel.width, confirm.width, 1 / scale);
        EXPECT_LT(alternative.x, cancel.x);
        EXPECT_LT(cancel.x, confirm.x);
        EXPECT_LE(confirm.x + confirm.width, width - 16 + 1e-6);
        for (const char* name : {"prompt:alternative", "prompt:cancel", "prompt:confirm"})
            expectSnapped(*many.driver, name, scale);
    }
}

} // namespace
