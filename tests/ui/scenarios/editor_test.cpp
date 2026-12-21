// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "scenarios/scenario.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/browserview.h"
#include "ui/entryeditdata.h"
#include "ui/entryeditor.h"
#include "ui/entrylist.h"
#include "ui/formrows.h"
#include "ui/generatorview.h"
#include "ui/sidebar.h"
#include "ui/sidebaritems.h"

#include "ui/clipboard.h"
#include "ui/dialog_window.h"
#include "ui/keys.h"
#include "ui/scroll_view.h"

using namespace cutefish::ui;
using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

namespace {

// The full entry in the editor, leaving it as the application would.
struct EditorScenario : Scenario
{
    EditorScenario()
    {
        showDatabase(window, database, fullEntryUuid());
        editEntry(window, database, fullEntryUuid());
        driver.layout();
        saved = editor().saveRequested.connect([this](EntryEditData data) { saves.push_back(std::move(data)); });
        cancelled = editor().cancelRequested.connect([this] {
            ++cancels;
            window.browserView().endEditing();
        });
    }

    EntryEditor& editor() { return window.entryEditor(); }

    void scrollToEnd()
    {
        editor().scrollView()->setScrollPosition({0, 1e6});
        driver.layout();
    }

    // The field's text replaced by typing.
    void retype(const std::string& name, const std::string& text)
    {
        driver.focus(name);
        driver.typeKey(key::letter('a'), ControlModifier);
        if (text.empty())
            driver.typeKey(key::BackSpace);
        else
            driver.typeText(text);
    }

    // Answers the open confirmation by its button.
    void answer(const std::string& button)
    {
        Window* dialog = driver.dialog();
        ASSERT_NE(dialog, nullptr);
        TestDriver alert(*dialog, [](const std::string& message) { ADD_FAILURE() << message; });
        alert.layout();
        EXPECT_TRUE(alert.clickText(button));
        // The answered alert goes on the next pass of the loop.
        EXPECT_TRUE(TestDriver::waitFor([this] { return driver.dialog() == nullptr; }));
        driver.layout();
    }

    model::Database database = sampleDatabase();
    std::vector<EntryEditData> saves;
    int cancels = 0;
    cutefish::base::Subscription saved;
    cutefish::base::Subscription cancelled;
};

} // namespace

TEST(EditorScenario, ShowsTheEntryInPlaceOfTheDetails)
{
    EditorScenario scenario;
    EXPECT_TRUE(scenario.window.browserView().isEditing());
    EXPECT_TRUE(scenario.driver.shows("editor"));
    EXPECT_FALSE(scenario.driver.shows("detail"));
    EXPECT_EQ(scenario.driver.text("editor:input:Title"), "Everything Account");
    EXPECT_EQ(scenario.driver.text("editor:input:UserName"), "sam.rivera@example.org");
    EXPECT_TRUE(scenario.driver.shows("editor:group"));
    EXPECT_TRUE(scenario.driver.shows("editor:custom:0"));
    EXPECT_FALSE(scenario.editor().hasChanges());
}

TEST(EditorScenario, SavesWhatWasEdited)
{
    EditorScenario scenario;
    scenario.retype("editor:input:UserName", "sam");
    EXPECT_TRUE(scenario.editor().hasChanges());
    scenario.driver.click("header:save");
    ASSERT_EQ(scenario.saves.size(), 1u);
    EXPECT_EQ(scenario.saves[0].userName, "sam");
    EXPECT_EQ(scenario.saves[0].title, "Everything Account");

    const model::Entry entry = applyEntryEdit(scenario.saves[0], *findEntry(scenario.database, fullEntryUuid()));
    EXPECT_EQ(entry.value(model::fields::UserName), "sam");
    EXPECT_EQ(entry.value(model::fields::Title), "Everything Account");
}

TEST(EditorScenario, ControlSSavesAndReturnDoesNot)
{
    EditorScenario scenario;
    scenario.retype("editor:input:Title", "Renamed");
    scenario.driver.typeKey(key::Return);
    EXPECT_TRUE(scenario.saves.empty());
    EXPECT_TRUE(scenario.window.browserView().isEditing());
    scenario.driver.typeKey(key::letter('s'), ControlModifier);
    ASSERT_EQ(scenario.saves.size(), 1u);
    EXPECT_EQ(scenario.saves[0].title, "Renamed");
}

TEST(EditorScenario, TitleIsRequired)
{
    EditorScenario scenario;
    scenario.retype("editor:input:Title", "");
    scenario.driver.layout();
    ASSERT_FALSE(scenario.editor().problems().empty());
    EXPECT_EQ(scenario.editor().problems()[0].kind, EditProblem::Kind::TitleMissing);
    EXPECT_FALSE(scenario.driver.find<View>("header:save")->isEnabled());
    scenario.driver.typeKey(key::letter('s'), ControlModifier);
    scenario.driver.click("header:save");
    EXPECT_TRUE(scenario.saves.empty());
    EXPECT_TRUE(scenario.driver.shows("editor:field:Title"));
    scenario.driver.focus("editor:input:Title");
    scenario.driver.typeText("Back");
    EXPECT_TRUE(scenario.driver.find<View>("header:save")->isEnabled());
    scenario.driver.click("header:save");
    EXPECT_EQ(scenario.saves.size(), 1u);
}

TEST(EditorScenario, CustomFieldNamesAreChecked)
{
    EditorScenario scenario;
    EXPECT_FALSE(scenario.driver.shows("editor:fieldProblem"));
    const size_t before = scenario.editor().data().customFields.size();
    scenario.scrollToEnd();
    scenario.driver.click("editor:addField");
    EXPECT_EQ(scenario.editor().data().customFields.size(), before + 1);
    // The new field's name has the keyboard.
    scenario.driver.typeText("Recovery Email");
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("editor:fieldProblem"));
    scenario.driver.typeKey(key::letter('s'), ControlModifier);
    EXPECT_TRUE(scenario.saves.empty());

    scenario.retype("editor:custom:" + std::to_string(before) + ":key", "password");
    scenario.driver.layout();
    ASSERT_FALSE(scenario.editor().problems().empty());
    EXPECT_EQ(scenario.editor().problems()[0].kind, EditProblem::Kind::KeyReserved);

    scenario.retype("editor:custom:" + std::to_string(before) + ":key", "Backup Email");
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("editor:fieldProblem"));
    scenario.driver.click("editor:custom:" + std::to_string(before) + ":remove");
    EXPECT_EQ(scenario.editor().data().customFields.size(), before);
    EXPECT_FALSE(scenario.editor().hasChanges());
}

TEST(EditorScenario, EscapeLeavesAtOnceWithoutChanges)
{
    EditorScenario scenario;
    scenario.driver.focus("editor:input:Title");
    scenario.driver.typeKey(key::Escape);
    EXPECT_EQ(scenario.cancels, 1);
    EXPECT_EQ(scenario.driver.dialog(), nullptr);
    EXPECT_FALSE(scenario.window.browserView().isEditing());
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("detail"));
}

TEST(EditorScenario, CancelAsksFirstWithChanges)
{
    EditorScenario scenario;
    scenario.retype("editor:input:Title", "Draft");
    scenario.driver.click("header:cancel");
    EXPECT_EQ(scenario.cancels, 0);
    ASSERT_NE(scenario.driver.dialog(), nullptr);
    scenario.answer("Keep Editing");
    EXPECT_EQ(scenario.cancels, 0);
    EXPECT_TRUE(scenario.window.browserView().isEditing());
    EXPECT_EQ(scenario.driver.text("editor:input:Title"), "Draft");

    scenario.driver.typeKey(key::Escape);
    scenario.answer("Discard");
    EXPECT_EQ(scenario.cancels, 1);
    EXPECT_FALSE(scenario.window.browserView().isEditing());
    EXPECT_TRUE(scenario.saves.empty());
}

TEST(EditorScenario, SelectionWaitsForTheChanges)
{
    EditorScenario scenario;
    // From the top of the list, where its rows show.
    scenario.window.browserView().endEditing();
    showDatabase(scenario.window, scenario.database);
    const model::Uuid first = scenario.window.entryList().rows()[0].uuid;
    const model::Uuid other = scenario.window.entryList().rows()[2].uuid;
    editEntry(scenario.window, scenario.database, first);
    scenario.driver.layout();

    // Nothing changed: the selection moves and the editing ends.
    scenario.driver.click("entries:row:2");
    EXPECT_FALSE(scenario.window.browserView().isEditing());
    EXPECT_EQ(scenario.window.entryList().selected(), other);

    editEntry(scenario.window, scenario.database, other);
    scenario.driver.layout();
    scenario.retype("editor:input:Title", "Draft");
    scenario.driver.click("entries:row:3");
    EXPECT_TRUE(scenario.window.browserView().isEditing());
    EXPECT_EQ(scenario.window.entryList().selected(), other);
    scenario.answer("Keep Editing");
    EXPECT_EQ(scenario.window.entryList().selected(), other);

    scenario.driver.click("sidebar:otp");
    EXPECT_EQ(scenario.window.sidebar().current(), "all");
    scenario.answer("Discard");
    EXPECT_FALSE(scenario.window.browserView().isEditing());
    EXPECT_EQ(scenario.window.sidebar().current(), "otp");
}

TEST(EditorScenario, NewEntryStartsOnTheTitle)
{
    EditorScenario scenario;
    EntryEditData fresh;
    fresh.group = scenario.database.root.uuid;
    fresh.groups = editGroups(scenario.database);
    scenario.window.browserView().beginEditing(fresh, true);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.editor().isNew());
    EXPECT_TRUE(scenario.driver.hasFocus("editor:input:Title"));
    EXPECT_EQ(scenario.driver.text("editor:heading"), "New Password");
    scenario.driver.typeText("Bank");
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("editor:heading"), "Bank");
    scenario.driver.typeKey(key::letter('s'), ControlModifier);
    ASSERT_EQ(scenario.saves.size(), 1u);
    EXPECT_EQ(scenario.saves[0].title, "Bank");
    EXPECT_EQ(scenario.saves[0].group, scenario.database.root.uuid);
}

TEST(EditorScenario, OneTimePasswordIsCheckedByTheCaller)
{
    EditorScenario scenario;
    std::vector<std::string> texts;
    auto subscription = scenario.editor().otpTextChanged.connect([&](std::string text) { texts.push_back(text); });
    scenario.retype("editor:input:otp", "nonsense");
    ASSERT_FALSE(texts.empty());
    EXPECT_EQ(texts.back(), "nonsense");
    EXPECT_FALSE(scenario.driver.shows("editor:otpProblem"));
    scenario.editor().setOtpValid(false);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("editor:otpProblem"));
    scenario.editor().setOtpValid(true);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("editor:otpProblem"));
}

// The custom field row whose name is `key`; empty when none.
static std::string customRowNamed(EditorScenario& scenario, const std::string& key)
{
    for (size_t i = 0;; ++i) {
        const std::string name = "editor:custom:" + std::to_string(i);
        if (!scenario.driver.find(name + ":key"))
            return {};
        if (scenario.driver.text(name + ":key") == key)
            return name;
    }
}

TEST(EditorScenario, TheCodesSecretAndProtectedFieldsAreMaskedUntilRevealed)
{
    EditorScenario scenario;
    auto* otp = scenario.driver.find<SecretField>("editor:input:otp");
    ASSERT_NE(otp, nullptr);
    EXPECT_TRUE(otp->isMasked());
    EXPECT_TRUE(otp->isSecret());
    scenario.driver.click("editor:revealOtp");
    EXPECT_FALSE(otp->isMasked());
    scenario.driver.click("editor:revealOtp");
    EXPECT_TRUE(otp->isMasked());

    scenario.scrollToEnd();
    const std::string answer = customRowNamed(scenario, "Security Answer");
    ASSERT_FALSE(answer.empty());
    auto* value = scenario.driver.find<SecretField>(answer + ":value");
    ASSERT_NE(value, nullptr);
    EXPECT_TRUE(value->isMasked());
    EXPECT_TRUE(scenario.driver.shows(answer + ":reveal"));
    scenario.driver.click(answer + ":reveal");
    EXPECT_FALSE(value->isMasked());

    // An unprotected field is plain text, with nothing to reveal.
    const std::string email = customRowNamed(scenario, "Recovery Email");
    ASSERT_FALSE(email.empty());
    auto* plain = scenario.driver.find<SecretField>(email + ":value");
    EXPECT_FALSE(plain->isMasked());
    EXPECT_FALSE(plain->isSecret());
    EXPECT_FALSE(scenario.driver.shows(email + ":reveal"));
    // Protecting it masks it.
    scenario.driver.click(email + ":protect");
    EXPECT_TRUE(plain->isMasked());
}

TEST(EditorScenario, CopyingASecretGoesToTheGuardNotTheClipboard)
{
    EditorScenario scenario;
    std::vector<std::string> copied;
    auto subscription = scenario.editor().secretCopied.connect([&](std::string text) { copied.push_back(text); });
    Clipboard::clear();
    Clipboard::clear(ClipboardMode::Selection);

    // Masked, nothing is copied at all.
    scenario.driver.focus("editor:input:Password");
    scenario.driver.typeKey(key::letter('a'), ControlModifier);
    scenario.driver.typeKey(key::letter('c'), ControlModifier);
    EXPECT_TRUE(copied.empty());

    scenario.driver.click("editor:reveal");
    scenario.driver.focus("editor:input:Password");
    scenario.driver.typeKey(key::letter('a'), ControlModifier);
    scenario.driver.typeKey(key::letter('c'), ControlModifier);
    ASSERT_EQ(copied.size(), 1u);
    EXPECT_EQ(copied[0], scenario.editor().data().password);

    scenario.driver.click("editor:revealOtp");
    scenario.driver.focus("editor:input:otp");
    scenario.driver.typeKey(key::letter('a'), ControlModifier);
    scenario.driver.typeKey(key::letter('x'), ControlModifier);
    ASSERT_EQ(copied.size(), 2u);
    EXPECT_EQ(copied[1].substr(0, 10), "otpauth://");
    // The cut took the text out, as a cut does.
    EXPECT_TRUE(scenario.editor().data().otp.empty());

    // A mouse selection of a shown secret feeds no primary selection.
    scenario.driver.click("editor:input:Password");
    scenario.driver.click("editor:input:Password");
    EXPECT_FALSE(Clipboard::hasText());
    EXPECT_FALSE(Clipboard::hasText(ClipboardMode::Selection));

    // Pasting into it still works.
    Clipboard::setText("pasted-in");
    scenario.retype("editor:input:Password", "");
    scenario.driver.typeKey(key::letter('v'), ControlModifier);
    EXPECT_EQ(scenario.editor().data().password, "pasted-in");
    Clipboard::clear();
}

TEST(EditorScenario, RevealShowsThePassword)
{
    EditorScenario scenario;
    EXPECT_FALSE(scenario.editor().isPasswordRevealed());
    scenario.driver.click("editor:reveal");
    EXPECT_TRUE(scenario.editor().isPasswordRevealed());
    scenario.driver.click("editor:reveal");
    EXPECT_FALSE(scenario.editor().isPasswordRevealed());
}

TEST(EditorScenario, GeneratedPasswordIsUsed)
{
    EditorScenario scenario;
    int regenerate = 0;
    GeneratorPopup& generator = scenario.window.generator();
    auto subscription = generator.view().regenerateRequested.connect([&] {
        ++regenerate;
        generator.view().setPassword("Generated-Password-1", 3, 120);
    });
    scenario.driver.click("editor:generate");
    ASSERT_TRUE(generator.isOpen());
    EXPECT_EQ(regenerate, 1);
    TestDriver popup(*generator.window(), [](const std::string& message) { ADD_FAILURE() << message; });
    popup.layout();
    EXPECT_TRUE(popup.shows("generator:use"));
    popup.click("generator:use");
    EXPECT_FALSE(generator.isOpen());
    EXPECT_EQ(scenario.editor().data().password, "Generated-Password-1");
    EXPECT_TRUE(scenario.editor().hasChanges());
}
