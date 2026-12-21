// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "scenarios/scenario.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/browserview.h"
#include "ui/detailrows.h"
#include "ui/entrydetail.h"
#include "ui/entrydetaildata.h"
#include "ui/entrylist.h"

#include "ui/menu.h"
#include "ui/test_input.h"

using namespace cutefish::ui;
using namespace passwords;
using namespace passwords::ui;
using namespace passwords::ui::testing;

namespace {

struct DetailScenario : Scenario
{
    explicit DetailScenario(model::Uuid uuid = fullEntryUuid())
    {
        showDatabase(window, database, uuid);
        driver.layout();
    }

    EntryDetail& detail() { return window.entryDetail(); }

    // The pointer over the view, which shows the row's actions.
    void hover(const std::string& name)
    {
        const RectF frame = driver.frame(name);
        TestInput::movePointer(window.window(), {frame.x + frame.width / 2, frame.y + frame.height / 2});
        driver.layout();
    }

    model::Database database = sampleDatabase();
};

const std::string kMask = "••••••••••";

} // namespace

TEST(DetailScenario, NothingSelected)
{
    DetailScenario scenario({});
    EXPECT_TRUE(scenario.driver.shows("detail:empty"));
    EXPECT_EQ(scenario.driver.text("detail:emptyTitle"), "No Item Selected");
    EXPECT_EQ(scenario.driver.text("detail:emptyText"),
              "Select an item to see its details, or add one with the + button.");
    EXPECT_TRUE(scenario.driver.shows("detail:emptyIcon"));
    EXPECT_FALSE(scenario.driver.shows("detail:title"));
    EXPECT_FALSE(scenario.driver.shows("header:edit"));
    EXPECT_FALSE(scenario.driver.shows("header:recover"));
}

TEST(DetailScenario, HeaderOffersEditThenCancelAndSave)
{
    DetailScenario scenario;
    EXPECT_EQ(scenario.driver.text("header:edit"), "Edit");
    EXPECT_FALSE(scenario.driver.shows("header:cancel"));
    EXPECT_FALSE(scenario.driver.shows("header:save"));
    editEntry(scenario.window, scenario.database, fullEntryUuid());
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("header:edit"));
    EXPECT_EQ(scenario.driver.text("header:cancel"), "Cancel");
    EXPECT_EQ(scenario.driver.text("header:save"), "Save");
    scenario.window.browserView().endEditing();
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("header:edit"));
    EXPECT_FALSE(scenario.driver.shows("header:save"));

    // Not on the welcome or unlock screens.
    scenario.window.showContent(PasswordsWindow::Content::Unlock);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("header:edit"));
    scenario.window.showContent(PasswordsWindow::Content::Welcome);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("header:edit"));
}

TEST(DetailScenario, ShowsEveryField)
{
    DetailScenario scenario;
    EXPECT_FALSE(scenario.driver.shows("detail:empty"));
    EXPECT_EQ(scenario.driver.text("detail:title"), "Everything Account");
    EXPECT_TRUE(scenario.driver.text("detail:subtitle").starts_with("Last modified "));
    EXPECT_EQ(scenario.driver.text("detail:label:UserName"), "User Name");
    EXPECT_EQ(scenario.driver.text("detail:value:UserName"), "sam.rivera@example.org");
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), kMask);
    EXPECT_EQ(scenario.driver.text("detail:value:Recovery Email"), "backup@example.net");
    EXPECT_EQ(scenario.driver.text("detail:value:Security Answer"), kMask);
    // A website shows its host.
    EXPECT_EQ(scenario.driver.text("detail:value:URL"), "accounts.example.com");
    EXPECT_TRUE(scenario.driver.shows("detail:field:otp"));
    // In the root group: no group to name.
    EXPECT_FALSE(scenario.driver.shows("detail:info:group"));
    EXPECT_TRUE(scenario.driver.shows("detail:notes"));
    EXPECT_TRUE(scenario.driver.showsText("Notes"));
    EXPECT_TRUE(scenario.driver.showsText("Attachments"));
    EXPECT_TRUE(scenario.driver.shows("detail:attachment:contract.pdf"));
    // Deleting is in Edit, as for any entry outside Deleted.
    EXPECT_FALSE(scenario.driver.shows("detail:delete"));
    EXPECT_FALSE(scenario.driver.shows("detail:recommendation"));
    // The code follows the password.
    EXPECT_GT(scenario.driver.frame("detail:field:otp").y, scenario.driver.frame("detail:field:Password").y);
    EXPECT_LT(scenario.driver.frame("detail:field:otp").y, scenario.driver.frame("detail:field:URL").y);
}

TEST(DetailScenario, TheGroupClosesTheCard)
{
    // "Chat", in Work.
    DetailScenario scenario(uuidOf(52));
    EXPECT_EQ(scenario.driver.text("detail:info:group:value"), "Work");
    EXPECT_GT(scenario.driver.frame("detail:info:group").y, scenario.driver.frame("detail:field:URL").y);
}

TEST(DetailScenario, NoCodeRowWithoutOne)
{
    DetailScenario scenario(uuidOf(1));
    EXPECT_FALSE(scenario.driver.shows("detail:field:otp"));
    EXPECT_FALSE(scenario.driver.shows("detail:notes"));
    EXPECT_FALSE(scenario.driver.showsText("Attachments"));
}

TEST(DetailScenario, CodeAndCountdown)
{
    DetailScenario scenario;
    EXPECT_EQ(scenario.driver.text("detail:value:otp"), "–");
    scenario.detail().setVerificationCode("492039", 0.25);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("detail:value:otp"), "492 039");
    auto* ring = scenario.driver.find<CountdownRing>("detail:countdown");
    ASSERT_TRUE(ring);
    EXPECT_DOUBLE_EQ(ring->fraction(), 0.25);

    // A click on the code copies it.
    int copies = 0;
    auto subscription = scenario.detail().copyVerificationCodeRequested.connect([&] { ++copies; });
    scenario.driver.click("detail:field:otp");
    EXPECT_EQ(copies, 1);
}

TEST(DetailScenario, HoverRevealsNothing)
{
    DetailScenario scenario;
    scenario.hover("detail:field:Password");
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), kMask);
    EXPECT_FALSE(scenario.detail().isRevealed("Password"));
    scenario.hover("detail:field:Security Answer");
    EXPECT_EQ(scenario.driver.text("detail:value:Security Answer"), kMask);
    scenario.hover("detail:title");
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), kMask);
    EXPECT_EQ(scenario.driver.text("detail:value:Security Answer"), kMask);
}

TEST(DetailScenario, RevealAndRemask)
{
    DetailScenario scenario;
    scenario.driver.click("detail:field:Password");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Show Password"));
    scenario.hover("detail:title");
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), "correct-horse-900");
    EXPECT_TRUE(scenario.detail().isRevealed("Password"));
    EXPECT_EQ(scenario.driver.text("detail:value:Security Answer"), kMask);
    scenario.driver.click("detail:field:Security Answer");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Show"));
    scenario.hover("detail:title");
    EXPECT_EQ(scenario.driver.text("detail:value:Security Answer"), "the blue bicycle");

    // The same entry again, as after a save: still shown.
    showDatabase(scenario.window, scenario.database, fullEntryUuid());
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), "correct-horse-900");

    // Another entry, and back: hidden.
    showDatabase(scenario.window, scenario.database, uuidOf(1));
    showDatabase(scenario.window, scenario.database, fullEntryUuid());
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), kMask);
    EXPECT_EQ(scenario.driver.text("detail:value:Security Answer"), kMask);

    scenario.detail().setRevealed("Password", true);
    scenario.driver.click("detail:field:Password");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Hide Password"));
    scenario.hover("detail:title");
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), kMask);
}

TEST(DetailScenario, AClickOffersToCopy)
{
    DetailScenario scenario;
    std::vector<std::string> copied;
    auto subscription = scenario.detail().copyRequested.connect([&](std::string key) { copied.push_back(key); });
    scenario.driver.click("detail:field:UserName");
    ASSERT_TRUE(scenario.detail().fieldMenu());
    EXPECT_TRUE(scenario.driver.choosePopupItem("Copy User Name"));
    scenario.driver.click("detail:field:Password");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Copy Password"));
    scenario.driver.click("detail:field:Security Answer");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Copy “Security Answer”"));
    EXPECT_EQ(copied, (std::vector<std::string>{"UserName", "Password", "Security Answer"}));
}

TEST(DetailScenario, ActionsAsk)
{
    DetailScenario scenario;
    // Tall enough for the attachments.
    scenario.window.window().resize({920, 1000});
    scenario.driver.layout();
    std::vector<std::string> urls;
    std::vector<std::string> saved;
    std::vector<std::string> copied;
    int edits = 0;
    auto a = scenario.detail().openUrlRequested.connect([&](std::string url) { urls.push_back(url); });
    auto b = scenario.detail().saveAttachmentRequested.connect([&](std::string name) { saved.push_back(name); });
    auto c = scenario.detail().editRequested.connect([&] { ++edits; });
    auto d = scenario.detail().copyRequested.connect([&](std::string key) { copied.push_back(key); });
    scenario.driver.click("detail:field:URL");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Open Website"));
    EXPECT_EQ(urls, std::vector<std::string>{"https://accounts.example.com/signin?next=%2Fhome"});
    scenario.driver.click("detail:field:URL");
    EXPECT_TRUE(scenario.driver.choosePopupItem("Copy Website"));
    EXPECT_EQ(copied, std::vector<std::string>{"URL"});
    scenario.hover("detail:attachment:contract.pdf");
    scenario.driver.click("detail:save:contract.pdf");
    EXPECT_EQ(saved, std::vector<std::string>{"contract.pdf"});
    scenario.driver.click("header:edit");
    EXPECT_EQ(edits, 1);
}

TEST(DetailScenario, ARecommendationLeadsToEditing)
{
    DetailScenario scenario;
    EntryDetailData data = *scenario.detail().entry();
    data.weakPassword = true;
    data.reusedBy = 2;
    scenario.detail().setEntry(data);
    scenario.driver.layout();
    ASSERT_TRUE(scenario.driver.shows("detail:recommendation"));
    EXPECT_TRUE(scenario.driver.showsText("This password should be changed."));
    EXPECT_EQ(scenario.driver.text("detail:recommendation:text"),
              "This password is easy to guess, and you use it for 2 other items too. Use a strong password of its "
              "own for each account.");
    // Over the fields.
    EXPECT_LT(scenario.driver.frame("detail:recommendation").y, scenario.driver.frame("detail:fields").y);
    int edits = 0;
    auto subscription = scenario.detail().editRequested.connect([&] { ++edits; });
    scenario.driver.click("detail:changePassword");
    EXPECT_EQ(edits, 1);

    data.weakPassword = false;
    data.reusedBy = 1;
    scenario.detail().setEntry(data);
    scenario.driver.layout();
    EXPECT_EQ(scenario.driver.text("detail:recommendation:text"),
              "You use this password for 1 other item too. Use a password of its own for each account.");
}

TEST(DetailScenario, DeletedOffersRecoverAndDelete)
{
    DetailScenario scenario(uuidOf(1));
    EntryDetailData data = *scenario.detail().entry();
    data.inRecentlyDeleted = true;
    data.weakPassword = true;
    scenario.detail().setEntry(data);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("header:edit"));
    // Nothing to change about an entry that is gone.
    EXPECT_FALSE(scenario.driver.shows("detail:recommendation"));
    int recovers = 0;
    int deletes = 0;
    auto a = scenario.detail().recoverRequested.connect([&] { ++recovers; });
    auto b = scenario.detail().deleteRequested.connect([&] { ++deletes; });
    EXPECT_EQ(scenario.driver.text("header:recover"), "Recover");
    scenario.driver.click("header:recover");
    EXPECT_EQ(recovers, 1);
    EXPECT_EQ(scenario.driver.text("detail:delete"), "Delete Permanently…");
    scenario.driver.click("detail:delete");
    EXPECT_EQ(deletes, 1);
}

TEST(DetailScenario, AKeyringItemListsTheAppsWithAccess)
{
    DetailScenario scenario(uuidOf(1));
    EXPECT_FALSE(scenario.driver.shows("detail:appsNote"));
    EntryDetailData data = *scenario.detail().entry();
    data.appsWithAccess = std::vector<EntryDetailData::AppAccess>{
        {"exe\t/usr/bin/mail-reader", "mail-reader", "/usr/bin/mail-reader"},
        {"app\torg.example.Notes", "org.example.Notes", "", true}};
    scenario.detail().setEntry(data);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.showsText("Apps with Access"));
    EXPECT_EQ(scenario.driver.texts("detail:app:0"), (std::vector<std::string>{"mail-reader", "/usr/bin/mail-reader"}));
    EXPECT_FALSE(scenario.driver.shows("detail:app:0:readOnly"));
    EXPECT_EQ(scenario.driver.texts("detail:app:1"), (std::vector<std::string>{"org.example.Notes", "Read only"}));
    // Quietly beside the name, clear of the remove button.
    EXPECT_LE(scenario.driver.frame("detail:app:1:readOnly").right(), scenario.driver.frame("detail:app:1:remove").x);
    EXPECT_LT(scenario.driver.frame("detail:app:1").height, scenario.driver.frame("detail:app:0").height);
    std::vector<std::string> removed;
    auto subscription = scenario.detail().removeAppAccessRequested.connect(
        [&removed](const std::string& key) { removed.push_back(key); });
    // The remove button is always there, not only on hover.
    ASSERT_TRUE(scenario.driver.click("detail:app:1:remove"));
    EXPECT_EQ(removed, (std::vector<std::string>{"app\torg.example.Notes"}));

    data.appsWithAccess->clear();
    scenario.detail().setEntry(data);
    scenario.driver.layout();
    EXPECT_FALSE(scenario.driver.shows("detail:apps"));
    EXPECT_EQ(scenario.driver.text("detail:appsNote"), "Every app asks before it uses this item.");
}

TEST(DetailScenario, SelectingARowShowsIt)
{
    DetailScenario scenario({});
    auto subscription = scenario.window.entryList().selectionChanged.connect([&](model::Uuid uuid) {
        for (const model::Entry* entry : allEntries(scenario.database)) {
            if (entry->uuid == uuid)
                scenario.detail().setEntry(entryDetailData(*entry));
        }
    });
    scenario.driver.click("entries:row:0");
    EXPECT_FALSE(scenario.driver.shows("detail:empty"));
    EXPECT_FALSE(scenario.driver.shows("detail:emptyIcon"));
    EXPECT_TRUE(scenario.driver.shows("detail:title"));
    scenario.detail().setEntry(std::nullopt);
    scenario.driver.layout();
    EXPECT_TRUE(scenario.driver.shows("detail:empty"));
}
