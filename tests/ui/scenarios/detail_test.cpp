// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "scenarios/scenario.h"
#include "support/browserfill.h"
#include "support/sampledatabase.h"
#include "ui/detailrows.h"
#include "ui/entrydetail.h"
#include "ui/entrydetaildata.h"
#include "ui/entrylist.h"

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
    EXPECT_TRUE(scenario.driver.showsText("No Item Selected"));
    EXPECT_FALSE(scenario.driver.shows("detail:title"));
}

TEST(DetailScenario, ShowsEveryField)
{
    DetailScenario scenario;
    EXPECT_FALSE(scenario.driver.shows("detail:empty"));
    EXPECT_EQ(scenario.driver.text("detail:title"), "Everything Account");
    EXPECT_EQ(scenario.driver.text("detail:subtitle"), "accounts.example.com");
    EXPECT_EQ(scenario.driver.text("detail:value:UserName"), "sam.rivera@example.org");
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), kMask);
    EXPECT_EQ(scenario.driver.text("detail:value:Recovery Email"), "backup@example.net");
    EXPECT_EQ(scenario.driver.text("detail:value:Security Answer"), kMask);
    EXPECT_TRUE(scenario.driver.shows("detail:field:otp"));
    EXPECT_TRUE(scenario.driver.shows("detail:notes"));
    EXPECT_TRUE(scenario.driver.showsText("Notes"));
    EXPECT_TRUE(scenario.driver.showsText("Attachments"));
    EXPECT_TRUE(scenario.driver.shows("detail:attachment:contract.pdf"));
    EXPECT_TRUE(scenario.driver.shows("detail:dates"));
    // The code follows the password.
    EXPECT_GT(scenario.driver.frame("detail:field:otp").y, scenario.driver.frame("detail:field:Password").y);
    EXPECT_LT(scenario.driver.frame("detail:field:otp").y, scenario.driver.frame("detail:field:URL").y);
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

    int copies = 0;
    auto subscription = scenario.detail().copyVerificationCodeRequested.connect([&] { ++copies; });
    EXPECT_FALSE(scenario.driver.shows("detail:copy:otp"));
    scenario.hover("detail:field:otp");
    EXPECT_TRUE(scenario.driver.shows("detail:copy:otp"));
    scenario.driver.click("detail:copy:otp");
    EXPECT_EQ(copies, 1);
}

TEST(DetailScenario, RevealAndRemask)
{
    DetailScenario scenario;
    scenario.driver.click("detail:reveal:Password");
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), "correct-horse-900");
    EXPECT_TRUE(scenario.detail().isRevealed("Password"));
    EXPECT_EQ(scenario.driver.text("detail:value:Security Answer"), kMask);
    scenario.driver.click("detail:reveal:Security Answer");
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

    scenario.driver.click("detail:reveal:Password");
    scenario.driver.click("detail:reveal:Password");
    EXPECT_EQ(scenario.driver.text("detail:value:Password"), kMask);
}

TEST(DetailScenario, CopyOnHover)
{
    DetailScenario scenario;
    std::vector<std::string> copied;
    auto subscription = scenario.detail().copyRequested.connect([&](std::string key) { copied.push_back(key); });
    EXPECT_FALSE(scenario.driver.shows("detail:copy:UserName"));
    scenario.hover("detail:field:UserName");
    EXPECT_TRUE(scenario.driver.shows("detail:copy:UserName"));
    scenario.driver.click("detail:copy:UserName");
    scenario.hover("detail:field:Security Answer");
    EXPECT_FALSE(scenario.driver.shows("detail:copy:UserName"));
    scenario.driver.click("detail:copy:Security Answer");
    EXPECT_EQ(copied, (std::vector<std::string>{"UserName", "Security Answer"}));
}

TEST(DetailScenario, ActionsAsk)
{
    DetailScenario scenario;
    // Tall enough for the attachments.
    scenario.window.window().resize({920, 1000});
    scenario.driver.layout();
    std::vector<std::string> urls;
    std::vector<std::string> saved;
    int edits = 0;
    int deletes = 0;
    auto a = scenario.detail().openUrlRequested.connect([&](std::string url) { urls.push_back(url); });
    auto b = scenario.detail().saveAttachmentRequested.connect([&](std::string name) { saved.push_back(name); });
    auto c = scenario.detail().editRequested.connect([&] { ++edits; });
    auto d = scenario.detail().deleteRequested.connect([&] { ++deletes; });
    scenario.driver.click("detail:open:URL");
    EXPECT_EQ(urls, std::vector<std::string>{"https://accounts.example.com/signin?next=%2Fhome"});
    scenario.hover("detail:attachment:contract.pdf");
    scenario.driver.click("detail:save:contract.pdf");
    EXPECT_EQ(saved, std::vector<std::string>{"contract.pdf"});
    scenario.driver.click("detail:edit");
    EXPECT_EQ(edits, 1);
    scenario.driver.click("detail:delete");
    EXPECT_EQ(deletes, 1);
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
    EXPECT_TRUE(scenario.driver.shows("detail:title"));
}
