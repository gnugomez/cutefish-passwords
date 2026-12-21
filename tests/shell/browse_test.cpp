// SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "fixture.h"

#include <algorithm>

#include "browser/entry_fields.h"
#include "shell/browsercontroller.h"
#include "ui/browserview.h"
#include "ui/entrydetail.h"
#include "ui/entryeditor.h"
#include "ui/entrylist.h"
#include "ui/passwordswindow.h"
#include "ui/sidebar.h"
#include "ui/sidebaritems.h"
#include "ui/style.h"
#include "vault/search.h"
#include "vault/totp.h"

#include "ui/keys.h"
#include "ui/switch.h"
#include "ui/test_input.h"

#include <filesystem>

using namespace passwords;
using namespace passwords::shell;
using namespace passwords::shell::test;
namespace key = cutefish::ui::key;

namespace {

// Drags the list's edge by the distance, as the user's hand does.
void dragListEdge(cutefish::ui::TestDriver& driver, ui::PasswordsWindow& window, double by)
{
    using cutefish::ui::TestInput;
    const cutefish::ui::RectF divider = driver.frame("browser:listDivider");
    const cutefish::ui::PointF from{divider.x + divider.width / 2, divider.y + divider.height / 2};
    TestInput::movePointer(window.window(), from);
    TestInput::press(window.window(), from);
    TestInput::movePointer(window.window(), {from.x + by, from.y});
    TestInput::release(window.window(), {from.x + by, from.y});
    driver.layout();
}

std::string groupId(app::Session& session, const std::string& name)
{
    for (const model::Group& group : session.database().root.groups) {
        if (group.name == name)
            return ui::groupItemId(group.uuid);
    }
    ADD_FAILURE() << name;
    return {};
}

} // namespace

TEST_F(ShellTest, SidebarAndSearchFilterTheList)
{
    startUnlocked();
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Bank", "Chat", "Mail"}));

    window().sidebar().selectByUser(groupId(*session, "Work"));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Mail"});
    EXPECT_EQ(preferences->lastSidebarItem(), groupId(*session, "Work"));

    window().sidebar().selectByUser(std::string(ui::sidebar_ids::OneTimeCodes));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Bank"});

    window().sidebar().selectByUser(ui::tagItemId("work"));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Mail"});

    window().sidebar().selectByUser(std::string(ui::sidebar_ids::AllItems));
    driver().focus("header:search");
    driver().typeText("ch");
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Chat"});
    driver().typeText("zzz");
    EXPECT_TRUE(listedTitles().empty());
    EXPECT_TRUE(driver().shows("entries:empty"));
    // The password is never searched.
    driver().typeKey(key::letter('a'), cutefish::ui::ControlModifier);
    driver().typeText("secret");
    EXPECT_TRUE(listedTitles().empty());
}

TEST_F(ShellTest, TheLastSidebarItemComesBackAfterUnlocking)
{
    startUnlocked();
    window().sidebar().selectByUser(groupId(*session, "Home"));
    session->lock();
    driver().layout();
    unlockWith(kPassword);
    EXPECT_EQ(window().sidebar().current(), groupId(*session, "Home"));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Bank"});
}

TEST_F(ShellTest, CopyingAPasswordShowsAToastAndClearsLater)
{
    startUnlocked();
    selectTitle("Mail");
    EXPECT_TRUE(chooseForField("Password", "Copy Password"));
    EXPECT_EQ(clipboard.text, "mail secret");
    EXPECT_TRUE(clipboard.secret);
    EXPECT_TRUE(driver().showsText("Password copied. It will be cleared from the clipboard in 30 seconds."));
    // Copying is not a use that rewrites the file.
    EXPECT_FALSE(saveTimer().isActive());
    EXPECT_EQ(session->findEntry(uuidOf("Mail"))->times.usageCount, 0u);

    ASSERT_TRUE(clipboardTimer().isActive());
    EXPECT_EQ(clipboardTimer().interval(), std::chrono::seconds(30));
    clipboardTimer().fire();
    EXPECT_TRUE(clipboard.text.empty());

    EXPECT_TRUE(chooseForField("UserName", "Copy User Name"));
    EXPECT_EQ(clipboard.text, "sam@example.org");
    EXPECT_FALSE(clipboard.secret);
    EXPECT_FALSE(clipboardTimer().isActive());
    EXPECT_TRUE(driver().showsText("User name copied."));
}

TEST_F(ShellTest, LockingTakesASecretOffTheClipboard)
{
    startUnlocked();
    selectTitle("Mail");
    chooseForField("Password", "Copy Password");
    ASSERT_EQ(clipboard.text, "mail secret");
    session->lock();
    EXPECT_TRUE(clipboard.text.empty());
}

TEST_F(ShellTest, RevealedValuesAreMaskedAgain)
{
    startUnlocked();
    selectTitle("Mail");
    EXPECT_TRUE(chooseForField("Password", "Show Password"));
    EXPECT_TRUE(window().entryDetail().isRevealed("Password"));
    selectTitle("Chat");
    EXPECT_FALSE(window().entryDetail().isRevealed("Password"));

    chooseForField("Password", "Show Password");
    ASSERT_TRUE(window().entryDetail().isRevealed("Password"));
    session->lock();
    driver().layout();
    EXPECT_FALSE(window().entryDetail().entry().has_value());
    unlockWith(kPassword);
    selectTitle("Chat");
    EXPECT_FALSE(window().entryDetail().isRevealed("Password"));
}

TEST_F(ShellTest, OneTimeCodesTickWhileShown)
{
    startUnlocked();
    selectTitle("Chat");
    EXPECT_EQ(ticker(), nullptr);

    selectTitle("Bank");
    FakeTimer* timer = ticker();
    ASSERT_NE(timer, nullptr);
    EXPECT_TRUE(timer->isActive());
    EXPECT_EQ(timer->interval(), std::chrono::seconds(1));
    const auto config = vault::parseOtpAuthUri("otpauth://totp/Bank:sam?secret=JBSWY3DPEHPK3PXP&issuer=Bank");
    ASSERT_TRUE(config);
    const std::string first = vault::totpCode(*config, now);
    EXPECT_EQ(driver().text("detail:value:otp"), first.substr(0, 3) + " " + first.substr(3));

    now += 30;
    timer->fire();
    driver().layout();
    const std::string second = vault::totpCode(*config, now);
    EXPECT_EQ(driver().text("detail:value:otp"), second.substr(0, 3) + " " + second.substr(3));
    EXPECT_TRUE(timer->isActive());

    // A click on the code copies it.
    driver().click("detail:field:otp");
    EXPECT_EQ(clipboard.text, second);
    EXPECT_TRUE(clipboard.secret);

    selectTitle("Mail");
    EXPECT_FALSE(timer->isActive());
    selectTitle("Bank");
    EXPECT_TRUE(timer->isActive());
    session->lock();
    EXPECT_FALSE(timer->isActive());
    EXPECT_FALSE(shell->browser()->isTickerRunning());
}

TEST_F(ShellTest, ClosingTheWindowStopsTheTicker)
{
    keepRunningForBrowsers();
    startUnlocked();
    selectTitle("Bank");
    ASSERT_TRUE(ticker()->isActive());
    const size_t made = uiTimers.size();
    shell->closeWindow();
    // The timer went with the window's controllers, and no other was made.
    cutefish::ui::TestDriver::waitFor([this] { return shell->window() == nullptr; });
    EXPECT_EQ(shell->window(), nullptr);
    EXPECT_EQ(uiTimers.size(), made);
    EXPECT_EQ(exits, 0);
    EXPECT_EQ(session->state(), app::State::Unlocked);
}

TEST_F(ShellTest, WebsitesOpenOnlyOverTheWeb)
{
    startUnlocked();
    selectTitle("Mail");
    chooseForField("URL", "Open Website");
    ASSERT_EQ(urls.opened, std::vector<std::string>{"https://mail.example.org/login"});
    selectTitle("Chat");
    chooseForField("URL", "Open Website");
    EXPECT_EQ(urls.opened.back(), "https://chat.example.org");

    app::test::OtherProgram other(databasePath, kPassword);
    ASSERT_TRUE(other.change([](model::Database& database) {
        for (model::Entry& entry : database.root.entries) {
            entry.setValue(model::fields::Url, "file:///etc/passwd");
            entry.times.lastModification = 1'800'000'100;
        }
    }));
    ASSERT_TRUE(watches.notify());
    reloadTimer().fire();
    ASSERT_TRUE(cutefish::ui::TestDriver::waitFor([this] {
        const model::Entry* entry = session->findEntry(uuidOf("Chat"));
        return entry && entry->value(model::fields::Url) == "file:///etc/passwd";
    }, std::chrono::seconds(20)));
    window().entryDetail().openUrlRequested.emit("file:///etc/passwd");
    EXPECT_EQ(urls.opened.size(), 2u);
    driver().layout();
    EXPECT_TRUE(driver().showsText("Only web addresses can be opened."));
}

TEST_F(ShellTest, AttachmentsAreSavedForTheUserAlone)
{
    writeSampleDatabase(databasePath);
    app::test::OtherProgram other(databasePath, kPassword);
    ASSERT_TRUE(other.change([](model::Database& database) {
        model::Attachment attachment;
        attachment.name = "recovery.txt";
        attachment.data = std::make_shared<const std::string>("recovery codes");
        database.root.entries.front().attachments.push_back(attachment);
    }));
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    selectTitle("Chat");
    const std::string target = scratch.file("saved.txt");
    files.answers.push_back(target);
    EXPECT_TRUE(clickInRow("detail:attachment:recovery.txt", "detail:save:recovery.txt"));
    EXPECT_EQ(files.requests.back().purpose, FileDialogs::Purpose::SaveAttachment);
    EXPECT_EQ(files.requests.back().suggestedName, "recovery.txt");
    EXPECT_EQ(app::test::contents(target), "recovery codes");
    EXPECT_EQ(std::filesystem::status(target).permissions() & std::filesystem::perms::all,
              std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
}

TEST_F(ShellTest, AnExternalChangeKeepsTheSelection)
{
    startUnlocked();
    selectTitle("Mail");
    const model::Uuid mail = uuidOf("Mail");
    app::test::OtherProgram other(databasePath, kPassword);
    ASSERT_TRUE(other.change([](model::Database& database) {
        model::Entry entry;
        entry.setValue(model::fields::Title, "Added Elsewhere");
        ASSERT_TRUE(vault::addEntry(database, database.root.uuid, entry, 1'800'000'100));
    }));
    ASSERT_TRUE(watches.notify());
    ASSERT_TRUE(reloadTimer().fire());
    ASSERT_TRUE(cutefish::ui::TestDriver::waitFor([this] { return listedTitles().size() == 4; },
                                                 std::chrono::seconds(20)));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Added Elsewhere", "Bank", "Chat", "Mail"}));
    EXPECT_EQ(window().entryList().selected(), mail);
    ASSERT_TRUE(window().entryDetail().entry());
    EXPECT_EQ(window().entryDetail().entry()->title, "Mail");
}

TEST_F(ShellTest, SecurityListsWhatShouldBeChanged)
{
    writeDatabase(databasePath, {
        {"", {{"Forum", "sam", "1234", "forum.example.org", {}, {}},
              {"Shop", "sam", "shared-horse-staple-91", "shop.example.org", {}, {}},
              {"Video", "sam", "shared-horse-staple-91", "video.example.org", {}, {}},
              {"Mail", "sam", "Vq7#mZ2!pL9@xR4$tW", "mail.example.org", {}, {}}}},
    });
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    ASSERT_EQ(session->state(), app::State::Unlocked);
    EXPECT_EQ(driver().text("sidebar:count:security"), "3");
    EXPECT_EQ(shell->browser()->securityReport().issues.size(), 3u);

    window().sidebar().selectByUser(std::string(ui::sidebar_ids::Security));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Forum", "Shop", "Video"}));
    EXPECT_EQ(driver().text("header:listTitle"), "Security");
    EXPECT_EQ(driver().text("header:listCount"), "3 Recommendations");
    EXPECT_EQ(window().searchPlaceholder(), "Search Security");
    const std::vector<ui::EntryRow>& rows = window().entryList().rows();
    ASSERT_EQ(rows.size(), 3u);
    EXPECT_EQ(rows[0].subtitle, "Easily guessed password");
    EXPECT_EQ(rows[1].subtitle, "Reused password");
    for (const ui::EntryRow& row : rows)
        EXPECT_TRUE(row.subtitleIsWarning);

    selectTitle("Shop");
    ASSERT_TRUE(driver().shows("detail:recommendation"));
    EXPECT_EQ(driver().text("detail:recommendation:text"),
              "You use this password for 1 other item too. Use a password of its own for each account.");
    driver().click("detail:changePassword");
    EXPECT_TRUE(window().browserView().isEditing());
    window().entryEditor().cancelRequested.emit();

    // Counted again when the database changes; Deleted is left out.
    window().entryList().contextMenuRequested.emit(uuidOf("Video"), {200, 200});
    ASSERT_TRUE(driver().choosePopupItem("Delete Password"));
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Forum"});
    EXPECT_EQ(driver().text("sidebar:count:security"), "1");
    EXPECT_EQ(driver().text("header:listCount"), "1 Recommendation");
    EXPECT_EQ(driver().text("sidebar:count:deleted"), "1");
}

TEST_F(ShellTest, NoRecommendationsForTheSample)
{
    startUnlocked();
    EXPECT_EQ(driver().text("sidebar:count:security"), "0");
    window().sidebar().selectByUser(std::string(ui::sidebar_ids::Security));
    EXPECT_TRUE(listedTitles().empty());
    EXPECT_TRUE(driver().showsText("No Security Recommendations"));
}

TEST_F(ShellTest, ThePlaceNamesTheListAndTheSearch)
{
    startUnlocked();
    EXPECT_EQ(driver().text("header:listTitle"), "All");
    EXPECT_EQ(driver().text("header:listCount"), "3 Items");
    EXPECT_EQ(window().searchPlaceholder(), "Search");
    window().sidebar().selectByUser(std::string(ui::sidebar_ids::OneTimeCodes));
    EXPECT_EQ(driver().text("header:listTitle"), "Codes");
    EXPECT_EQ(driver().text("header:listCount"), "1 Item");
    EXPECT_EQ(window().searchPlaceholder(), "Search Codes");
    window().sidebar().selectByUser(groupId(*session, "Work"));
    EXPECT_EQ(driver().text("header:listTitle"), "Work");
    EXPECT_EQ(window().searchPlaceholder(), "Search Work");
}

TEST_F(ShellTest, TheSortMenuOrdersTheList)
{
    startUnlocked();
    driver().click("header:sort");
    ASSERT_TRUE(driver().choosePopupItem("Descending"));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Mail", "Chat", "Bank"}));
    // Websites first, in their order; none last.
    driver().click("header:sort");
    ASSERT_TRUE(driver().choosePopupItem("Website"));
    driver().click("header:sort");
    ASSERT_TRUE(driver().choosePopupItem("Ascending"));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Chat", "Mail", "Bank"}));
    // A search lists by relevance.
    driver().focus("header:search");
    driver().typeText("a");
    EXPECT_EQ(window().sortOrder().key, ui::SortOrder::Key::Website);
    const std::vector<std::string> found = listedTitles();
    EXPECT_EQ(found.size(), 3u);
}

TEST_F(ShellTest, PasskeysTileCountsAndListsPasskeyEntries)
{
    EntrySpec passkey{"Forum (Passkey)", "sam", "", "https://forum.example.org", {}, {"Passkey"}};
    namespace fields = browser::passkey_fields;
    EntryExtras extras;
    extras.fields = {{std::string(fields::UserName), "sam"},
                     {std::string(fields::CredentialId), "Y3JlZA"},
                     {std::string(fields::PrivateKeyPem), "pem"},
                     {std::string(fields::RelyingParty), "forum.example.org"},
                     {std::string(fields::UserHandle), "dXNlcg"}};
    writeDatabase(databasePath, {{"", {{"Chat", "sam", "chat secret", "chat.example.org", {}, {}}, passkey}}},
                  {{passkey.title, extras}});
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    ASSERT_TRUE(driver().shows("sidebar:passkeys"));
    EXPECT_EQ(driver().text("sidebar:count:passkeys"), "1");
    window().sidebar().selectByUser(std::string(ui::sidebar_ids::Passkeys));
    driver().layout();
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Forum (Passkey)"});
    EXPECT_EQ(window().entryList().rows()[0].subtitle, "sam");
    EXPECT_TRUE(window().entryList().rows()[0].onlyPasskey);
}

TEST_F(ShellTest, FavouritesFromTheStarAndTheMenu)
{
    startUnlocked();
    EXPECT_FALSE(driver().shows("sidebar:favourites"));
    selectTitle("Mail");
    ASSERT_TRUE(driver().shows("detail:favourite"));
    EXPECT_TRUE(driver().click("detail:favourite"));
    const model::Entry* mail = session->findEntry(uuidOf("Mail"));
    ASSERT_TRUE(mail);
    EXPECT_NE(std::ranges::find(mail->tags, "Favorite"), mail->tags.end());
    EXPECT_EQ(mail->tags.front(), "work");
    driver().layout();
    ASSERT_TRUE(driver().shows("sidebar:favourites"));
    EXPECT_EQ(driver().text("sidebar:count:favourites"), "1");
    // Not a tag of its own in the sidebar.
    EXPECT_FALSE(driver().shows("sidebar:tag:Favorite"));
    EXPECT_TRUE(driver().shows("sidebar:tag:work"));

    window().sidebar().selectByUser(std::string(ui::sidebar_ids::Favourites));
    driver().layout();
    EXPECT_EQ(listedTitles(), std::vector<std::string>{"Mail"});
    EXPECT_EQ(driver().text("header:listTitle"), "Favorites");
    EXPECT_TRUE(window().entryList().rows()[0].favourite);
    EXPECT_TRUE(driver().shows("entries:favourite:0"));

    // The context menu takes it back off; the place goes with the last one.
    window().entryList().contextMenuRequested.emit(uuidOf("Mail"), {200, 200});
    ASSERT_TRUE(driver().choosePopupItem("Remove from Favorites"));
    mail = session->findEntry(uuidOf("Mail"));
    EXPECT_EQ(std::ranges::find(mail->tags, "Favorite"), mail->tags.end());
    driver().layout();
    EXPECT_FALSE(driver().shows("sidebar:favourites"));

    window().sidebar().selectByUser(std::string(ui::sidebar_ids::AllItems));
    window().entryList().contextMenuRequested.emit(uuidOf("Chat"), {200, 200});
    ASSERT_TRUE(driver().choosePopupItem("Add to Favorites"));
    driver().layout();
    EXPECT_EQ(driver().text("sidebar:count:favourites"), "1");
}

TEST_F(ShellTest, EmailAndFurtherWebsitesAreRowsOfTheirOwn)
{
    EntryExtras extras;
    extras.fields = {{"Email", "sam@example.org"}, {"URL-2", "https://mail.example.net"}, {"KP2A_URL_1", "other.example.com"}};
    writeDatabase(databasePath, {{"", {{"Mail", "sam", "mail secret", "https://mail.example.org", {}, {}}}}},
                  {{"Mail", extras}});
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    selectTitle("Mail");
    ASSERT_TRUE(driver().shows("detail:field:Email"));
    EXPECT_EQ(driver().text("detail:value:Email"), "sam@example.org");
    // Right under the user name.
    EXPECT_LT(driver().frame("detail:field:UserName").y, driver().frame("detail:field:Email").y);
    EXPECT_LT(driver().frame("detail:field:Email").y, driver().frame("detail:field:Password").y);
    ASSERT_TRUE(driver().shows("detail:field:URL-2"));
    ASSERT_TRUE(driver().shows("detail:field:KP2A_URL_1"));
    EXPECT_LT(driver().frame("detail:field:URL").y, driver().frame("detail:field:URL-2").y);
    EXPECT_TRUE(chooseForField("URL-2", "Open Website"));
    EXPECT_EQ(urls.opened, std::vector<std::string>{"https://mail.example.net"});
    EXPECT_TRUE(chooseForField("KP2A_URL_1", "Open Website"));
    EXPECT_EQ(urls.opened.back(), "https://other.example.com");
}

TEST_F(ShellTest, ARecommendationCanBeHiddenAndShownAgain)
{
    writeDatabase(databasePath, {{"", {{"Forum", "sam", "1234", "forum.example.org", {}, {}},
                                       {"Mail", "sam", "Vq7#mZ2!pL9@xR4$tW", "mail.example.org", {}, {}}}}});
    preferences->setDatabasePath(databasePath);
    start();
    unlockWith(kPassword);
    EXPECT_EQ(driver().text("sidebar:count:security"), "1");
    selectTitle("Forum");
    ASSERT_TRUE(driver().shows("detail:hideRecommendation"));
    EXPECT_TRUE(driver().click("detail:hideRecommendation"));
    EXPECT_FALSE(session->findEntry(uuidOf("Forum"))->qualityCheck);
    driver().layout();
    EXPECT_FALSE(driver().shows("detail:recommendation"));
    EXPECT_TRUE(shell->browser()->securityReport().issues.empty());

    window().entryList().contextMenuRequested.emit(uuidOf("Forum"), {200, 200});
    ASSERT_TRUE(driver().choosePopupItem("Show Security Recommendations"));
    EXPECT_TRUE(session->findEntry(uuidOf("Forum"))->qualityCheck);
    driver().layout();
    EXPECT_EQ(driver().text("sidebar:count:security"), "1");
}

TEST_F(ShellTest, TheSortOrderIsRemembered)
{
    keepRunningForBrowsers();
    startUnlocked();
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Bank", "Chat", "Mail"}));
    window().sortOrderChanged.emit(ui::SortOrder{ui::SortOrder::Key::Title, false});
    EXPECT_EQ(preferences->sortOrder(), "title-descending");
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Mail", "Chat", "Bank"}));

    // A window made again takes it from the preferences.
    shell->closeWindow();
    cutefish::ui::TestDriver::waitFor([this] { return shell->window() == nullptr; });
    shell->activate();
    driver().layout();
    EXPECT_EQ(window().sortOrder(), (ui::SortOrder{ui::SortOrder::Key::Title, false}));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Mail", "Chat", "Bank"}));
}

TEST_F(ShellTest, TheCompactListSwitchesAtOnceAndComesBack)
{
    startUnlocked();
    EXPECT_FALSE(window().entryList().isCompact());
    selectTitle("Chat");
    const model::Uuid chat = uuidOf("Chat");
    std::unique_ptr<cutefish::ui::TestDriver> dialog = openSettings(ui::SettingsSection::General);
    ASSERT_NE(dialog, nullptr);
    scrollTo(*dialog, "page:general", "preferences:compactList");
    EXPECT_TRUE(dialog->showsText("Compact List"));
    EXPECT_TRUE(dialog->showsText("Show the list as a table of smaller rows, with columns to sort by."));
    ASSERT_TRUE(dialog->click("preferences:compactList"));
    EXPECT_TRUE(preferences->compactList());
    driver().layout();
    EXPECT_TRUE(window().entryList().isCompact());
    EXPECT_EQ(window().entryList().selected(), chat);
    const std::string row = "entries:row:" + std::to_string(*window().entryList().selectedIndex());
    EXPECT_NEAR(driver().frame(row).height, ui::metrics::compactRowHeight, 1e-6);

    ASSERT_TRUE(dialog->click("preferences:compactList"));
    EXPECT_FALSE(preferences->compactList());
    driver().layout();
    EXPECT_FALSE(window().entryList().isCompact());
    EXPECT_EQ(window().entryList().selected(), chat);
}

TEST_F(ShellTest, TheCompactListIsThereFromTheStart)
{
    preferences->setCompactList(true);
    startUnlocked();
    EXPECT_TRUE(window().entryList().isCompact());
    std::unique_ptr<cutefish::ui::TestDriver> dialog = openSettings(ui::SettingsSection::General);
    ASSERT_NE(dialog, nullptr);
    EXPECT_TRUE(static_cast<cutefish::ui::Switch*>(dialog->find("preferences:compactList"))->isChecked());
}

TEST_F(ShellTest, TheTablesHeaderSortsAsTheMenuDoes)
{
    preferences->setCompactList(true);
    startUnlocked();
    ASSERT_TRUE(driver().shows("entries:header"));
    EXPECT_TRUE(driver().shows("entries:header:title:arrow"));
    ASSERT_TRUE(driver().click("entries:header:title"));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Mail", "Chat", "Bank"}));
    EXPECT_EQ(preferences->sortOrder(), "title-descending");
    EXPECT_EQ(window().sortOrder(), (ui::SortOrder{ui::SortOrder::Key::Title, false}));
    ASSERT_TRUE(driver().click("entries:header:title"));
    EXPECT_EQ(listedTitles(), (std::vector<std::string>{"Bank", "Chat", "Mail"}));
    EXPECT_EQ(preferences->sortOrder(), "title-ascending");

    // The menu's choice shows in the header.
    driver().click("header:sort");
    ASSERT_TRUE(driver().choosePopupItem("User Name"));
    EXPECT_EQ(preferences->sortOrder(), "username-ascending");
    driver().layout();
    EXPECT_TRUE(driver().shows("entries:header:userName:arrow"));
    EXPECT_FALSE(driver().shows("entries:header:title:arrow"));
}

TEST_F(ShellTest, TheListsWidthsAreRememberedForEachForm)
{
    keepRunningForBrowsers();
    startUnlocked();
    ui::BrowserView& browser = window().browserView();
    dragListEdge(driver(), window(), 30);
    EXPECT_EQ(preferences->listWidth(), int(ui::metrics::listWidth) + 30);
    EXPECT_EQ(preferences->compactListWidth(), 0);

    preferences->setCompactList(true);
    driver().layout();
    EXPECT_EQ(driver().frame("entries").width, ui::metrics::compactListWidth);
    dragListEdge(driver(), window(), -100);
    EXPECT_EQ(preferences->compactListWidth(), int(ui::metrics::compactListWidth) - 100);
    EXPECT_EQ(preferences->listWidth(), int(ui::metrics::listWidth) + 30);
    EXPECT_EQ(browser.listWidth(), ui::metrics::listWidth + 30);

    // A window made again takes both, and shows the compact one.
    shell->closeWindow();
    ASSERT_TRUE(cutefish::ui::TestDriver::waitFor([this] { return shell->window() == nullptr; }));
    shell->activate();
    driver().layout();
    EXPECT_EQ(window().browserView().listWidth(), ui::metrics::listWidth + 30);
    EXPECT_EQ(window().browserView().compactListWidth(), ui::metrics::compactListWidth - 100);
    preferences->setCompactList(false);
    driver().layout();
    EXPECT_EQ(window().browserView().compactListWidth(), ui::metrics::compactListWidth - 100);
}
